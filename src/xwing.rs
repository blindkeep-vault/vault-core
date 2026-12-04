//! X-Wing recipient: post-quantum hybrid key wrapping (#299, SPECIFICATION.md
//! §7.10).
//!
//! X-Wing (draft-connolly-cfrg-xwing-kem-06) combines ML-KEM-768 and X25519.
//! Its shared secret stays secret as long as either of them holds, so a wrap
//! made here is at least as strong as the X25519 wrap of §7.2 and also resists
//! an attacker who records it now and has a quantum computer later.
//!
//! The wrap mirrors §7.2 with the KEM in place of the ephemeral ECDH:
//!
//! ```text
//! (ct, ss)    = XWing.Encaps(recipient_pk)              ct: 1,120 bytes
//! wrap_key    = HKDF-SHA256(ikm = ss, salt = empty, info = "vault-xwing-wrap-v1")
//! aad         = "xwing-06:" || context
//! wrapped_key = nonce(24) || XChaCha20-Poly1305(wrap_key, nonce, item_key, aad)
//! ```
//!
//! X-Wing's combiner already hashes the X25519 ciphertext and public key into
//! `ss`, and ML-KEM is IND-CCA, so no key-bound salt is needed. The context
//! binds the wrap to the row it belongs to, so a wrapped key moved to another
//! grant, will or inbox fails to open; see [`WrapContext`].
//!
//! The recipient's key is not stored anywhere: it is derived from the master
//! key with [`xwing_seed_from_master_key`], so every client holds it and the
//! 12-word recovery restores it.

use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use x_wing::kem::common::array::Array;
use x_wing::{Decapsulate, Decapsulator, EncapsulationKey, KeyExport, TryKeyInit};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{
    decrypt_item_auto, derive_subkey, encrypt_item_v1, CryptoError, MasterKey, CIPHERTEXT_V1,
    KEY_LEN, NONCE_LEN,
};

/// Wire name of the algorithm, as stored in `wrap_alg` and envelope tags.
/// Pinned to draft 06: a later draft gets a new name beside this one.
pub const XWING_ALG: &str = "xwing-06";

/// X-Wing public (encapsulation) key size in bytes.
pub const XWING_PUBLIC_KEY_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE;
/// X-Wing ciphertext size in bytes.
pub const XWING_CIPHERTEXT_LEN: usize = x_wing::CIPHERTEXT_SIZE;
/// X-Wing seed (decapsulation key) size in bytes.
pub const XWING_SEED_LEN: usize = x_wing::DECAPSULATION_KEY_SIZE;
/// Size of [`XWingWrapped::wrapped_key`] for a 32-byte key:
/// nonce(24) || 0x01 || ciphertext(32) || tag(16).
pub const XWING_WRAPPED_KEY_LEN: usize = NONCE_LEN + 1 + KEY_LEN + 16;
/// Size of an inbox upload's X-Wing `wrapped_key`, which carries the KEM
/// ciphertext in front of the wrapped key: 1,193 bytes.
pub const XWING_INBOX_WRAPPED_KEY_LEN: usize = XWING_CIPHERTEXT_LEN + XWING_WRAPPED_KEY_LEN;

/// Whether `bytes` is a well-formed X-Wing public key: the right length, and
/// an ML-KEM-768 part whose coefficients are reduced mod q. The server checks
/// this before storing a key it will hand to senders.
pub fn is_valid_public_key(bytes: &[u8]) -> bool {
    EncapsulationKey::new_from_slice(bytes).is_ok()
}

/// HKDF info for the seed. Rotating the X-Wing key means a new label, not a
/// new master key.
const SEED_INFO: &[u8] = b"vault-xwing-seed-v1";
/// HKDF info for the key that encrypts the item key.
const WRAP_INFO: &[u8] = b"vault-xwing-wrap-v1";
/// HKDF info for a grant's sub-key root, which wraps its other keys.
const SUB_INFO: &[u8] = b"vault-xwing-sub-v1";
/// Prefix of the AEAD associated data. Names the algorithm, so an X-Wing wrap
/// can't be read as any other kind of wrap.
const AAD_PREFIX: &[u8] = b"xwing-06:";

/// The row a wrap belongs to. Each flow has its own context, so a wrapped key
/// opens only where it was wrapped for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapContext<'a> {
    /// A grant, bound to its target: the item, collection or event log ID.
    Grant { target_id: &'a str },
    /// A will, bound to the will owner's user ID.
    Will { user_id: &'a str },
    /// An inbox upload, bound to the inbox ID. The uploader doesn't know the
    /// item ID before the server assigns it.
    Inbox { inbox_id: &'a str },
}

impl WrapContext<'_> {
    /// The context string, `grant:{id}`, `will:{id}` or `inbox:{id}`.
    pub fn as_string(&self) -> String {
        match self {
            WrapContext::Grant { target_id } => format!("grant:{target_id}"),
            WrapContext::Will { user_id } => format!("will:{user_id}"),
            WrapContext::Inbox { inbox_id } => format!("inbox:{inbox_id}"),
        }
    }

    fn aad(&self) -> Vec<u8> {
        let ctx = self.as_string();
        let mut aad = Vec::with_capacity(AAD_PREFIX.len() + ctx.len());
        aad.extend_from_slice(AAD_PREFIX);
        aad.extend_from_slice(ctx.as_bytes());
        aad
    }
}

/// An X-Wing wrap of one item key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XWingWrapped {
    /// The KEM ciphertext, [`XWING_CIPHERTEXT_LEN`] bytes. Stored where the
    /// X25519 wrap stores its ephemeral public key.
    pub kem_ciphertext: Vec<u8>,
    /// `nonce(24) || AEAD ciphertext`, the same framing as an X25519 grant.
    pub wrapped_key: Vec<u8>,
}

/// Derive the X-Wing seed from the master key:
/// `HKDF-SHA256(master_key, "vault-xwing-seed-v1")`.
pub fn xwing_seed_from_master_key(
    master: &MasterKey,
) -> Result<Zeroizing<[u8; XWING_SEED_LEN]>, CryptoError> {
    derive_subkey(master, SEED_INFO)
}

/// The X-Wing public key for a seed, [`XWING_PUBLIC_KEY_LEN`] bytes. This is
/// what a user publishes.
pub fn xwing_public_key(seed: &[u8; XWING_SEED_LEN]) -> Vec<u8> {
    let dk = x_wing::DecapsulationKey::from(*seed);
    dk.encapsulation_key().to_bytes().to_vec()
}

/// Derive the seed and public key from the master key in one step.
pub fn xwing_keypair_from_master_key(
    master: &MasterKey,
) -> Result<(Zeroizing<[u8; XWING_SEED_LEN]>, Vec<u8>), CryptoError> {
    let seed = xwing_seed_from_master_key(master)?;
    let public_key = xwing_public_key(&seed);
    Ok((seed, public_key))
}

fn hkdf_32(ikm: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let hkdf = Hkdf::<Sha256>::new(None, ikm);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(info, key.as_mut())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(key)
}

/// The two keys a grant derives from its shared secret: the one that wraps
/// the main key, and the root that wraps every other key (see [`GrantSubKeys`]).
struct SharedKeys {
    wrap_key: Zeroizing<[u8; KEY_LEN]>,
    sub_root: Zeroizing<[u8; KEY_LEN]>,
}

fn keys_from_shared_secret(mut ss: x_wing::SharedKey) -> Result<SharedKeys, CryptoError> {
    let keys = hkdf_32(&ss, WRAP_INFO).and_then(|wrap_key| {
        Ok(SharedKeys {
            wrap_key,
            sub_root: hkdf_32(&ss, SUB_INFO)?,
        })
    });
    ss.zeroize();
    keys
}

/// X-Wing encapsulation with randomness from the OS: 32 bytes for ML-KEM, 32
/// for the X25519 ephemeral key. The deterministic entry point lets us use
/// the `rand` 0.8 OsRng the rest of vault-core uses.
fn encapsulate(recipient_public_key: &[u8]) -> Result<(Vec<u8>, SharedKeys), CryptoError> {
    let ek = EncapsulationKey::new_from_slice(recipient_public_key)
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    let mut randomness = [0u8; x_wing::ENCAPSULATION_RANDOMNESS_SIZE];
    rand::rngs::OsRng.fill_bytes(&mut randomness);
    let mut randomness = Array::from(randomness);
    let (ct, ss) = ek.encapsulate_deterministic(&randomness);
    randomness.zeroize();
    Ok((ct.to_vec(), keys_from_shared_secret(ss)?))
}

fn decapsulate(
    seed: &[u8; XWING_SEED_LEN],
    kem_ciphertext: &[u8],
) -> Result<SharedKeys, CryptoError> {
    if kem_ciphertext.len() != XWING_CIPHERTEXT_LEN {
        return Err(CryptoError::DecryptionFailed);
    }
    let ct =
        x_wing::Ciphertext::try_from(kem_ciphertext).map_err(|_| CryptoError::DecryptionFailed)?;
    let dk = x_wing::DecapsulationKey::from(*seed);
    keys_from_shared_secret(dk.decapsulate(&ct))
}

/// `nonce(24) || 0x01 || AEAD(key, key_to_wrap, aad)`.
fn seal(
    key: &[u8; KEY_LEN],
    key_to_wrap: &[u8; KEY_LEN],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let encrypted = encrypt_item_v1(key, key_to_wrap, aad)?;
    let mut out = Vec::with_capacity(NONCE_LEN + encrypted.ciphertext.len());
    out.extend_from_slice(&encrypted.nonce);
    out.extend_from_slice(&encrypted.ciphertext);
    Ok(out)
}

/// Inverse of [`seal`]. V1 framing only: `decrypt_item_auto` would read
/// anything else as V0, without the AAD, and this format never had a V0.
fn open(
    key: &[u8; KEY_LEN],
    sealed: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    if sealed.len() < NONCE_LEN + 1 {
        return Err(CryptoError::DecryptionFailed);
    }
    let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
    if ciphertext.first() != Some(&CIPHERTEXT_V1) {
        return Err(CryptoError::DecryptionFailed);
    }
    let plaintext = decrypt_item_auto(key, ciphertext, nonce, aad)?;
    if plaintext.len() != KEY_LEN {
        return Err(CryptoError::InvalidKeyLength);
    }
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    out.copy_from_slice(&plaintext);
    Ok(out)
}

/// Wrap `item_key` to an X-Wing public key, bound to `context`.
pub fn wrap_key_xwing(
    item_key: &[u8; KEY_LEN],
    recipient_public_key: &[u8],
    context: WrapContext<'_>,
) -> Result<XWingWrapped, CryptoError> {
    let (kem_ciphertext, keys) = encapsulate(recipient_public_key)?;
    Ok(XWingWrapped {
        kem_ciphertext,
        wrapped_key: seal(&keys.wrap_key, item_key, &context.aad())?,
    })
}

/// Unwrap an item key wrapped by [`wrap_key_xwing`]. `context` must be the
/// one it was wrapped with.
pub fn unwrap_key_xwing(
    seed: &[u8; XWING_SEED_LEN],
    kem_ciphertext: &[u8],
    wrapped_key: &[u8],
    context: WrapContext<'_>,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let keys = decapsulate(seed, kem_ciphertext)?;
    open(&keys.wrap_key, wrapped_key, &context.aad())
}

// ---------------------------------------------------------------------------
// Grant sub-keys (SPECIFICATION.md §7.10, "Grant sub-keys")
// ---------------------------------------------------------------------------

/// A key a grant carries besides its main key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubKeyLabel<'a> {
    /// An item grant's file key (`file_wrapped_key`).
    File,
    /// One collection item's key (`wrapped_item_keys[item_id].wrapped_key`).
    Item { item_id: &'a str },
    /// One collection item's file key
    /// (`wrapped_item_keys[item_id].file_wrapped_key`).
    ItemFile { item_id: &'a str },
}

impl SubKeyLabel<'_> {
    pub fn as_string(&self) -> String {
        match self {
            SubKeyLabel::File => "file".into(),
            SubKeyLabel::Item { item_id } => format!("item:{item_id}"),
            SubKeyLabel::ItemFile { item_id } => format!("item-file:{item_id}"),
        }
    }
}

/// Wraps and unwraps a grant's other keys under the sub-key root its single
/// X-Wing encapsulation derives: one KEM ciphertext per grant, however many
/// keys it carries. Each wrap is [`XWING_WRAPPED_KEY_LEN`] bytes, with AAD
/// `"xwing-06:grant:{target_id}/{label}"`.
pub struct GrantSubKeys {
    root: Zeroizing<[u8; KEY_LEN]>,
    aad_prefix: Vec<u8>,
}

impl GrantSubKeys {
    fn new(root: Zeroizing<[u8; KEY_LEN]>, target_id: &str) -> Self {
        let mut aad_prefix = WrapContext::Grant { target_id }.aad();
        aad_prefix.push(b'/');
        GrantSubKeys { root, aad_prefix }
    }

    fn aad(&self, label: SubKeyLabel<'_>) -> Vec<u8> {
        let mut aad = self.aad_prefix.clone();
        aad.extend_from_slice(label.as_string().as_bytes());
        aad
    }

    pub fn wrap(
        &self,
        key: &[u8; KEY_LEN],
        label: SubKeyLabel<'_>,
    ) -> Result<Vec<u8>, CryptoError> {
        seal(&self.root, key, &self.aad(label))
    }

    pub fn unwrap(
        &self,
        wrapped: &[u8],
        label: SubKeyLabel<'_>,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
        open(&self.root, wrapped, &self.aad(label))
    }
}

impl std::fmt::Debug for GrantSubKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GrantSubKeys([REDACTED])")
    }
}

/// Wrap a grant's main key (the item key, or a collection's key) to an X-Wing
/// public key, bound to `grant:{target_id}`, and return the sub-keys that
/// wrap the grant's other keys.
pub fn wrap_grant_xwing(
    main_key: &[u8; KEY_LEN],
    recipient_public_key: &[u8],
    target_id: &str,
) -> Result<(XWingWrapped, GrantSubKeys), CryptoError> {
    let (kem_ciphertext, keys) = encapsulate(recipient_public_key)?;
    let wrapped_key = seal(
        &keys.wrap_key,
        main_key,
        &WrapContext::Grant { target_id }.aad(),
    )?;
    Ok((
        XWingWrapped {
            kem_ciphertext,
            wrapped_key,
        },
        GrantSubKeys::new(keys.sub_root, target_id),
    ))
}

/// Unwrap a grant made by [`wrap_grant_xwing`] (or [`wrap_key_xwing`] with a
/// grant context): the main key and the sub-keys.
pub fn unwrap_grant_xwing(
    seed: &[u8; XWING_SEED_LEN],
    kem_ciphertext: &[u8],
    wrapped_key: &[u8],
    target_id: &str,
) -> Result<(Zeroizing<[u8; KEY_LEN]>, GrantSubKeys), CryptoError> {
    let keys = decapsulate(seed, kem_ciphertext)?;
    let main_key = open(
        &keys.wrap_key,
        wrapped_key,
        &WrapContext::Grant { target_id }.aad(),
    )?;
    Ok((main_key, GrantSubKeys::new(keys.sub_root, target_id)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use x_wing::{Decapsulate, KeyExport};

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn master(byte: u8) -> MasterKey {
        MasterKey::from_bytes([byte; 32])
    }

    const ITEM_KEY: [u8; KEY_LEN] = [0x42; KEY_LEN];
    const GRANT: WrapContext<'static> = WrapContext::Grant {
        target_id: "6f1c2d3e-0000-4000-8000-000000000001",
    };

    /// The draft's vectors, through the two calls the wrap relies on:
    /// `DecapsulationKey::from(seed)` and `encapsulate_deterministic`.
    #[test]
    fn draft_06_test_vectors() {
        let vectors: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("testdata/xwing/test-vectors.json")).unwrap();
        assert_eq!(vectors.len(), 3);
        for v in vectors {
            let field = |k: &str| unhex(v[k].as_str().unwrap());
            let seed: [u8; XWING_SEED_LEN] = field("seed").try_into().unwrap();

            assert_eq!(xwing_public_key(&seed), field("pk"));

            let ek = EncapsulationKey::new_from_slice(&field("pk")).unwrap();
            let eseed: [u8; 64] = field("eseed").try_into().unwrap();
            let (ct, ss) = ek.encapsulate_deterministic(&Array::from(eseed));
            assert_eq!(ct.as_slice(), field("ct").as_slice());
            assert_eq!(ss.as_slice(), field("ss").as_slice());

            let dk = x_wing::DecapsulationKey::from(seed);
            assert_eq!(dk.decapsulate(&ct).as_slice(), field("ss").as_slice());
            assert_eq!(dk.encapsulation_key().to_bytes().as_slice(), field("pk"));
        }
    }

    /// Pins the seed derivation, so a change to the label or the HKDF call
    /// (which would lock every user out of their X-Wing shares) fails here.
    #[test]
    fn seed_derivation_is_pinned() {
        let seed = xwing_seed_from_master_key(&master(0x01)).unwrap();
        assert_eq!(
            seed.as_slice(),
            derive_subkey(&master(0x01), b"vault-xwing-seed-v1")
                .unwrap()
                .as_slice()
        );
        assert_eq!(
            seed.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            PINNED_SEED_HEX
        );
    }

    #[test]
    fn keypair_is_deterministic_and_per_master_key() {
        let (seed_a, pk_a) = xwing_keypair_from_master_key(&master(0x01)).unwrap();
        let (seed_a2, pk_a2) = xwing_keypair_from_master_key(&master(0x01)).unwrap();
        let (_, pk_b) = xwing_keypair_from_master_key(&master(0x02)).unwrap();
        assert_eq!(seed_a, seed_a2);
        assert_eq!(pk_a, pk_a2);
        assert_ne!(pk_a, pk_b);
        assert_eq!(pk_a.len(), XWING_PUBLIC_KEY_LEN);
    }

    #[test]
    fn round_trip() {
        let (seed, pk) = xwing_keypair_from_master_key(&master(0x01)).unwrap();
        let w = wrap_key_xwing(&ITEM_KEY, &pk, GRANT).unwrap();
        assert_eq!(w.kem_ciphertext.len(), XWING_CIPHERTEXT_LEN);
        // nonce(24) || version(1) || key(32) || tag(16)
        assert_eq!(w.wrapped_key.len(), 73);
        assert_eq!(w.wrapped_key.len(), XWING_WRAPPED_KEY_LEN);
        assert_eq!(XWING_INBOX_WRAPPED_KEY_LEN, 1193);
        let key = unwrap_key_xwing(&seed, &w.kem_ciphertext, &w.wrapped_key, GRANT).unwrap();
        assert_eq!(*key, ITEM_KEY);
    }

    #[test]
    fn every_context_round_trips() {
        let (seed, pk) = xwing_keypair_from_master_key(&master(0x01)).unwrap();
        for ctx in [
            GRANT,
            WrapContext::Will { user_id: "u-1" },
            WrapContext::Inbox { inbox_id: "i-1" },
        ] {
            let w = wrap_key_xwing(&ITEM_KEY, &pk, ctx).unwrap();
            assert_eq!(
                *unwrap_key_xwing(&seed, &w.kem_ciphertext, &w.wrapped_key, ctx).unwrap(),
                ITEM_KEY
            );
        }
    }

    #[test]
    fn wraps_are_randomized() {
        let (_, pk) = xwing_keypair_from_master_key(&master(0x01)).unwrap();
        let a = wrap_key_xwing(&ITEM_KEY, &pk, GRANT).unwrap();
        let b = wrap_key_xwing(&ITEM_KEY, &pk, GRANT).unwrap();
        assert_ne!(a.kem_ciphertext, b.kem_ciphertext);
        assert_ne!(a.wrapped_key, b.wrapped_key);
    }

    fn assert_rejected(seed: &[u8; XWING_SEED_LEN], ct: &[u8], wk: &[u8], ctx: WrapContext<'_>) {
        assert!(unwrap_key_xwing(seed, ct, wk, ctx).is_err());
    }

    #[test]
    fn rejects_tampered_ml_kem_ciphertext() {
        let (seed, pk) = xwing_keypair_from_master_key(&master(0x01)).unwrap();
        let w = wrap_key_xwing(&ITEM_KEY, &pk, GRANT).unwrap();
        // The first 1,088 bytes are the ML-KEM-768 ciphertext.
        let mut ct = w.kem_ciphertext.clone();
        ct[0] ^= 1;
        assert_rejected(&seed, &ct, &w.wrapped_key, GRANT);
        let mut ct = w.kem_ciphertext.clone();
        ct[1087] ^= 1;
        assert_rejected(&seed, &ct, &w.wrapped_key, GRANT);
    }

    #[test]
    fn rejects_tampered_x25519_ciphertext() {
        let (seed, pk) = xwing_keypair_from_master_key(&master(0x01)).unwrap();
        let w = wrap_key_xwing(&ITEM_KEY, &pk, GRANT).unwrap();
        // The last 32 bytes are the X25519 ephemeral public key.
        let mut ct = w.kem_ciphertext.clone();
        ct[1088] ^= 1;
        assert_rejected(&seed, &ct, &w.wrapped_key, GRANT);
    }

    #[test]
    fn rejects_wrong_seed() {
        let (_, pk) = xwing_keypair_from_master_key(&master(0x01)).unwrap();
        let (other_seed, _) = xwing_keypair_from_master_key(&master(0x02)).unwrap();
        let w = wrap_key_xwing(&ITEM_KEY, &pk, GRANT).unwrap();
        assert_rejected(&other_seed, &w.kem_ciphertext, &w.wrapped_key, GRANT);
    }

    /// A wrapped key moved to another row doesn't open: neither another
    /// target of the same flow, nor the same ID in another flow.
    #[test]
    fn rejects_wrong_context() {
        let (seed, pk) = xwing_keypair_from_master_key(&master(0x01)).unwrap();
        let w = wrap_key_xwing(&ITEM_KEY, &pk, WrapContext::Grant { target_id: "a" }).unwrap();
        for ctx in [
            WrapContext::Grant { target_id: "b" },
            WrapContext::Will { user_id: "a" },
            WrapContext::Inbox { inbox_id: "a" },
        ] {
            assert_rejected(&seed, &w.kem_ciphertext, &w.wrapped_key, ctx);
        }
    }

    #[test]
    fn rejects_tampered_wrapped_key() {
        let (seed, pk) = xwing_keypair_from_master_key(&master(0x01)).unwrap();
        let w = wrap_key_xwing(&ITEM_KEY, &pk, GRANT).unwrap();
        // Nonce, version byte, ciphertext body and Poly1305 tag in turn.
        for i in [0, NONCE_LEN, NONCE_LEN + 1, w.wrapped_key.len() - 1] {
            let mut wk = w.wrapped_key.clone();
            wk[i] ^= 1;
            assert_rejected(&seed, &w.kem_ciphertext, &wk, GRANT);
        }
    }

    /// Only V1 framing is read: a wrapped key whose version byte isn't 0x01
    /// is rejected, not decrypted as V0 without the AAD.
    #[test]
    fn rejects_v0_framing() {
        let (seed, pk) = xwing_keypair_from_master_key(&master(0x01)).unwrap();
        let w = wrap_key_xwing(&ITEM_KEY, &pk, GRANT).unwrap();
        let mut v0 = w.wrapped_key.clone();
        v0[NONCE_LEN] = 0x00;
        assert_rejected(&seed, &w.kem_ciphertext, &v0, GRANT);
    }

    #[test]
    fn rejects_bad_lengths() {
        let (seed, pk) = xwing_keypair_from_master_key(&master(0x01)).unwrap();
        let w = wrap_key_xwing(&ITEM_KEY, &pk, GRANT).unwrap();
        assert_rejected(&seed, &w.kem_ciphertext[..1119], &w.wrapped_key, GRANT);
        assert_rejected(&seed, &w.kem_ciphertext, &w.wrapped_key[..NONCE_LEN], GRANT);
        assert_rejected(&seed, &[], &[], GRANT);
        assert!(wrap_key_xwing(&ITEM_KEY, &pk[..1215], GRANT).is_err());
        assert!(wrap_key_xwing(&ITEM_KEY, &[0u8; 32], GRANT).is_err());
    }

    /// A wrap made by vault-wasm in Node opens here, and the public key the
    /// browser derives is the one Rust derives. See testdata/xwing/README.md.
    #[test]
    fn wasm_wrap_opens_in_rust() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("testdata/xwing/wasm_wrap.json")).unwrap();
        let field = |k: &str| unhex(v[k].as_str().unwrap());
        let mk = MasterKey::from_bytes(field("master_key").try_into().unwrap());
        let (seed, pk) = xwing_keypair_from_master_key(&mk).unwrap();
        assert_eq!(pk, field("public_key"));

        let ctx = WrapContext::Grant {
            target_id: v["context_id"].as_str().unwrap(),
        };
        assert_eq!(v["context_kind"], "grant");
        let key =
            unwrap_key_xwing(&seed, &field("kem_ciphertext"), &field("wrapped_key"), ctx).unwrap();
        assert_eq!(key.as_slice(), field("item_key").as_slice());
    }

    /// A collection grant wrapped by vault-wasm, with sub-keys, opens here.
    #[test]
    fn wasm_grant_with_sub_keys_opens_in_rust() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("testdata/xwing/wasm_wrap.json")).unwrap();
        let mk =
            MasterKey::from_bytes(unhex(v["master_key"].as_str().unwrap()).try_into().unwrap());
        let seed = xwing_seed_from_master_key(&mk).unwrap();
        let g = &v["grant"];
        let field = |k: &str| unhex(g[k].as_str().unwrap());
        let target = g["target_id"].as_str().unwrap();
        let (main, sub) = unwrap_grant_xwing(
            &seed,
            &field("kem_ciphertext"),
            &field("wrapped_key"),
            target,
        )
        .unwrap();
        assert_eq!(main.as_slice(), field("main_key").as_slice());
        let entries = g["sub_keys"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        for e in entries {
            let item_id = e["item_id"].as_str().unwrap();
            let label = match e["label"].as_str().unwrap() {
                "item" => SubKeyLabel::Item { item_id },
                "item-file" => SubKeyLabel::ItemFile { item_id },
                other => panic!("unexpected label {other}"),
            };
            let key = sub
                .unwrap(&unhex(e["wrapped"].as_str().unwrap()), label)
                .unwrap();
            assert_eq!(key.as_slice(), unhex(e["key"].as_str().unwrap()).as_slice());
        }
    }

    #[test]
    fn alg_name_matches_recipient_algorithm() {
        let tag = serde_json::to_string(&crate::envelope::RecipientAlgorithm::XWing06).unwrap();
        assert_eq!(tag, format!("\"{XWING_ALG}\""));
    }

    #[test]
    fn public_key_validation() {
        let (_, pk) = xwing_keypair_from_master_key(&master(0x01)).unwrap();
        assert!(is_valid_public_key(&pk));
        assert!(!is_valid_public_key(&pk[..1215]));
        assert!(!is_valid_public_key(&[]));
        // An ML-KEM coefficient of 0xFFF is not reduced mod q = 3329.
        let mut bad = pk.clone();
        bad[0] = 0xFF;
        bad[1] |= 0x0F;
        assert!(!is_valid_public_key(&bad));
    }

    fn sub_keys_for(target_id: &str) -> (MasterKey, XWingWrapped, GrantSubKeys) {
        let mk = master(0x05);
        let (_, pk) = xwing_keypair_from_master_key(&mk).unwrap();
        let (w, sub) = wrap_grant_xwing(&ITEM_KEY, &pk, target_id).unwrap();
        (mk, w, sub)
    }

    /// A collection grant: one encapsulation, the collection key as the main
    /// key, and each item's key and file key as sub-keys.
    #[test]
    fn grant_sub_keys_round_trip() {
        let (mk, w, sub) = sub_keys_for("group-1");
        let file_key = [0x11; KEY_LEN];
        let a_key = [0x22; KEY_LEN];
        let a_file = [0x33; KEY_LEN];
        let b_key = [0x44; KEY_LEN];
        let file = sub.wrap(&file_key, SubKeyLabel::File).unwrap();
        let a = sub
            .wrap(&a_key, SubKeyLabel::Item { item_id: "a" })
            .unwrap();
        let af = sub
            .wrap(&a_file, SubKeyLabel::ItemFile { item_id: "a" })
            .unwrap();
        let b = sub
            .wrap(&b_key, SubKeyLabel::Item { item_id: "b" })
            .unwrap();
        for wrapped in [&file, &a, &af, &b] {
            assert_eq!(wrapped.len(), XWING_WRAPPED_KEY_LEN);
        }

        let seed = xwing_seed_from_master_key(&mk).unwrap();
        let (main, opened) =
            unwrap_grant_xwing(&seed, &w.kem_ciphertext, &w.wrapped_key, "group-1").unwrap();
        assert_eq!(*main, ITEM_KEY);
        assert_eq!(*opened.unwrap(&file, SubKeyLabel::File).unwrap(), file_key);
        assert_eq!(
            *opened
                .unwrap(&a, SubKeyLabel::Item { item_id: "a" })
                .unwrap(),
            a_key
        );
        assert_eq!(
            *opened
                .unwrap(&af, SubKeyLabel::ItemFile { item_id: "a" })
                .unwrap(),
            a_file
        );
        assert_eq!(
            *opened
                .unwrap(&b, SubKeyLabel::Item { item_id: "b" })
                .unwrap(),
            b_key
        );
    }

    /// The main wrap is the plain grant wrap, so either unwrap opens it.
    #[test]
    fn grant_main_key_is_a_plain_grant_wrap() {
        let (mk, w, _) = sub_keys_for("item-1");
        let seed = xwing_seed_from_master_key(&mk).unwrap();
        let ctx = WrapContext::Grant {
            target_id: "item-1",
        };
        assert_eq!(
            *unwrap_key_xwing(&seed, &w.kem_ciphertext, &w.wrapped_key, ctx).unwrap(),
            ITEM_KEY
        );
    }

    /// A sub-key opens only under its own label: not as another item, not as
    /// the item's file key, and not as the grant's main key.
    #[test]
    fn grant_sub_keys_reject_wrong_label() {
        let (mk, w, sub) = sub_keys_for("group-1");
        let a = sub
            .wrap(&[0x22; KEY_LEN], SubKeyLabel::Item { item_id: "a" })
            .unwrap();
        let seed = xwing_seed_from_master_key(&mk).unwrap();
        let (_, opened) =
            unwrap_grant_xwing(&seed, &w.kem_ciphertext, &w.wrapped_key, "group-1").unwrap();
        for label in [
            SubKeyLabel::Item { item_id: "b" },
            SubKeyLabel::ItemFile { item_id: "a" },
            SubKeyLabel::File,
        ] {
            assert!(opened.unwrap(&a, label).is_err());
        }
        assert!(unwrap_grant_xwing(&seed, &w.kem_ciphertext, &a, "group-1").is_err());
    }

    /// A sub-key moved to another grant, even one to the same recipient for
    /// the same target, doesn't open: each encapsulation has its own root.
    #[test]
    fn grant_sub_keys_are_per_grant() {
        let (mk, w1, sub1) = sub_keys_for("group-1");
        let (_, pk) = xwing_keypair_from_master_key(&mk).unwrap();
        let (w2, _) = wrap_grant_xwing(&ITEM_KEY, &pk, "group-1").unwrap();
        let a = sub1
            .wrap(&[0x22; KEY_LEN], SubKeyLabel::Item { item_id: "a" })
            .unwrap();
        let seed = xwing_seed_from_master_key(&mk).unwrap();

        let (_, other) =
            unwrap_grant_xwing(&seed, &w2.kem_ciphertext, &w2.wrapped_key, "group-1").unwrap();
        assert!(other
            .unwrap(&a, SubKeyLabel::Item { item_id: "a" })
            .is_err());

        // Same encapsulation, but opened under another target: the main key
        // fails first.
        assert!(unwrap_grant_xwing(&seed, &w1.kem_ciphertext, &w1.wrapped_key, "group-2").is_err());
    }

    #[test]
    fn grant_sub_keys_reject_tampering() {
        let (mk, w, sub) = sub_keys_for("group-1");
        let file = sub.wrap(&[0x11; KEY_LEN], SubKeyLabel::File).unwrap();
        let seed = xwing_seed_from_master_key(&mk).unwrap();
        let (_, opened) =
            unwrap_grant_xwing(&seed, &w.kem_ciphertext, &w.wrapped_key, "group-1").unwrap();
        for i in [0, NONCE_LEN, NONCE_LEN + 1, file.len() - 1] {
            let mut t = file.clone();
            t[i] ^= 1;
            assert!(opened.unwrap(&t, SubKeyLabel::File).is_err());
        }
        assert!(opened
            .unwrap(&file[..NONCE_LEN], SubKeyLabel::File)
            .is_err());
    }

    #[test]
    fn context_strings() {
        assert_eq!(WrapContext::Grant { target_id: "t" }.as_string(), "grant:t");
        assert_eq!(WrapContext::Will { user_id: "u" }.as_string(), "will:u");
        assert_eq!(WrapContext::Inbox { inbox_id: "i" }.as_string(), "inbox:i");
        assert_eq!(
            GRANT.aad(),
            b"xwing-06:grant:6f1c2d3e-0000-4000-8000-000000000001"
        );
    }

    /// HKDF-SHA256(ikm = [0x01; 32], salt = none, info = "vault-xwing-seed-v1"),
    /// computed independently with Python's hmac and hashlib.
    const PINNED_SEED_HEX: &str =
        "99de9dfc01ba85f1a0eb18e85f4926472c0e51ad9f0c1aaa47951e11157f157d";
}
