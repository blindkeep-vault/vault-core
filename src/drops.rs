use hkdf::Hkdf;
use hmac::Hmac;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::crypto::CryptoError;

/// Normalize a mnemonic: lowercase, single-space separated.
pub fn normalize_mnemonic(m: &str) -> String {
    m.split_whitespace()
        .map(|w| w.to_lowercase())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Derive a hex-encoded lookup key from a mnemonic using HKDF-SHA256.
pub fn derive_drop_lookup_key(mnemonic: &str) -> String {
    let hkdf = Hkdf::<Sha256>::new(Some(b"vault-drop"), mnemonic.as_bytes());
    let mut out = [0u8; 32];
    hkdf.expand(b"lookup", &mut out)
        .expect("HKDF expand failed");
    hex::encode(out)
}

/// Derive a 32-byte wrapping key from a mnemonic using PBKDF2-HMAC-SHA512.
/// v1: 2048 iterations, v2+: 600,000 iterations.
pub fn derive_drop_wrapping_key(mnemonic: &str, version: i32) -> Zeroizing<[u8; 32]> {
    let iterations = if version >= 2 { 600_000 } else { 2048 };
    let mut out = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2::<Hmac<Sha512>>(mnemonic.as_bytes(), b"vault-drop", iterations, out.as_mut())
        .expect("PBKDF2 failed");
    out
}

// --- Drop wire format (#266) ---
//
// Anonymous drops are written by four clients, and until #266 each had
// its own framing, so none of them could open another's drops. vault-core
// is now the one implementation: vault-cli and vault-python call it
// directly, vault-ui through vault-wasm and vault-mobile through its FFI.
//
// The canonical format is the one vault-ui wrote, because it created most
// of the drops in existence. Both the blob and the wrapped key use the V1
// concatenated framing every other vault-core blob uses:
//
//     0x01 || nonce(24) || 0x01 || AEAD ciphertext
//
// with an empty AAD. The blob plaintext is padded with
// `padding::pad_plaintext`. Neither key is reused for anything else (the
// drop key is fresh per drop, the wrapping key is derived from a
// per-drop mnemonic), so AAD would add no context binding here.
//
// The readers also accept the formats older clients wrote, because old
// vault-cli and vault-mobile builds keep writing them for as long as
// people run them. Trying each candidate framing in turn is safe:
// XChaCha20-Poly1305 authenticates, so a blob parsed with the wrong
// framing fails to decrypt rather than yielding wrong plaintext.

/// The framing byte that opens a canonical drop blob or wrapped key, and
/// the version byte that opens its ciphertext.
const DROP_V1: u8 = 0x01;
/// AAD of the legacy vault-cli drop blob.
const LEGACY_CLI_BLOB_AAD: &[u8] = b"drop-blob";
/// AAD of the legacy vault-core wrapped drop key.
const LEGACY_WRAP_AAD: &[u8] = b"drop-wrap";

/// Encrypt under `key` in the canonical drop framing.
fn seal_canonical(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    crate::crypto::encrypt_concat_v1(key, plaintext, b"")
}

/// Decrypt the canonical framing. Requires both version bytes, so a blob
/// in another framing never reaches the AEAD on this path.
fn open_canonical(key: &[u8; 32], data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    crate::crypto::decrypt_concat_v1(key, data, b"").ok()
}

/// Decrypt `nonce(24) || 0x01 || ciphertext` with `aad`: the framing of
/// the legacy vault-cli blob and the legacy vault-core wrapped key.
fn open_legacy_nonce_first(key: &[u8; 32], data: &[u8], aad: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if data.len() <= 25 || data[24] != DROP_V1 {
        return None;
    }
    crate::crypto::decrypt_item_auto(key, &data[24..], &data[..24], aad).ok()
}

/// Encrypt a drop payload into the canonical drop blob. Pads first, so
/// callers pass the plain envelope.
pub fn encrypt_drop_blob(drop_key: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
    seal_canonical(drop_key, &crate::padding::pad_plaintext(payload))
}

/// Why [`decrypt_drop_blob`] failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DropBlobError {
    /// No known framing authenticated under this key: wrong key, or a
    /// blob that is corrupt or was tampered with.
    #[error("decryption failed")]
    Decryption,
    /// The blob authenticated but its padding didn't parse. Only a writer
    /// bug or a corrupt payload gets here.
    #[error("padding invalid: {0}")]
    Padding(crate::padding::PadError),
}

/// Decrypt a drop blob and remove its padding.
///
/// Accepts, in order:
///
/// 1. the canonical framing (see the module notes), padded. Written by
///    vault-ui, and by every client from #266 on.
/// 2. legacy vault-mobile: `0x01 || nonce(24) || ciphertext`, with the
///    ciphertext's own version byte stripped, an empty AAD, and **no
///    padding**, so the plaintext is returned as is.
/// 3. legacy vault-cli: `nonce(24) || 0x01 || ciphertext`, AAD
///    `drop-blob`, padded.
///
/// Padding is checked strictly wherever the writer padded. A drop key is
/// fresh per drop, so a blob that authenticates was produced by one of
/// these writers, and a bad length prefix means corruption rather than a
/// legacy unpadded cohort.
pub fn decrypt_drop_blob(
    drop_key: &[u8; 32],
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, DropBlobError> {
    let strict_unpad = |padded: Zeroizing<Vec<u8>>| {
        crate::padding::unpad(&padded)
            .map(|plain| Zeroizing::new(plain.to_vec()))
            .map_err(DropBlobError::Padding)
    };
    if let Some(padded) = open_canonical(drop_key, blob) {
        return strict_unpad(padded);
    }
    if blob.len() > 25 && blob[0] == DROP_V1 {
        if let Ok(plain) = crate::crypto::decrypt_item(drop_key, &blob[25..], &blob[1..25]) {
            return Ok(plain);
        }
    }
    if let Some(padded) = open_legacy_nonce_first(drop_key, blob, LEGACY_CLI_BLOB_AAD) {
        return strict_unpad(padded);
    }
    Err(DropBlobError::Decryption)
}

/// A claimed drop or dead-drop inbox submission, opened (#331).
#[derive(Debug)]
pub struct DropItem {
    /// The sender's filename, or `drop-<id prefix>` when the envelope
    /// names none.
    pub name: String,
    /// The sender's MIME type, when the envelope carries one.
    pub mime_type: Option<String>,
    /// The file bytes.
    pub data: Zeroizing<Vec<u8>>,
}

/// Open a vault item whose `source` is `drop` (a claimed anonymous drop)
/// or `inbox` (a dead-drop inbox submission).
///
/// Claiming copies the drop's blob into the item unchanged, so the item's
/// blob is in the drop format, not the item format: it decrypts with
/// [`decrypt_drop_blob`] under the item key, and the plaintext is the
/// binary envelope `[u32 BE meta len][JSON meta][file bytes]` rather than
/// a JSON item envelope. Clients that read every item as JSON skipped
/// these items silently, so they listed as "Untitled" or not at all
/// (#331). `fallback_id` (normally the item id) names the file when the
/// envelope doesn't.
pub fn decrypt_drop_item(
    item_key: &[u8; 32],
    blob: &[u8],
    fallback_id: &str,
) -> Result<DropItem, DropBlobError> {
    let plain = decrypt_drop_blob(item_key, blob)?;
    let (name, data) = crate::envelope::parse_envelope(&plain, fallback_id);
    let mime_type = crate::envelope::envelope_meta(&plain)
        .and_then(|meta| meta["type"].as_str().map(str::to_string))
        .filter(|t| !t.is_empty());
    Ok(DropItem {
        name,
        mime_type,
        data: Zeroizing::new(data.to_vec()),
    })
}

/// Wrap a 32-byte drop key under the mnemonic-derived wrapping key, in
/// the canonical drop framing.
pub fn wrap_drop_key(wrapping_key: &[u8; 32], drop_key: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
    seal_canonical(wrapping_key, drop_key)
}

/// Unwrap a drop key. Accepts the canonical framing, and the legacy
/// vault-core framing `nonce(24) || 0x01 || ciphertext` with AAD
/// `drop-wrap` that vault-cli, vault-mobile and vault-python wrote before
/// #266.
pub fn unwrap_drop_key(
    wrapping_key: &[u8; 32],
    wrapped: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if wrapped.len() < 25 {
        return Err(CryptoError::InvalidKeyLength);
    }
    let plain = open_canonical(wrapping_key, wrapped)
        .or_else(|| open_legacy_nonce_first(wrapping_key, wrapped, LEGACY_WRAP_AAD))
        .ok_or(CryptoError::DecryptionFailed)?;
    if plain.len() != 32 {
        return Err(CryptoError::InvalidKeyLength);
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    bytes.copy_from_slice(&plain);
    Ok(bytes)
}

/// Derive a 32-byte wrapping key from a mnemonic for wills using PBKDF2-HMAC-SHA512.
/// v1: 2048 iterations, v2+: 600,000 iterations. Salt: `vault-will`.
pub fn derive_will_wrapping_key(mnemonic: &str, version: i32) -> Zeroizing<[u8; 32]> {
    let iterations = if version >= 2 { 600_000 } else { 2048 };
    let mut out = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2::<Hmac<Sha512>>(mnemonic.as_bytes(), b"vault-will", iterations, out.as_mut())
        .expect("PBKDF2 failed");
    out
}

/// Derive a hex-encoded lookup key from a mnemonic for wills using HKDF-SHA256.
/// Salt: `vault-will`, info: `lookup`.
pub fn derive_will_lookup_key(mnemonic: &str) -> String {
    let hkdf = Hkdf::<Sha256>::new(Some(b"vault-will"), mnemonic.as_bytes());
    let mut out = [0u8; 32];
    hkdf.expand(b"lookup", &mut out)
        .expect("HKDF expand failed");
    hex::encode(out)
}

/// Derive recovery wrapping + auth keys from a mnemonic.
///
/// Uses PBKDF2-HMAC-SHA512 (512-bit output) for the wrapping key,
/// then HKDF-SHA256 with info `vault-recovery-auth` for the auth key.
///
/// - v1: 2048 iterations, salt `mnemonic`
/// - v2: 2048 iterations, salt `vault-recovery`
/// - v3+: 600,000 iterations, salt `vault-recovery`
pub fn derive_recovery_keys(
    mnemonic: &str,
    version: i32,
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let salt: &[u8] = if version <= 1 {
        b"mnemonic"
    } else {
        b"vault-recovery"
    };
    let iterations = if version >= 3 { 600_000 } else { 2048 };

    let mut derived = Zeroizing::new([0u8; 64]);
    pbkdf2::pbkdf2::<Hmac<Sha512>>(mnemonic.as_bytes(), salt, iterations, derived.as_mut())
        .expect("PBKDF2 failed");

    let mut wrapping_key = Zeroizing::new([0u8; 32]);
    wrapping_key.copy_from_slice(&derived[..32]);

    // Derive auth key via HKDF-SHA256 (empty salt matches WebCrypto behaviour)
    let hkdf = Hkdf::<Sha256>::new(Some(&[]), &wrapping_key[..]);
    let mut auth_key = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"vault-recovery-auth", auth_key.as_mut())
        .expect("HKDF expand failed");

    (wrapping_key, auth_key)
}

/// Validate a BIP39 mnemonic (word-list + checksum).
/// The mnemonic should be normalized first via [`normalize_mnemonic`].
pub fn validate_bip39_mnemonic(mnemonic: &str) -> bool {
    bip39::Mnemonic::parse_normalized(mnemonic).is_ok()
}

/// Generate a BIP39 mnemonic (128-bit entropy, 12 words).
pub fn generate_bip39_mnemonic() -> String {
    use rand::RngCore;
    let mut entropy = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut entropy);
    bip39::Mnemonic::from_entropy(&entropy)
        .expect("mnemonic generation failed")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decrypt_drop_item_opens_a_claimed_drop() {
        let key = [4u8; 32];
        let envelope =
            crate::envelope::build_envelope("report.pdf", b"%PDF-1.7", "application/pdf");
        let blob = encrypt_drop_blob(&key, &envelope).unwrap();
        let item = decrypt_drop_item(&key, &blob, "0123456789").unwrap();
        assert_eq!(item.name, "report.pdf");
        assert_eq!(item.mime_type.as_deref(), Some("application/pdf"));
        assert_eq!(&item.data[..], b"%PDF-1.7");
    }

    #[test]
    fn decrypt_drop_item_names_an_unnamed_file_after_the_item() {
        let key = [4u8; 32];
        let blob = encrypt_drop_blob(&key, b"no envelope here").unwrap();
        let item = decrypt_drop_item(&key, &blob, "abcdef0123").unwrap();
        assert_eq!(item.name, "drop-abcdef01");
        assert_eq!(item.mime_type, None);
        assert_eq!(&item.data[..], b"no envelope here");
    }

    #[test]
    fn decrypt_drop_item_rejects_an_item_format_blob() {
        // An ordinary item blob (AAD item:<user>) is not a drop.
        let key = [4u8; 32];
        let blob = crate::crypto::encrypt_concat_v1(&key, b"{}", b"item:u1").unwrap();
        assert!(decrypt_drop_item(&key, &blob, "x").is_err());
    }

    #[test]
    fn normalize_mnemonic_trims_and_lowercases() {
        assert_eq!(
            normalize_mnemonic("  Hello   World  FOO  "),
            "hello world foo"
        );
        assert_eq!(normalize_mnemonic("single"), "single");
        assert_eq!(normalize_mnemonic(""), "");
    }

    #[test]
    fn derive_drop_lookup_key_deterministic() {
        let key1 = derive_drop_lookup_key("test mnemonic");
        let key2 = derive_drop_lookup_key("test mnemonic");
        assert_eq!(key1, key2);
        assert_eq!(key1.len(), 64); // hex-encoded 32 bytes

        // Different mnemonic → different key
        let key3 = derive_drop_lookup_key("other mnemonic");
        assert_ne!(key1, key3);
    }

    #[test]
    fn derive_drop_wrapping_key_version_difference() {
        let v1 = derive_drop_wrapping_key("test words", 1);
        let v2 = derive_drop_wrapping_key("test words", 2);
        assert_ne!(v1, v2); // Different iteration counts
    }

    #[test]
    fn wrap_unwrap_drop_key_roundtrip() {
        let wrapping_key = [0x42u8; 32];
        let drop_key = [0xABu8; 32];
        let wrapped = wrap_drop_key(&wrapping_key, &drop_key).unwrap();
        let recovered = unwrap_drop_key(&wrapping_key, &wrapped).unwrap();
        assert_eq!(*recovered, drop_key);
    }

    // --- #266: the drop wire format ---

    /// The canonical blob is `0x01 || nonce || 0x01 || ct` over the padded
    /// payload, the exact bytes vault-ui's `encryptAndConcatV1` produced,
    /// so every vault-ui drop already in storage reads back.
    #[test]
    fn drop_blob_roundtrip_in_canonical_framing() {
        let key = [7u8; 32];
        let payload = b"envelope bytes";
        let blob = encrypt_drop_blob(&key, payload).unwrap();
        assert_eq!(blob[0], 0x01, "framing version byte");
        assert_eq!(blob[25], 0x01, "ciphertext version byte");
        let padded_len = crate::padding::pad_plaintext(payload).len();
        assert_eq!(
            blob.len(),
            1 + 24 + 1 + padded_len + 16,
            "padded before sealing"
        );
        assert_eq!(&decrypt_drop_blob(&key, &blob).unwrap()[..], payload);
    }

    /// A blob built the way vault-ui built it before #266, independently
    /// of `encrypt_drop_blob`.
    #[test]
    fn drop_blob_reads_pre_266_vault_ui_blob() {
        let key = [8u8; 32];
        let payload = b"from the browser";
        let enc =
            crate::crypto::encrypt_item_v1(&key, &crate::padding::pad_plaintext(payload), b"")
                .unwrap();
        let mut blob = vec![0x01];
        blob.extend_from_slice(&enc.nonce);
        blob.extend_from_slice(&enc.ciphertext);
        assert_eq!(&decrypt_drop_blob(&key, &blob).unwrap()[..], payload);
    }

    /// vault-cli before #266: `nonce || 0x01 || ct`, AAD `drop-blob`.
    fn legacy_cli_blob(key: &[u8; 32], payload: &[u8]) -> (Vec<u8>, [u8; 24]) {
        let enc = crate::crypto::encrypt_item_v1(
            key,
            &crate::padding::pad_plaintext(payload),
            b"drop-blob",
        )
        .unwrap();
        let mut blob = enc.nonce.to_vec();
        blob.extend_from_slice(&enc.ciphertext);
        (blob, enc.nonce)
    }

    #[test]
    fn drop_blob_reads_legacy_vault_cli_blob() {
        let key = [9u8; 32];
        let (blob, _) = legacy_cli_blob(&key, b"from the cli");
        assert_eq!(
            &decrypt_drop_blob(&key, &blob).unwrap()[..],
            b"from the cli"
        );
    }

    /// A legacy vault-cli blob whose random nonce starts with 0x01 looks
    /// like the vault-mobile framing at byte 0. The mobile attempt must
    /// fail to authenticate and fall through, not swallow it.
    #[test]
    fn drop_blob_reads_legacy_vault_cli_blob_whose_nonce_starts_with_0x01() {
        let key = [10u8; 32];
        let blob = (0..10_000)
            .map(|_| legacy_cli_blob(&key, b"ambiguous cli"))
            .find(|(_, nonce)| nonce[0] == 0x01)
            .expect("1 in 256 nonces start with 0x01")
            .0;
        assert_eq!(
            &decrypt_drop_blob(&key, &blob).unwrap()[..],
            b"ambiguous cli"
        );
    }

    /// vault-mobile before #266: `0x01 || nonce || raw_aead` with the
    /// ciphertext's version byte stripped, empty AAD, no padding.
    fn legacy_mobile_blob(key: &[u8; 32], payload: &[u8]) -> Vec<u8> {
        let enc = crate::crypto::encrypt_item_v1(key, payload, b"").unwrap();
        let mut blob = vec![0x01];
        blob.extend_from_slice(&enc.nonce);
        blob.extend_from_slice(&enc.ciphertext[1..]);
        blob
    }

    #[test]
    fn drop_blob_reads_legacy_vault_mobile_blob_unpadded() {
        let key = [11u8; 32];
        let blob = legacy_mobile_blob(&key, b"from the phone");
        assert_eq!(
            &decrypt_drop_blob(&key, &blob).unwrap()[..],
            b"from the phone"
        );
    }

    /// A legacy mobile blob whose raw ciphertext starts with 0x01 passes
    /// the canonical framing check. The canonical attempt must fail to
    /// authenticate and fall through to the mobile one.
    #[test]
    fn drop_blob_reads_legacy_vault_mobile_blob_whose_ciphertext_starts_with_0x01() {
        let key = [12u8; 32];
        let blob = (0..10_000)
            .map(|_| legacy_mobile_blob(&key, b"ambiguous phone"))
            .find(|b| b[25] == 0x01)
            .expect("1 in 256 ciphertexts start with 0x01");
        assert_eq!(
            &decrypt_drop_blob(&key, &blob).unwrap()[..],
            b"ambiguous phone"
        );
    }

    #[test]
    fn drop_blob_wrong_key_is_a_decryption_error() {
        let blob = encrypt_drop_blob(&[1u8; 32], b"secret").unwrap();
        assert_eq!(
            decrypt_drop_blob(&[2u8; 32], &blob),
            Err(DropBlobError::Decryption)
        );
    }

    /// A canonical blob that authenticates but wasn't padded is corrupt,
    /// not legacy: no writer of the canonical framing skips padding.
    #[test]
    fn drop_blob_bad_padding_is_a_padding_error() {
        let key = [13u8; 32];
        let blob = seal_canonical(&key, &[0xff; 40]).unwrap();
        assert!(matches!(
            decrypt_drop_blob(&key, &blob),
            Err(DropBlobError::Padding(_))
        ));
    }

    #[test]
    fn wrap_drop_key_uses_canonical_framing() {
        let wrapped = wrap_drop_key(&[3u8; 32], &[4u8; 32]).unwrap();
        assert_eq!(wrapped.len(), 1 + 24 + 1 + 32 + 16);
        assert_eq!((wrapped[0], wrapped[25]), (0x01, 0x01));
    }

    /// vault-core before #266 (so vault-cli, vault-mobile, vault-python):
    /// `nonce || 0x01 || ct`, AAD `drop-wrap`.
    #[test]
    fn unwrap_drop_key_reads_legacy_vault_core_wrap() {
        let wrapping_key = [5u8; 32];
        let drop_key = [6u8; 32];
        let enc = crate::crypto::encrypt_item_v1(&wrapping_key, &drop_key, b"drop-wrap").unwrap();
        let mut wrapped = enc.nonce.to_vec();
        wrapped.extend_from_slice(&enc.ciphertext);
        assert_eq!(*unwrap_drop_key(&wrapping_key, &wrapped).unwrap(), drop_key);
    }

    /// vault-ui before #266 wrapped with its own `encryptAndConcatV1`,
    /// which is the canonical framing.
    #[test]
    fn unwrap_drop_key_reads_pre_266_vault_ui_wrap() {
        let wrapping_key = [14u8; 32];
        let drop_key = [15u8; 32];
        let enc = crate::crypto::encrypt_item_v1(&wrapping_key, &drop_key, b"").unwrap();
        let mut wrapped = vec![0x01];
        wrapped.extend_from_slice(&enc.nonce);
        wrapped.extend_from_slice(&enc.ciphertext);
        assert_eq!(*unwrap_drop_key(&wrapping_key, &wrapped).unwrap(), drop_key);
    }

    #[test]
    fn unwrap_drop_key_too_short() {
        let wrapping_key = [0u8; 32];
        let err = unwrap_drop_key(&wrapping_key, &[0u8; 10]);
        assert!(err.is_err());
    }

    #[test]
    fn generate_bip39_mnemonic_produces_12_words() {
        let mnemonic = generate_bip39_mnemonic();
        let words: Vec<&str> = mnemonic.split_whitespace().collect();
        assert_eq!(words.len(), 12);
    }

    #[test]
    fn derive_will_wrapping_key_deterministic_and_versioned() {
        let v1 = derive_will_wrapping_key("test words", 1);
        let v2 = derive_will_wrapping_key("test words", 2);
        assert_ne!(v1, v2); // Different iteration counts

        let v1b = derive_will_wrapping_key("test words", 1);
        assert_eq!(v1, v1b); // Deterministic
    }

    #[test]
    fn derive_will_wrapping_key_differs_from_drop() {
        let will = derive_will_wrapping_key("test words", 2);
        let drop = derive_drop_wrapping_key("test words", 2);
        assert_ne!(will, drop); // Different salts
    }

    #[test]
    fn derive_will_lookup_key_deterministic() {
        let key1 = derive_will_lookup_key("test mnemonic");
        let key2 = derive_will_lookup_key("test mnemonic");
        assert_eq!(key1, key2);
        assert_eq!(key1.len(), 64); // hex-encoded 32 bytes

        let key3 = derive_will_lookup_key("other mnemonic");
        assert_ne!(key1, key3);
    }

    #[test]
    fn derive_will_lookup_key_differs_from_drop() {
        let will = derive_will_lookup_key("test mnemonic");
        let drop = derive_drop_lookup_key("test mnemonic");
        assert_ne!(will, drop); // Different salts
    }

    #[test]
    fn derive_recovery_keys_version_differences() {
        let (wk1, ak1) = derive_recovery_keys("test phrase", 1);
        let (wk2, ak2) = derive_recovery_keys("test phrase", 2);
        let (wk3, ak3) = derive_recovery_keys("test phrase", 3);

        // v1 uses different salt from v2/v3
        assert_ne!(wk1, wk2);
        // v2 and v3 use same salt but different iterations
        assert_ne!(wk2, wk3);
        // Auth keys derived from different wrapping keys are different
        assert_ne!(ak1, ak2);
        assert_ne!(ak2, ak3);
    }

    #[test]
    fn derive_recovery_keys_deterministic() {
        let (wk1, ak1) = derive_recovery_keys("test phrase", 3);
        let (wk2, ak2) = derive_recovery_keys("test phrase", 3);
        assert_eq!(wk1, wk2);
        assert_eq!(ak1, ak2);
    }

    #[test]
    fn validate_bip39_mnemonic_valid() {
        let mnemonic = generate_bip39_mnemonic();
        assert!(validate_bip39_mnemonic(&mnemonic));
    }

    #[test]
    fn validate_bip39_mnemonic_invalid() {
        assert!(!validate_bip39_mnemonic("not a valid mnemonic at all nope"));
        assert!(!validate_bip39_mnemonic(""));
        assert!(!validate_bip39_mnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon wrong"));
    }
}
