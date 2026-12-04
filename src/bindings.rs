//! Shared binding implementations for vault-wasm and vault-mobile.
//!
//! Every function here returns `Result<T, String>` (or a plain value for
//! infallible operations) so that each platform only needs to map
//! `String` -> its own error type (`JsError` / `anyhow` / etc.).
//!
//! By centralising all validation, key conversion, and vault-core calls
//! here we eliminate near-identical wrapper code on both sides.

use crate::crypto::{self, MasterKey};
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Validate a byte slice is exactly 32 bytes and convert to array.
pub fn bytes_to_key32(bytes: &[u8], name: &str) -> Result<[u8; 32], String> {
    if bytes.len() != 32 {
        return Err(format!("{name} must be 32 bytes, got {}", bytes.len()));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(bytes);
    Ok(arr)
}

/// Validate a byte slice is exactly 64 bytes and convert to array.
pub fn bytes_to_arr64(bytes: &[u8], name: &str) -> Result<[u8; 64], String> {
    if bytes.len() != 64 {
        return Err(format!("{name} must be 64 bytes, got {}", bytes.len()));
    }
    let mut arr = [0u8; 64];
    arr.copy_from_slice(bytes);
    Ok(arr)
}

/// Create a [`MasterKey`] from a byte slice.
pub fn mk_from_bytes(bytes: &[u8]) -> Result<MasterKey, String> {
    let arr = bytes_to_key32(bytes, "master key")?;
    Ok(MasterKey::from_bytes(arr))
}

// ---------------------------------------------------------------------------
// Key derivation
// ---------------------------------------------------------------------------

pub fn derive_key_impl(password: &str, salt: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    crypto::derive_master_key(password.as_bytes(), salt)
        .map(|k| Zeroizing::new(k.as_bytes().to_vec()))
        .map_err(|e| e.to_string())
}

pub fn derive_key_legacy_impl(password: &str, salt: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    crypto::derive_master_key_legacy(password.as_bytes(), salt)
        .map(|k| Zeroizing::new(k.as_bytes().to_vec()))
        .map_err(|e| e.to_string())
}

pub fn derive_subkey_impl(master_key: &[u8], info: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let master = mk_from_bytes(master_key)?;
    crypto::derive_subkey(&master, info.as_bytes())
        .map(|k| Zeroizing::new(k.to_vec()))
        .map_err(|e| e.to_string())
}

pub fn derive_subkey_salted_impl(
    master_key: &[u8],
    salt: &[u8],
    info: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let master = mk_from_bytes(master_key)?;
    crypto::derive_subkey_salted(&master, salt, info.as_bytes())
        .map(|k| Zeroizing::new(k.to_vec()))
        .map_err(|e| e.to_string())
}

#[allow(clippy::type_complexity)]
pub fn derive_api_key_keys_impl(
    secret: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>), String> {
    let s = bytes_to_key32(secret, "secret")?;
    let (wk, ak) = crypto::derive_api_key_keys(&s).map_err(|e| e.to_string())?;
    Ok((Zeroizing::new(wk.to_vec()), Zeroizing::new(ak.to_vec())))
}

// ---------------------------------------------------------------------------
// Key generation
// ---------------------------------------------------------------------------

pub fn generate_keypair_impl() -> (Zeroizing<Vec<u8>>, Vec<u8>) {
    let (private_key, public_key) = crypto::generate_x25519_keypair();
    (Zeroizing::new(private_key.to_vec()), public_key.to_vec())
}

pub fn generate_random_key_impl() -> Zeroizing<Vec<u8>> {
    use rand::RngCore;
    let mut key = Zeroizing::new(vec![0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut key);
    key
}

// ---------------------------------------------------------------------------
// Symmetric encryption
// ---------------------------------------------------------------------------

pub fn decrypt_impl(
    key: &[u8],
    ciphertext: &[u8],
    nonce: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let key_arr = bytes_to_key32(key, "key")?;
    crypto::decrypt_item(&key_arr, ciphertext, nonce).map_err(|e| e.to_string())
}

/// Encrypt with AAD (V1 format). Returns (ciphertext, nonce).
pub fn encrypt_v1_impl(
    key: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let key_arr = bytes_to_key32(key, "key")?;
    let payload = crypto::encrypt_item_v1(&key_arr, plaintext, aad).map_err(|e| e.to_string())?;
    Ok((payload.ciphertext, payload.nonce.to_vec()))
}

pub fn decrypt_auto_impl(
    key: &[u8],
    ciphertext: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let key_arr = bytes_to_key32(key, "key")?;
    crypto::decrypt_item_auto(&key_arr, ciphertext, nonce, aad).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Asymmetric key unwrap (V0). The V0 *wrap* shim was removed in #178 along
// with its only caller; V0 unwrap stays so legacy `format_version = 0`
// `api_key_grants` rows remain readable until they age out.
// ---------------------------------------------------------------------------

pub fn unwrap_key_impl(
    privkey: &[u8],
    ephemeral_pub: &[u8],
    wrapped: &[u8],
    nonce: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let sk = bytes_to_key32(privkey, "private key")?;
    let ep = bytes_to_key32(ephemeral_pub, "ephemeral public key")?;
    crypto::unwrap_key(&sk, &ep, wrapped, nonce)
        .map(|k| Zeroizing::new(k.to_vec()))
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Asymmetric key wrapping (V1)
// ---------------------------------------------------------------------------

/// Wrap key for recipient (V1). Returns (wrapped_key, ephemeral_pubkey, nonce).
#[allow(clippy::type_complexity)]
pub fn wrap_key_for_recipient_v1_impl(
    item_key: &[u8],
    recipient_pubkey: &[u8],
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), String> {
    let ik = bytes_to_key32(item_key, "item key")?;
    let pk = bytes_to_key32(recipient_pubkey, "recipient public key")?;
    let wrapped = crypto::wrap_key_for_recipient_v1(&ik, &pk).map_err(|e| e.to_string())?;
    Ok((
        wrapped.wrapped_key,
        wrapped.ephemeral_pubkey.to_vec(),
        wrapped.nonce.to_vec(),
    ))
}

pub fn unwrap_key_v1_impl(
    privkey: &[u8],
    ephemeral_pub: &[u8],
    wrapped: &[u8],
    nonce: &[u8],
    recipient_pubkey: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let sk = bytes_to_key32(privkey, "private key")?;
    let ep = bytes_to_key32(ephemeral_pub, "ephemeral public key")?;
    let rpk = bytes_to_key32(recipient_pubkey, "recipient public key")?;
    crypto::unwrap_key_v1(&sk, &ep, wrapped, nonce, &rpk)
        .map(|k| Zeroizing::new(k.to_vec()))
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// RSA-OAEP recipient (#297). Wrap only: unwrapping runs in the recipient's
// KMS, so no binding exposes RSA decryption.
// ---------------------------------------------------------------------------

#[cfg(feature = "rsa-oaep")]
pub fn wrap_key_for_recipient_rsa_oaep_impl(
    item_key: &[u8],
    recipient_spki_der: &[u8],
) -> Result<Vec<u8>, String> {
    let ik = Zeroizing::new(bytes_to_key32(item_key, "item key")?);
    crate::rsa_oaep::wrap_key_for_recipient_rsa_oaep(&ik, recipient_spki_der)
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Grant key wrapping
// ---------------------------------------------------------------------------

/// Wrap key for grant. Returns (grant_wrapped_key, ephemeral_pubkey).
pub fn wrap_key_for_grant_impl(
    item_key: &[u8],
    recipient_pubkey: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let ik = bytes_to_key32(item_key, "item key")?;
    let pk = bytes_to_key32(recipient_pubkey, "recipient public key")?;
    let (wrapped, ephemeral) = crypto::wrap_key_for_grant(&ik, &pk).map_err(|e| e.to_string())?;
    Ok((wrapped, ephemeral.to_vec()))
}

pub fn unwrap_grant_key_impl(
    privkey: &[u8],
    ephemeral_pub: &[u8],
    grant_wrapped_key: &[u8],
    recipient_pubkey: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let sk = bytes_to_key32(privkey, "private key")?;
    let ep = bytes_to_key32(ephemeral_pub, "ephemeral public key")?;
    let rpk = bytes_to_key32(recipient_pubkey, "recipient public key")?;
    crypto::unwrap_grant_key(&sk, &ep, grant_wrapped_key, &rpk)
        .map(|k| Zeroizing::new(k.to_vec()))
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// X-Wing key wrapping (#299, SPECIFICATION.md §7.10)
// ---------------------------------------------------------------------------

/// Parse a wrap context from its kind (`grant`, `will` or `inbox`) and the ID
/// it binds to.
#[cfg(feature = "xwing")]
fn xwing_context<'a>(kind: &str, id: &'a str) -> Result<crate::xwing::WrapContext<'a>, String> {
    use crate::xwing::WrapContext;
    if id.is_empty() {
        return Err("context id must not be empty".into());
    }
    match kind {
        "grant" => Ok(WrapContext::Grant { target_id: id }),
        "will" => Ok(WrapContext::Will { user_id: id }),
        "inbox" => Ok(WrapContext::Inbox { inbox_id: id }),
        _ => Err(format!("unknown X-Wing context kind: {kind}")),
    }
}

/// The X-Wing public key a master key's owner publishes, 1,216 bytes.
#[cfg(feature = "xwing")]
pub fn xwing_public_key_impl(master_key: &[u8]) -> Result<Vec<u8>, String> {
    let mk = mk_from_bytes(master_key)?;
    crate::xwing::xwing_keypair_from_master_key(&mk)
        .map(|(_, pk)| pk)
        .map_err(|e| e.to_string())
}

/// Wrap an item key to an X-Wing public key. Returns
/// (kem_ciphertext, wrapped_key).
#[cfg(feature = "xwing")]
pub fn wrap_key_xwing_impl(
    item_key: &[u8],
    recipient_pubkey: &[u8],
    context_kind: &str,
    context_id: &str,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let ik = Zeroizing::new(bytes_to_key32(item_key, "item key")?);
    let ctx = xwing_context(context_kind, context_id)?;
    crate::xwing::wrap_key_xwing(&ik, recipient_pubkey, ctx)
        .map(|w| (w.kem_ciphertext, w.wrapped_key))
        .map_err(|e| e.to_string())
}

/// Unwrap an X-Wing wrapped item key with the recipient's master key, from
/// which the X-Wing seed is derived.
#[cfg(feature = "xwing")]
pub fn unwrap_key_xwing_impl(
    master_key: &[u8],
    kem_ciphertext: &[u8],
    wrapped_key: &[u8],
    context_kind: &str,
    context_id: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mk = mk_from_bytes(master_key)?;
    let ctx = xwing_context(context_kind, context_id)?;
    let seed = crate::xwing::xwing_seed_from_master_key(&mk).map_err(|e| e.to_string())?;
    crate::xwing::unwrap_key_xwing(&seed, kem_ciphertext, wrapped_key, ctx)
        .map(|k| Zeroizing::new(k.to_vec()))
        .map_err(|e| e.to_string())
}

/// One of a grant's other keys, for [`wrap_grant_xwing_impl`] and
/// [`unwrap_grant_xwing_impl`]. `label` is `file`, `item` or `item-file`;
/// `item` and `item-file` need `item_id`. `key` is the key to wrap, or the
/// wrapped key to open.
#[cfg(feature = "xwing")]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct GrantSubKeyEntry {
    pub label: String,
    #[serde(default)]
    pub item_id: Option<String>,
    pub key: Vec<u8>,
}

#[cfg(feature = "xwing")]
fn sub_key_label(entry: &GrantSubKeyEntry) -> Result<crate::xwing::SubKeyLabel<'_>, String> {
    use crate::xwing::SubKeyLabel;
    let item_id = || match entry.item_id.as_deref() {
        Some(id) if !id.is_empty() => Ok(id),
        _ => Err(format!("sub-key label {} needs an item_id", entry.label)),
    };
    match entry.label.as_str() {
        "file" if entry.item_id.is_none() => Ok(SubKeyLabel::File),
        "file" => Err("sub-key label file takes no item_id".into()),
        "item" => Ok(SubKeyLabel::Item {
            item_id: item_id()?,
        }),
        "item-file" => Ok(SubKeyLabel::ItemFile {
            item_id: item_id()?,
        }),
        other => Err(format!("unknown sub-key label: {other}")),
    }
}

/// Wrap a grant to an X-Wing key: the main key under `grant:{target_id}`, and
/// each sub-key under its label. Returns (kem_ciphertext, wrapped_key,
/// wrapped sub-keys in the order given).
#[cfg(feature = "xwing")]
#[allow(clippy::type_complexity)]
pub fn wrap_grant_xwing_impl(
    main_key: &[u8],
    recipient_pubkey: &[u8],
    target_id: &str,
    sub_keys: &[GrantSubKeyEntry],
) -> Result<(Vec<u8>, Vec<u8>, Vec<Vec<u8>>), String> {
    if target_id.is_empty() {
        return Err("target id must not be empty".into());
    }
    let mk = Zeroizing::new(bytes_to_key32(main_key, "main key")?);
    let (wrapped, sub) = crate::xwing::wrap_grant_xwing(&mk, recipient_pubkey, target_id)
        .map_err(|e| e.to_string())?;
    let wrapped_subs = sub_keys
        .iter()
        .map(|entry| {
            let label = sub_key_label(entry)?;
            let key = Zeroizing::new(bytes_to_key32(&entry.key, "sub-key")?);
            sub.wrap(&key, label).map_err(|e| e.to_string())
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok((wrapped.kem_ciphertext, wrapped.wrapped_key, wrapped_subs))
}

/// Open a grant wrapped by [`wrap_grant_xwing_impl`] with the recipient's
/// master key. Returns the main key and the sub-keys in the order given.
/// Fails as a whole if any of them fails to open.
#[cfg(feature = "xwing")]
#[allow(clippy::type_complexity)]
pub fn unwrap_grant_xwing_impl(
    master_key: &[u8],
    kem_ciphertext: &[u8],
    wrapped_key: &[u8],
    target_id: &str,
    sub_keys: &[GrantSubKeyEntry],
) -> Result<(Zeroizing<Vec<u8>>, Vec<Zeroizing<Vec<u8>>>), String> {
    let mk = mk_from_bytes(master_key)?;
    let seed = crate::xwing::xwing_seed_from_master_key(&mk).map_err(|e| e.to_string())?;
    let (main, sub) =
        crate::xwing::unwrap_grant_xwing(&seed, kem_ciphertext, wrapped_key, target_id)
            .map_err(|e| e.to_string())?;
    let keys = sub_keys
        .iter()
        .map(|entry| {
            let label = sub_key_label(entry)?;
            sub.unwrap(&entry.key, label)
                .map(|k| Zeroizing::new(k.to_vec()))
                .map_err(|e| format!("{}: {e}", label.as_string()))
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok((Zeroizing::new(main.to_vec()), keys))
}

// ---------------------------------------------------------------------------
// Symmetric key wrapping
// ---------------------------------------------------------------------------

pub fn wrap_key_symmetric_impl(wrapping_key: &[u8], key_to_wrap: &[u8]) -> Result<Vec<u8>, String> {
    let wk = bytes_to_key32(wrapping_key, "wrapping key")?;
    let ktw = bytes_to_key32(key_to_wrap, "key to wrap")?;
    let mk = MasterKey::from_bytes(ktw);
    crypto::wrap_master_key(&wk, &mk).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Private key decryption
// ---------------------------------------------------------------------------

pub fn decrypt_private_key_impl(
    enc_key: &[u8],
    encrypted_private_key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let ek = bytes_to_key32(enc_key, "encryption key")?;
    crypto::decrypt_private_key(&ek, encrypted_private_key)
        .map(|k| Zeroizing::new(k.to_vec()))
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Claim secret encryption
// ---------------------------------------------------------------------------

pub fn encrypt_claim_secret_impl(claim_key: &[u8], link_secret: &[u8]) -> Result<Vec<u8>, String> {
    let ck = bytes_to_key32(claim_key, "claim key")?;
    let ls = bytes_to_key32(link_secret, "link secret")?;
    crypto::encrypt_claim_secret(&ck, &ls).map_err(|e| e.to_string())
}

pub fn decrypt_claim_secret_impl(
    claim_key: &[u8],
    claim_ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let ck = bytes_to_key32(claim_key, "claim key")?;
    crypto::decrypt_claim_secret(&ck, claim_ciphertext)
        .map(|k| Zeroizing::new(k.to_vec()))
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Notarization
// ---------------------------------------------------------------------------

pub fn verify_notarization_impl(
    pubkey: &[u8],
    content_hash: &[u8],
    blob_hash: Option<&[u8]>,
    timestamp_millis: i64,
    tree_root: &[u8],
    signature: &[u8],
) -> Result<bool, String> {
    let pk = bytes_to_key32(pubkey, "public key")?;
    let ch = bytes_to_key32(content_hash, "content_hash")?;
    let bh = match blob_hash {
        Some(b) => {
            if b.is_empty() {
                None
            } else {
                Some(bytes_to_key32(b, "blob_hash")?)
            }
        }
        None => None,
    };
    let tr = bytes_to_key32(tree_root, "tree_root")?;
    let sig = bytes_to_arr64(signature, "signature")?;

    Ok(crypto::verify_notarization_signature(
        &pk,
        &ch,
        bh.as_ref(),
        timestamp_millis,
        &tr,
        &sig,
    ))
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

pub fn check_policy_impl(
    policy_json: &str,
    view_count: i32,
    operation: &str,
) -> Result<bool, String> {
    let policy: crate::Policy = serde_json::from_str(policy_json).map_err(|e| e.to_string())?;
    Ok(policy.is_access_allowed(
        time::OffsetDateTime::now_utc(),
        view_count,
        None,
        operation,
        None,
    ))
}

// ---------------------------------------------------------------------------
// Hashing
// ---------------------------------------------------------------------------

pub fn sha256_impl(data: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).to_vec()
}

// ---------------------------------------------------------------------------
// Padding
// ---------------------------------------------------------------------------

pub fn pad_plaintext_impl(data: &[u8]) -> Vec<u8> {
    crate::padding::pad_plaintext(data)
}

/// FFI [`crate::padding::unpad_exact`]: the payload of a padded blob, or
/// the [`crate::padding::PadError`] as a string.
///
/// The only FFI unpad. Every writer pads, and prod held no unpadded blob
/// when this went strict (#267 phase 5, `doc/PADDING_BACKFILL_PLAN.md`), so
/// there's no lenient variant to fall back to.
pub fn unpad_plaintext_strict_impl(data: &[u8]) -> Result<Vec<u8>, String> {
    crate::padding::unpad_exact(data)
        .map(|d| d.to_vec())
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Drops
// ---------------------------------------------------------------------------

#[cfg(feature = "drops")]
pub fn normalize_mnemonic_impl(m: &str) -> String {
    crate::drops::normalize_mnemonic(m)
}

#[cfg(feature = "drops")]
pub fn derive_drop_lookup_key_impl(mnemonic: &str) -> String {
    crate::drops::derive_drop_lookup_key(mnemonic)
}

#[cfg(feature = "drops")]
pub fn derive_drop_wrapping_key_impl(mnemonic: &str, version: i32) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(crate::drops::derive_drop_wrapping_key(mnemonic, version).to_vec())
}

#[cfg(feature = "drops")]
pub fn wrap_drop_key_impl(wrapping_key: &[u8], drop_key: &[u8]) -> Result<Vec<u8>, String> {
    let wk = bytes_to_key32(wrapping_key, "wrapping key")?;
    let dk = bytes_to_key32(drop_key, "drop key")?;
    crate::drops::wrap_drop_key(&wk, &dk).map_err(|e| e.to_string())
}

#[cfg(feature = "drops")]
pub fn unwrap_drop_key_impl(
    wrapping_key: &[u8],
    wrapped: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let wk = bytes_to_key32(wrapping_key, "wrapping key")?;
    crate::drops::unwrap_drop_key(&wk, wrapped)
        .map(|k| Zeroizing::new(k.to_vec()))
        .map_err(|e| e.to_string())
}

/// Encrypt into the V1 concatenated framing
/// (`0x01 || nonce || 0x01 || ct`). See [`crate::crypto::encrypt_concat_v1`].
pub fn encrypt_concat_v1_impl(key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    let k = bytes_to_key32(key, "key")?;
    crate::crypto::encrypt_concat_v1(&k, plaintext, aad).map_err(|e| e.to_string())
}

/// Decrypt a V0 or V1 concatenated blob, dispatching on the first byte.
/// See [`crate::crypto::decrypt_concat_auto`].
pub fn decrypt_concat_auto_impl(
    key: &[u8],
    data: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let k = bytes_to_key32(key, "key")?;
    crate::crypto::decrypt_concat_auto(&k, data, aad).map_err(|e| e.to_string())
}

/// Encrypt a drop payload into the canonical drop blob (#266). Pads
/// internally; pass the plain envelope.
#[cfg(feature = "drops")]
pub fn encrypt_drop_blob_impl(drop_key: &[u8], payload: &[u8]) -> Result<Vec<u8>, String> {
    let dk = bytes_to_key32(drop_key, "drop key")?;
    crate::drops::encrypt_drop_blob(&dk, payload).map_err(|e| e.to_string())
}

/// Decrypt and unpad a drop blob in any framing a client has written
/// (#266). The error string starts with `padding invalid` when the blob
/// authenticated but its padding didn't parse, so a UI can tell a
/// corrupt drop from a wrong key.
#[cfg(feature = "drops")]
pub fn decrypt_drop_blob_impl(drop_key: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let dk = bytes_to_key32(drop_key, "drop key")?;
    crate::drops::decrypt_drop_blob(&dk, blob).map_err(|e| e.to_string())
}

/// Open a claimed-drop or inbox item (#331). Returns (name, mime_type,
/// file bytes); `mime_type` is empty when the sender gave none.
#[cfg(feature = "drops")]
#[allow(clippy::type_complexity)]
pub fn decrypt_drop_item_impl(
    item_key: &[u8],
    blob: &[u8],
    fallback_id: &str,
) -> Result<(String, String, Zeroizing<Vec<u8>>), String> {
    let ik = bytes_to_key32(item_key, "item key")?;
    let item =
        crate::drops::decrypt_drop_item(&ik, blob, fallback_id).map_err(|e| e.to_string())?;
    Ok((item.name, item.mime_type.unwrap_or_default(), item.data))
}

#[cfg(feature = "drops")]
pub fn generate_bip39_mnemonic_impl() -> String {
    crate::drops::generate_bip39_mnemonic()
}

#[cfg(feature = "drops")]
pub fn validate_bip39_mnemonic_impl(mnemonic: &str) -> bool {
    crate::drops::validate_bip39_mnemonic(mnemonic)
}

#[cfg(feature = "drops")]
pub fn derive_will_wrapping_key_impl(mnemonic: &str, version: i32) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(crate::drops::derive_will_wrapping_key(mnemonic, version).to_vec())
}

#[cfg(feature = "drops")]
pub fn derive_will_lookup_key_impl(mnemonic: &str) -> String {
    crate::drops::derive_will_lookup_key(mnemonic)
}

/// Returns (wrapping_key, auth_key).
#[cfg(feature = "drops")]
pub fn derive_recovery_keys_impl(
    mnemonic: &str,
    version: i32,
) -> (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>) {
    let (wk, ak) = crate::drops::derive_recovery_keys(mnemonic, version);
    (Zeroizing::new(wk.to_vec()), Zeroizing::new(ak.to_vec()))
}

// ---------------------------------------------------------------------------
// Envelope
// ---------------------------------------------------------------------------

pub fn build_envelope_impl(filename: &str, data: &[u8], mime_type: &str) -> Vec<u8> {
    crate::envelope::build_envelope(filename, data, mime_type)
}

/// Returns (name, file_data).
pub fn parse_envelope_impl(data: &[u8], fallback_id: &str) -> (String, Vec<u8>) {
    let (name, file_data) = crate::envelope::parse_envelope(data, fallback_id);
    (name, file_data.to_vec())
}

/// Decrypt an encrypted blob (V0/V1 auto-detection), unpad, and return plaintext.
pub fn decrypt_blob_impl(
    item_key: &[u8],
    blob_data: &[u8],
    user_id: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    decrypt_blob_versioned_impl(item_key, blob_data, user_id, None)
}

/// Decrypt an encrypted blob with an explicit `format_version` from the
/// per-row column added in #122 Phase 2 (migrations 049-062). Pass `None`
/// to keep the legacy first-byte heuristic (back-compat for FFI consumers
/// not yet threaded through). See
/// [`crate::envelope::decrypt_blob_bytes_versioned`] for the semantics.
pub fn decrypt_blob_versioned_impl(
    item_key: &[u8],
    blob_data: &[u8],
    user_id: &str,
    format_version: Option<i16>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let ik = bytes_to_key32(item_key, "item key")?;
    let decrypted =
        crate::envelope::decrypt_blob_bytes_versioned(blob_data, &ik, user_id, format_version)
            .map_err(|e| e.to_string())?;
    let unpadded = crate::padding::unpad_exact(&decrypted).map_err(|e| e.to_string())?;
    Ok(Zeroizing::new(unpadded.to_vec()))
}

// ---------------------------------------------------------------------------
// Unlock
// ---------------------------------------------------------------------------

/// Returns (prefix, secret_bytes).
pub fn parse_api_key_impl(raw_key: &str) -> Result<(String, Zeroizing<Vec<u8>>), String> {
    let (prefix, secret) = crate::unlock::parse_api_key(raw_key).map_err(|e| e.to_string())?;
    Ok((prefix, Zeroizing::new(secret.to_vec())))
}

// ---------------------------------------------------------------------------
// High-level client orchestration
// ---------------------------------------------------------------------------

#[cfg(feature = "client")]
pub mod client_ops {
    use super::*;

    /// Returns (encrypted_blob_b64, wrapped_key, nonce).
    pub fn prepare_item_create_impl(
        master_key: &[u8],
        user_id: &str,
        label: &str,
        value: &str,
    ) -> Result<(String, Vec<u8>, Vec<u8>), String> {
        let mk = mk_from_bytes(master_key)?;
        let p = crate::client::prepare_item_create(&mk, user_id, label, value, None)
            .map_err(|e| e.to_string())?;
        Ok((p.encrypted_blob_b64, p.wrapped_key, p.nonce.to_vec()))
    }

    /// Returns the decrypted SecretBlob.
    pub fn decrypt_owned_item_impl(
        master_key: &[u8],
        user_id: &str,
        wrapped_key: &[u8],
        nonce: &[u8],
        blob_data: &[u8],
    ) -> Result<crate::envelope::SecretBlob, String> {
        let mk = mk_from_bytes(master_key)?;
        crate::client::decrypt_owned_item(&mk, user_id, wrapped_key, nonce, blob_data)
            .map_err(|e| e.to_string())
    }

    pub fn unwrap_owned_item_key_impl(
        master_key: &[u8],
        user_id: &str,
        wrapped_key: &[u8],
        nonce: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let mk = mk_from_bytes(master_key)?;
        crate::client::unwrap_owned_item_key(&mk, user_id, wrapped_key, nonce)
            .map(|k| Zeroizing::new(k.to_vec()))
            .map_err(|e| e.to_string())
    }

    /// Returns (grant_wrapped_key, ephemeral_pubkey).
    pub fn prepare_grant_impl(
        item_key: &[u8],
        recipient_pubkey: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        let ik = bytes_to_key32(item_key, "item key")?;
        let pk = bytes_to_key32(recipient_pubkey, "recipient public key")?;
        let g = crate::client::prepare_grant(&ik, &pk).map_err(|e| e.to_string())?;
        Ok((g.grant_wrapped_key, g.ephemeral_pubkey.to_vec()))
    }

    /// Returns the decrypted SecretBlob for a granted item.
    pub fn decrypt_granted_item_impl(
        private_key: &[u8],
        recipient_pubkey: &[u8],
        ephemeral_pubkey: &[u8],
        grant_wrapped_key: &[u8],
        blob_data: &[u8],
        grantor_id: &str,
    ) -> Result<crate::envelope::SecretBlob, String> {
        let sk = bytes_to_key32(private_key, "private key")?;
        let rpk = bytes_to_key32(recipient_pubkey, "recipient public key")?;
        let ep = bytes_to_key32(ephemeral_pubkey, "ephemeral public key")?;
        crate::client::decrypt_granted_item(
            &sk,
            &rpk,
            &ep,
            grant_wrapped_key,
            blob_data,
            grantor_id,
        )
        .map_err(|e| e.to_string())
    }

    /// Returns (auth_key_hex, public_key, encrypted_private_key, client_salt,
    /// encrypted_master_key, master_key_bytes). Send every field but the
    /// master key to `POST /auth/register`.
    #[allow(clippy::type_complexity)]
    pub fn prepare_registration_impl(
        password: &str,
    ) -> Result<
        (
            String,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Zeroizing<Vec<u8>>,
        ),
        String,
    > {
        let reg = crate::client::prepare_registration(password).map_err(|e| e.to_string())?;
        Ok((
            reg.auth_key_hex,
            reg.public_key.to_vec(),
            reg.encrypted_private_key,
            reg.client_salt,
            reg.encrypted_master_key,
            Zeroizing::new(reg.master_key.as_bytes().to_vec()),
        ))
    }

    /// Returns (master_key_bytes, auth_key_hex).
    pub fn prepare_login_impl(
        password: &str,
        client_salt: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, String), String> {
        let login =
            crate::client::prepare_login(password, client_salt).map_err(|e| e.to_string())?;
        Ok((
            Zeroizing::new(login.master_key.as_bytes().to_vec()),
            login.auth_key_hex,
        ))
    }

    /// Returns (encrypted_blob_b64, wrapped_key, nonce).
    pub fn encrypt_group_impl(
        master_key: &[u8],
        user_id: &str,
        name: &str,
    ) -> Result<(String, Vec<u8>, Vec<u8>), String> {
        let mk = mk_from_bytes(master_key)?;
        let (blob_b64, wrapped_key, nonce) =
            crate::client::encrypt_group(&mk, user_id, name).map_err(|e| e.to_string())?;
        Ok((blob_b64, wrapped_key, nonce.to_vec()))
    }

    pub fn decrypt_group_name_impl(
        master_key: &[u8],
        user_id: &str,
        wrapped_key: &[u8],
        nonce: &[u8],
        encrypted_blob_b64: &str,
    ) -> Result<String, String> {
        let mk = mk_from_bytes(master_key)?;
        crate::client::decrypt_group_name(&mk, user_id, wrapped_key, nonce, encrypted_blob_b64)
            .map_err(|e| e.to_string())
    }

    /// Returns (envelope_b64, wrapped_key, nonce, encrypted_file).
    #[allow(clippy::type_complexity)]
    pub fn prepare_file_item_impl(
        master_key: &[u8],
        user_id: &str,
        label: &str,
        filename: &str,
        mime_type: &str,
        file_data: &[u8],
    ) -> Result<(String, Vec<u8>, Vec<u8>, Vec<u8>), String> {
        let mk = mk_from_bytes(master_key)?;
        let p =
            crate::client::prepare_file_item(&mk, user_id, label, filename, mime_type, file_data)
                .map_err(|e| e.to_string())?;
        Ok((
            p.envelope_b64,
            p.wrapped_key,
            p.nonce.to_vec(),
            p.encrypted_file,
        ))
    }

    /// Returns (current_auth_key_hex, new_auth_key_hex, new_client_salt,
    ///          new_encrypted_master_key, new_encrypted_private_key, new_master_key_bytes).
    #[allow(clippy::type_complexity)]
    pub fn prepare_password_change_impl(
        current_password: &str,
        new_password: &str,
        current_client_salt: &[u8],
        encrypted_private_key: &[u8],
        master_key: &[u8],
        user_id: &str,
    ) -> Result<
        (
            String,
            String,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Zeroizing<Vec<u8>>,
        ),
        String,
    > {
        let mk = mk_from_bytes(master_key)?;
        let p = crate::client::prepare_password_change(
            current_password,
            new_password,
            current_client_salt,
            encrypted_private_key,
            &mk,
            user_id,
        )
        .map_err(|e| e.to_string())?;
        Ok((
            p.current_auth_key_hex,
            p.new_auth_key_hex,
            p.new_client_salt,
            p.new_encrypted_master_key,
            p.new_encrypted_private_key,
            Zeroizing::new(p.new_master_key.as_bytes().to_vec()),
        ))
    }

    /// Returns (secret, key_prefix, auth_key_hex, wrapped_master_key).
    pub fn prepare_api_key_full_impl(
        master_key: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, String, String, Vec<u8>), String> {
        let mk = mk_from_bytes(master_key)?;
        let p = crate::client::prepare_api_key_full(&mk).map_err(|e| e.to_string())?;
        Ok((
            Zeroizing::new(p.secret[..].to_vec()),
            p.key_prefix,
            p.auth_key_hex,
            p.wrapped_master_key,
        ))
    }

    /// Returns (secret, key_prefix, auth_key_hex, encrypted_private_key, public_key).
    #[allow(clippy::type_complexity)]
    pub fn prepare_api_key_scoped_impl(
    ) -> Result<(Zeroizing<Vec<u8>>, String, String, Vec<u8>, Vec<u8>), String> {
        let p = crate::client::prepare_api_key_scoped().map_err(|e| e.to_string())?;
        Ok((
            Zeroizing::new(p.secret[..].to_vec()),
            p.key_prefix,
            p.auth_key_hex,
            p.encrypted_private_key,
            p.public_key.to_vec(),
        ))
    }

    /// Accepts items as JSON array of `[{"item_id":"...","item_key":[...]}]`.
    /// Returns (wrapped_items_json, encrypted_will_key, ephemeral_pubkey).
    pub fn prepare_will_payload_impl(
        user_id: &str,
        items_json: &str,
        heir_pubkey: &[u8],
    ) -> Result<(String, Vec<u8>, Vec<u8>), String> {
        let hp = bytes_to_key32(heir_pubkey, "heir public key")?;

        #[derive(serde::Deserialize)]
        struct ItemEntry {
            item_id: String,
            item_key: Vec<u8>,
        }
        let entries: Vec<ItemEntry> =
            serde_json::from_str(items_json).map_err(|e| e.to_string())?;
        let items: Vec<crate::client::WillItemKey> = entries
            .into_iter()
            .map(|e| {
                if e.item_key.len() != 32 {
                    return Err("item_key must be 32 bytes".to_string());
                }
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&e.item_key);
                Ok(crate::client::WillItemKey {
                    item_id: e.item_id,
                    item_key: key,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let p =
            crate::client::prepare_will_payload(user_id, &items, &hp).map_err(|e| e.to_string())?;
        let wrapped_json = serde_json::to_string(&serde_json::Value::Object(p.wrapped_items))
            .map_err(|e| e.to_string())?;
        Ok((
            wrapped_json,
            p.encrypted_will_key,
            p.ephemeral_pubkey.to_vec(),
        ))
    }

    /// Decrypt a user's private key from their master key + encrypted private key.
    pub fn decrypt_private_key_from_master_impl(
        master_key: &[u8],
        encrypted_private_key: &[u8],
        user_id: &str,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let mk = mk_from_bytes(master_key)?;
        let pk =
            crate::client::decrypt_private_key_from_master(&mk, encrypted_private_key, user_id)
                .map_err(|e| e.to_string())?;
        Ok(Zeroizing::new(pk.to_vec()))
    }

    /// Wrap a raw 32-byte key under the user's encryption subkey.
    /// Returns (wrapped_key, nonce).
    pub fn wrap_key_for_user_impl(
        master_key: &[u8],
        user_id: &str,
        raw_key: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        let mk = mk_from_bytes(master_key)?;
        let k = bytes_to_key32(raw_key, "raw key")?;
        let r = crate::client::wrap_key_for_user(&mk, user_id, &k).map_err(|e| e.to_string())?;
        Ok((r.wrapped_key, r.nonce.to_vec()))
    }

    /// Unwrap an owned item key and re-wrap it for an API key's public key.
    /// Returns (wrapped_key, ephemeral_pubkey, nonce).
    #[allow(clippy::type_complexity)]
    pub fn grant_item_to_api_key_impl(
        master_key: &[u8],
        user_id: &str,
        item_wrapped_key: &[u8],
        item_nonce: &[u8],
        api_key_pubkey: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), String> {
        let mk = mk_from_bytes(master_key)?;
        let pk = bytes_to_key32(api_key_pubkey, "API key public key")?;
        let wk =
            crate::client::grant_item_to_api_key(&mk, user_id, item_wrapped_key, item_nonce, &pk)
                .map_err(|e| e.to_string())?;
        Ok((
            wk.wrapped_key.to_vec(),
            wk.ephemeral_pubkey.to_vec(),
            wk.nonce.to_vec(),
        ))
    }

    /// Decrypt a file item's metadata envelope (base64 blob).
    pub fn decrypt_owned_inline_envelope_impl(
        master_key: &[u8],
        user_id: &str,
        wrapped_key: &[u8],
        nonce: &[u8],
        encrypted_blob_b64: &str,
    ) -> Result<crate::envelope::SecretBlob, String> {
        let mk = mk_from_bytes(master_key)?;
        crate::client::decrypt_owned_inline_envelope(
            &mk,
            user_id,
            wrapped_key,
            nonce,
            encrypted_blob_b64,
        )
        .map_err(|e| e.to_string())
    }

    // -----------------------------------------------------------------------
    // Link-secret grants
    // -----------------------------------------------------------------------

    /// Prepare a link-secret grant for an item.
    /// Returns (wrapped_key, nonce, link_secret, claim_key, claim_ciphertext,
    ///          claim_token_hash, file_wrapped_key_or_empty).
    #[allow(clippy::type_complexity)]
    pub fn prepare_link_grant_impl(
        item_key: &[u8],
        file_key: Option<&[u8]>,
    ) -> Result<
        (
            Vec<u8>,
            Vec<u8>,
            Zeroizing<Vec<u8>>,
            Zeroizing<Vec<u8>>,
            Vec<u8>,
            String,
            Vec<u8>,
        ),
        String,
    > {
        let ik = bytes_to_key32(item_key, "item key")?;
        let fk = match file_key {
            Some(b) if !b.is_empty() => Some(bytes_to_key32(b, "file key")?),
            _ => None,
        };
        let lg = crate::client::prepare_link_grant(&ik, fk.as_ref()).map_err(|e| e.to_string())?;
        Ok((
            lg.wrapped_key,
            lg.nonce.to_vec(),
            Zeroizing::new(lg.link_secret.to_vec()),
            Zeroizing::new(lg.claim_key.to_vec()),
            lg.claim_ciphertext,
            lg.claim_token_hash,
            lg.file_wrapped_key.unwrap_or_default(),
        ))
    }

    /// Decrypt an item from a link-secret grant.
    pub fn decrypt_link_grant_impl(
        claim_key: &[u8],
        claim_ciphertext: &[u8],
        wrapped_key: &[u8],
        nonce: &[u8],
        blob_data: &[u8],
        grantor_id: &str,
    ) -> Result<crate::envelope::SecretBlob, String> {
        let ck = bytes_to_key32(claim_key, "claim key")?;
        crate::client::decrypt_link_grant(
            &ck,
            claim_ciphertext,
            wrapped_key,
            nonce,
            blob_data,
            grantor_id,
        )
        .map_err(|e| e.to_string())
    }

    /// Unwrap a link-secret grant's item key without decrypting the blob.
    pub fn unwrap_link_grant_key_impl(
        claim_key: &[u8],
        claim_ciphertext: &[u8],
        wrapped_key: &[u8],
        nonce: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let ck = bytes_to_key32(claim_key, "claim key")?;
        crate::client::unwrap_link_grant_key(&ck, claim_ciphertext, wrapped_key, nonce)
            .map(|k| Zeroizing::new(k.to_vec()))
            .map_err(|e| e.to_string())
    }

    // -----------------------------------------------------------------------
    // Will payload (mnemonic fallback)
    // -----------------------------------------------------------------------

    /// Prepare a will payload using a BIP39 mnemonic for an heir without an account.
    /// items_json: `[{"item_id":"...","item_key":[...]}]`
    /// Returns (wrapped_items_json, encrypted_will_key, lookup_key, mnemonic).
    #[cfg(feature = "drops")]
    pub fn prepare_will_payload_mnemonic_impl(
        user_id: &str,
        items_json: &str,
    ) -> Result<(String, Vec<u8>, String, String), String> {
        #[derive(serde::Deserialize)]
        struct ItemEntry {
            item_id: String,
            item_key: Vec<u8>,
        }
        let entries: Vec<ItemEntry> =
            serde_json::from_str(items_json).map_err(|e| e.to_string())?;
        let items: Vec<crate::client::WillItemKey> = entries
            .into_iter()
            .map(|e| {
                if e.item_key.len() != 32 {
                    return Err("item_key must be 32 bytes".to_string());
                }
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&e.item_key);
                Ok(crate::client::WillItemKey {
                    item_id: e.item_id,
                    item_key: key,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let p = crate::client::prepare_will_payload_mnemonic(user_id, &items)
            .map_err(|e| e.to_string())?;
        let wrapped_json = serde_json::to_string(&serde_json::Value::Object(p.wrapped_items))
            .map_err(|e| e.to_string())?;
        Ok((wrapped_json, p.encrypted_will_key, p.lookup_key, p.mnemonic))
    }
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

#[cfg(feature = "drops")]
pub mod parsing_ops {
    /// Parse drop input. Returns a JSON string describing the result.
    ///
    /// On success, returns either:
    /// - `{"type":"direct","drop_id":"...","key":[...]}`
    /// - `{"type":"mnemonic","mnemonic":"...","drop_id":null|"..."}`
    pub fn parse_drop_input_impl(key: &str, key2: Option<&str>) -> Result<String, String> {
        let result = crate::parsing::parse_drop_input(key, key2).map_err(|e| e.to_string())?;
        match result {
            crate::parsing::DropInput::Direct { drop_id, key } => Ok(serde_json::json!({
                "type": "direct",
                "drop_id": drop_id,
                "key": key.to_vec(),
            })
            .to_string()),
            crate::parsing::DropInput::Mnemonic { mnemonic, drop_id } => Ok(serde_json::json!({
                "type": "mnemonic",
                "mnemonic": mnemonic,
                "drop_id": drop_id,
            })
            .to_string()),
        }
    }

    /// Parse a grant-accept URL. Returns (grant_id, claim_key_b64) or error.
    pub fn parse_grant_url_impl(url: &str) -> Result<(String, String), String> {
        crate::parsing::parse_grant_url(url)
            .map(|gl| (gl.grant_id, gl.claim_key_b64))
            .ok_or_else(|| "could not parse grant URL".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::padding::pad_plaintext;

    #[test]
    fn unpad_strict_returns_the_payload_of_padded_input() {
        let padded = pad_plaintext(b"hello world");
        assert_eq!(
            unpad_plaintext_strict_impl(&padded).unwrap(),
            b"hello world"
        );
    }

    // #267: an unpadded MP4 starts with a box size that reads as a fitting
    // length prefix. A prefix-only unpad returned its first 32 bytes; the
    // exact test refuses it instead of truncating.
    #[test]
    fn unpad_strict_rejects_an_unpadded_mp4() {
        let mut mp4 = vec![0x00, 0x00, 0x00, 0x20];
        mp4.extend_from_slice(b"ftypisom");
        mp4.resize(5000, 0xCD);
        let err = unpad_plaintext_strict_impl(&mp4).unwrap_err();
        assert!(
            err.contains("not the padded size"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn decrypt_blob_requires_padding() {
        let key = [9u8; 32];
        let mut mp4 = vec![0x00, 0x00, 0x00, 0x18];
        mp4.extend_from_slice(b"ftypheic");
        mp4.resize(3000, 0x11);
        let aad = b"item:u-267";
        let blob_of = |plain: &[u8]| {
            let enc = crate::crypto::encrypt_item_v1(&key, plain, aad).unwrap();
            let mut blob = vec![crate::crypto::CIPHERTEXT_V1];
            blob.extend_from_slice(&enc.nonce);
            blob.extend_from_slice(&enc.ciphertext);
            blob
        };
        let padded = blob_of(&crate::padding::pad_plaintext(&mp4));
        assert_eq!(&*decrypt_blob_impl(&key, &padded, "u-267").unwrap(), &mp4);
        assert!(decrypt_blob_impl(&key, &blob_of(&mp4), "u-267").is_err());
    }

    #[test]
    fn unpad_strict_rejects_unpadded_input() {
        let legacy = b"not padded at all";
        let err = unpad_plaintext_strict_impl(legacy).unwrap_err();
        assert!(err.contains("exceeds available"), "unexpected error: {err}");
    }

    #[test]
    fn unpad_strict_rejects_short_input() {
        let err = unpad_plaintext_strict_impl(b"abc").unwrap_err();
        assert!(err.contains("too short"), "unexpected error: {err}");
    }

    #[test]
    fn unpad_strict_rejects_tampered_length_prefix() {
        // AEAD-valid plaintext whose length prefix was corrupted.
        let mut padded = pad_plaintext(b"secret");
        padded[0] = 0xFF;
        assert!(unpad_plaintext_strict_impl(&padded).is_err());
    }

    #[cfg(feature = "xwing")]
    #[test]
    fn grant_xwing_bindings_round_trip_and_validate_labels() {
        let master = [0x09u8; 32];
        let pk = xwing_public_key_impl(&master).unwrap();
        let entry = |label: &str, item_id: Option<&str>, key: Vec<u8>| GrantSubKeyEntry {
            label: label.into(),
            item_id: item_id.map(str::to_string),
            key,
        };
        let subs = vec![
            entry("file", None, vec![1; 32]),
            entry("item", Some("i1"), vec![2; 32]),
            entry("item-file", Some("i1"), vec![3; 32]),
        ];
        let (ct, wk, wrapped) = wrap_grant_xwing_impl(&[7; 32], &pk, "t", &subs).unwrap();
        assert_eq!(wrapped.len(), 3);

        let opened: Vec<_> = subs
            .iter()
            .zip(&wrapped)
            .map(|(e, w)| entry(&e.label, e.item_id.as_deref(), w.clone()))
            .collect();
        let (main, keys) = unwrap_grant_xwing_impl(&master, &ct, &wk, "t", &opened).unwrap();
        assert_eq!(*main, vec![7; 32]);
        for (k, e) in keys.iter().zip(&subs) {
            assert_eq!(**k, e.key);
        }

        // Labels are checked before anything is wrapped.
        for bad in [
            entry("file", Some("i1"), vec![1; 32]),
            entry("item", None, vec![1; 32]),
            entry("item", Some(""), vec![1; 32]),
            entry("items", Some("i1"), vec![1; 32]),
            entry("item", Some("i1"), vec![1; 31]),
        ] {
            assert!(wrap_grant_xwing_impl(&[7; 32], &pk, "t", &[bad]).is_err());
        }
        assert!(wrap_grant_xwing_impl(&[7; 32], &pk, "", &[]).is_err());

        // One sub-key under the wrong label fails the whole unwrap.
        let mut swapped = opened.clone();
        swapped[1].item_id = Some("i2".into());
        assert!(unwrap_grant_xwing_impl(&master, &ct, &wk, "t", &swapped).is_err());
    }
}
