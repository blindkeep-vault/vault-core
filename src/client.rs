//! High-level client-side orchestration workflows.
//!
//! These functions combine vault-core crypto primitives into the multi-step
//! business operations that every client (CLI, mobile, WASM, web) needs.
//! They are pure — no I/O, no network, no storage access.

use base64::{engine::general_purpose::STANDARD, Engine};
use rand::RngCore;
use zeroize::Zeroizing;

use crate::crypto::{self, CryptoError, MasterKey, CIPHERTEXT_V1, KEY_LEN, NONCE_LEN};
use crate::envelope::SecretBlob;
use crate::padding::{self, PadError};

/// Errors from client orchestration functions.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),
    #[error("serialization: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("padding: {0}")]
    Padding(#[from] PadError),
    #[error("base64 decode failed")]
    Base64Decode,
    #[error("invalid key length")]
    InvalidKeyLength,
}

// ---------------------------------------------------------------------------
// Return types
// ---------------------------------------------------------------------------

/// Result of [`prepare_item_create`].
#[derive(Debug, Clone)]
pub struct PreparedItem {
    /// Base64-encoded encrypted blob (0x01 || nonce || ciphertext).
    pub encrypted_blob_b64: String,
    /// Wrapped item key ciphertext (V1 format: 0x01 || ciphertext).
    pub wrapped_key: Vec<u8>,
    /// Nonce used to wrap the item key.
    pub nonce: [u8; NONCE_LEN],
}

/// Result of [`prepare_grant`].
#[derive(Debug, Clone)]
pub struct PreparedGrant {
    /// Grant-format wrapped key: nonce(24) || ciphertext.
    pub grant_wrapped_key: Vec<u8>,
    /// Ephemeral X25519 public key for this grant.
    pub ephemeral_pubkey: [u8; 32],
}

/// Result of [`prepare_file_item`].
#[derive(Debug, Clone)]
pub struct PreparedFileItem {
    /// Base64-encoded encrypted metadata envelope.
    pub envelope_b64: String,
    /// Wrapped envelope key ciphertext (V1).
    pub wrapped_key: Vec<u8>,
    /// Nonce used to wrap the envelope key.
    pub nonce: [u8; NONCE_LEN],
    /// Encrypted file blob (0x01 || nonce || ciphertext), ready for S3 upload.
    pub encrypted_file: Vec<u8>,
}

/// Result of [`prepare_registration`].
#[derive(Debug)]
pub struct RegistrationPayload {
    /// Hex-encoded auth key for the server.
    pub auth_key_hex: String,
    /// X25519 public key.
    pub public_key: [u8; 32],
    /// The private key under the master key's `vault-enc` subkey, in the
    /// V1 concatenated framing with AAD `privkey`.
    pub encrypted_private_key: Vec<u8>,
    /// Random 16-byte client salt.
    pub client_salt: Vec<u8>,
    /// The master key under the password's `vault-enc` subkey, in the V1
    /// concatenated framing with an empty AAD.
    pub encrypted_master_key: Vec<u8>,
    /// The new account's random master key.
    pub master_key: MasterKey,
}

/// Result of [`prepare_login`].
#[derive(Debug)]
pub struct LoginPayload {
    /// The derived master key.
    pub master_key: MasterKey,
    /// Hex-encoded auth key to send to the server.
    pub auth_key_hex: String,
}

/// Result of [`prepare_api_key_full`].
#[derive(Debug)]
pub struct PreparedApiKeyFull {
    /// Random 32-byte secret.
    pub secret: Zeroizing<[u8; 32]>,
    /// Key prefix, e.g. `vk_abcd1234`.
    pub key_prefix: String,
    /// Hex-encoded auth key for the server.
    pub auth_key_hex: String,
    /// Wrapped master key: nonce(24) || ciphertext.
    pub wrapped_master_key: Vec<u8>,
}

/// Result of [`prepare_api_key_scoped`].
#[derive(Debug)]
pub struct PreparedApiKeyScoped {
    /// Random 32-byte secret.
    pub secret: Zeroizing<[u8; 32]>,
    /// Key prefix, e.g. `vk_abcd1234`.
    pub key_prefix: String,
    /// Hex-encoded auth key for the server.
    pub auth_key_hex: String,
    /// Wrapped private key: nonce(24) || ciphertext.
    pub encrypted_private_key: Vec<u8>,
    /// X25519 public key for this scoped key.
    pub public_key: [u8; 32],
}

/// An item's key material, used as input to [`prepare_will_payload`].
#[derive(Debug, Clone)]
pub struct WillItemKey {
    pub item_id: String,
    pub item_key: Zeroizing<[u8; 32]>,
}

/// Result of [`prepare_will_payload`].
#[derive(Debug, Clone)]
pub struct PreparedWillPayload {
    /// Map of item_id → base64(wrapped item key) for each included item.
    pub wrapped_items: serde_json::Map<String, serde_json::Value>,
    /// Will key wrapped for the heir (grant format: nonce || ciphertext).
    pub encrypted_will_key: Vec<u8>,
    /// Ephemeral public key for the heir to unwrap the will key.
    pub ephemeral_pubkey: [u8; 32],
}

// ---------------------------------------------------------------------------
// AAD helpers (centralises the string patterns)
// ---------------------------------------------------------------------------

fn item_aad(user_id: &str) -> Vec<u8> {
    if user_id.is_empty() {
        Vec::new()
    } else {
        format!("item:{}", user_id).into_bytes()
    }
}

fn wrap_aad(user_id: &str) -> Vec<u8> {
    if user_id.is_empty() {
        Vec::new()
    } else {
        format!("wrap:{}", user_id).into_bytes()
    }
}

/// AAD vault-cli wrote group names under before #362. Every client now
/// writes groups under `item:` like any other item; readers still accept
/// this one for the groups the CLI already stored.
fn legacy_group_aad(user_id: &str) -> Vec<u8> {
    format!("group:{}", user_id).into_bytes()
}

fn will_aad(user_id: &str) -> Vec<u8> {
    format!("will:{}", user_id).into_bytes()
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Encrypt plaintext with a random key using V1 format and return the
/// base64-encoded blob (0x01 || nonce || ciphertext) plus the raw key.
fn encrypt_blob_v1(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let enc = crypto::encrypt_item_v1(key, plaintext, aad)?;
    let mut blob = Vec::with_capacity(1 + NONCE_LEN + enc.ciphertext.len());
    blob.push(CIPHERTEXT_V1);
    blob.extend_from_slice(&enc.nonce);
    blob.extend_from_slice(&enc.ciphertext);
    Ok(blob)
}

fn random_key() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut *key);
    key
}

/// Unwrap an item key from V1/V0 wrapped form using the enc_subkey.
fn unwrap_item_key(
    enc_key: &[u8; KEY_LEN],
    wrapped_key: &[u8],
    nonce: &[u8],
    wrap_aad: &[u8],
) -> Result<Zeroizing<[u8; 32]>, ClientError> {
    let plain = crypto::decrypt_item_auto(enc_key, wrapped_key, nonce, wrap_aad)?;
    if plain.len() != 32 {
        return Err(ClientError::InvalidKeyLength);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&plain);
    Ok(key)
}

// ---------------------------------------------------------------------------
// Item creation / decryption
// ---------------------------------------------------------------------------

/// Prepare an encrypted item for upload.
///
/// Generates a random item key, encrypts the `SecretBlob` with AAD `item:{user_id}`,
/// and wraps the item key with the user's enc_subkey using AAD `wrap:{user_id}`.
pub fn prepare_item_create(
    master_key: &MasterKey,
    user_id: &str,
    label: &str,
    value: &str,
    item_type: Option<&str>,
) -> Result<PreparedItem, ClientError> {
    let blob = SecretBlob {
        name: label.to_string(),
        content: Some(value.to_string()),
        label: None,
        item_type: item_type.map(|s| s.to_string()),
        value: None,
        filename: None,
        mime_type: None,
        file_size: None,
        file_wrapped_key: None,
        file_nonce: None,
    };
    let enc_key = crypto::derive_subkey(master_key, b"vault-enc")?;
    prepare_item_create_with_enc_key(&enc_key, user_id, &blob)
}

/// Prepare an encrypted item from an envelope, given the enc subkey
/// (`HKDF(master_key, "vault-enc")`) instead of the master key.
///
/// For clients that hold only the enc subkey, such as vault-desktop, which
/// receives it from vault-ui after login (#363). Writes the same format as
/// [`prepare_item_create`].
pub fn prepare_item_create_with_enc_key(
    enc_key: &[u8; 32],
    user_id: &str,
    blob: &SecretBlob,
) -> Result<PreparedItem, ClientError> {
    // Padded like every other item writer (#267).
    let blob_json = crate::padding::pad_plaintext(&serde_json::to_vec(blob)?);

    let item_key = random_key();
    let blob_aad = item_aad(user_id);

    let blob_data = encrypt_blob_v1(&item_key, &blob_json, &blob_aad)?;
    let blob_b64 = STANDARD.encode(&blob_data);

    let w_aad = wrap_aad(user_id);
    let wrapped = crypto::encrypt_item_v1(enc_key, &*item_key, &w_aad)?;

    Ok(PreparedItem {
        encrypted_blob_b64: blob_b64,
        wrapped_key: wrapped.ciphertext,
        nonce: wrapped.nonce,
    })
}

/// Decrypt an owned item's blob.
///
/// Unwraps the item key using the master key's enc_subkey, then decrypts the blob.
/// The blob bytes should be raw (not base64). Returns the parsed `SecretBlob`.
pub fn decrypt_owned_item(
    master_key: &MasterKey,
    user_id: &str,
    wrapped_key: &[u8],
    nonce: &[u8],
    blob_data: &[u8],
) -> Result<SecretBlob, ClientError> {
    let enc_key = crypto::derive_subkey(master_key, b"vault-enc")?;
    decrypt_owned_item_with_enc_key(&enc_key, user_id, wrapped_key, nonce, blob_data)
}

/// [`decrypt_owned_item`], given the enc subkey instead of the master key.
pub fn decrypt_owned_item_with_enc_key(
    enc_key: &[u8; 32],
    user_id: &str,
    wrapped_key: &[u8],
    nonce: &[u8],
    blob_data: &[u8],
) -> Result<SecretBlob, ClientError> {
    let item_key = unwrap_item_key(enc_key, wrapped_key, nonce, &wrap_aad(user_id))?;

    let decrypted = crate::envelope::decrypt_blob_bytes(blob_data, &item_key, user_id)?;
    let unpadded = crate::padding::unpad_exact(&decrypted)?;
    let blob: SecretBlob = serde_json::from_slice(unpadded)?;
    Ok(blob)
}

/// Decrypt a file item's file blob, given the enc subkey and the envelope
/// that [`decrypt_owned_item_with_enc_key`] returned.
///
/// Returns the file bytes with the padding removed.
pub fn decrypt_owned_file_with_enc_key(
    enc_key: &[u8; 32],
    user_id: &str,
    envelope: &SecretBlob,
    encrypted_file: &[u8],
) -> Result<Vec<u8>, ClientError> {
    let (Some(wrapped), Some(nonce)) = (&envelope.file_wrapped_key, &envelope.file_nonce) else {
        return Err(ClientError::Crypto(CryptoError::DecryptionFailed));
    };
    let file_key = unwrap_item_key(enc_key, wrapped, nonce, &wrap_aad(user_id))?;
    let decrypted = crate::envelope::decrypt_blob_bytes(encrypted_file, &file_key, user_id)?;
    Ok(crate::padding::unpad_exact(&decrypted)?.to_vec())
}

/// Decrypt an owned item's inline envelope (base64-encoded, padded).
///
/// Used for file items where `encrypted_blob` contains the metadata envelope.
pub fn decrypt_owned_inline_envelope(
    master_key: &MasterKey,
    user_id: &str,
    wrapped_key: &[u8],
    nonce: &[u8],
    encrypted_blob_b64: &str,
) -> Result<SecretBlob, ClientError> {
    let enc_key = crypto::derive_subkey(master_key, b"vault-enc")?;
    let w_aad = wrap_aad(user_id);
    let item_key = unwrap_item_key(&enc_key, wrapped_key, nonce, &w_aad)?;

    crate::envelope::decrypt_inline_envelope(encrypted_blob_b64, &item_key, user_id)
        .ok_or(ClientError::Crypto(CryptoError::DecryptionFailed))
}

/// Unwrap an owned item's key using the master key.
///
/// Returns the raw 32-byte item key, useful when you need the key itself
/// (e.g. to create a grant for this item).
pub fn unwrap_owned_item_key(
    master_key: &MasterKey,
    user_id: &str,
    wrapped_key: &[u8],
    nonce: &[u8],
) -> Result<Zeroizing<[u8; 32]>, ClientError> {
    let enc_key = crypto::derive_subkey(master_key, b"vault-enc")?;
    let w_aad = wrap_aad(user_id);
    unwrap_item_key(&enc_key, wrapped_key, nonce, &w_aad)
}

// ---------------------------------------------------------------------------
// Grant creation / decryption
// ---------------------------------------------------------------------------

/// Wrap an item key for a grant recipient using V1 key-bound X25519.
pub fn prepare_grant(
    item_key: &[u8; 32],
    recipient_pubkey: &[u8; 32],
) -> Result<PreparedGrant, ClientError> {
    let (grant_wrapped_key, ephemeral_pubkey) =
        crypto::wrap_key_for_grant(item_key, recipient_pubkey)?;
    Ok(PreparedGrant {
        grant_wrapped_key,
        ephemeral_pubkey,
    })
}

/// Decrypt a granted item's blob.
///
/// Uses X25519 DH to unwrap the item key, then decrypts the blob using
/// the grantor's user_id for AAD.
pub fn decrypt_granted_item(
    private_key: &[u8; 32],
    recipient_pubkey: &[u8; 32],
    ephemeral_pubkey: &[u8; 32],
    grant_wrapped_key: &[u8],
    blob_data: &[u8],
    grantor_id: &str,
) -> Result<SecretBlob, ClientError> {
    let item_key = crypto::unwrap_grant_key(
        private_key,
        ephemeral_pubkey,
        grant_wrapped_key,
        recipient_pubkey,
    )?;

    let decrypted = crate::envelope::decrypt_blob_bytes(blob_data, &item_key, grantor_id)?;
    // Every writer pads (#267).
    let plaintext = crate::padding::unpad_exact(&decrypted)?;

    // Try parsing as SecretBlob; if it fails, wrap raw content
    match serde_json::from_slice::<SecretBlob>(plaintext) {
        Ok(blob) => Ok(blob),
        Err(_) => {
            let text = String::from_utf8_lossy(plaintext).into_owned();
            Ok(SecretBlob {
                name: String::new(),
                content: Some(text),
                label: None,
                item_type: None,
                value: None,
                filename: None,
                mime_type: None,
                file_size: None,
                file_wrapped_key: None,
                file_nonce: None,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// File item creation
// ---------------------------------------------------------------------------

/// Prepare an encrypted file item for upload.
///
/// Generates separate keys for the file data and the metadata envelope.
/// Returns the encrypted file blob (for S3) and the encrypted envelope (for the API).
pub fn prepare_file_item(
    master_key: &MasterKey,
    user_id: &str,
    label: &str,
    filename: &str,
    mime_type: &str,
    file_data: &[u8],
) -> Result<PreparedFileItem, ClientError> {
    let enc_key = crypto::derive_subkey(master_key, b"vault-enc")?;
    prepare_file_item_with_enc_key(&enc_key, user_id, label, filename, mime_type, file_data)
}

/// [`prepare_file_item`], given the enc subkey instead of the master key.
pub fn prepare_file_item_with_enc_key(
    enc_key: &[u8; 32],
    user_id: &str,
    label: &str,
    filename: &str,
    mime_type: &str,
    file_data: &[u8],
) -> Result<PreparedFileItem, ClientError> {
    let blob_aad = item_aad(user_id);
    let w_aad = wrap_aad(user_id);

    // Encrypt file data with its own key
    let file_key = random_key();
    let padded_file = padding::pad_plaintext(file_data);
    let encrypted_file = encrypt_blob_v1(&file_key, &padded_file, &blob_aad)?;

    // Wrap file key (stored inside the envelope)
    let file_wrapped = crypto::encrypt_item_v1(enc_key, &*file_key, &w_aad)?;

    // Build metadata envelope
    let envelope = SecretBlob {
        name: label.to_string(),
        content: None,
        label: None,
        item_type: Some("document".into()),
        value: None,
        filename: Some(filename.to_string()),
        mime_type: Some(mime_type.to_string()),
        file_size: Some(file_data.len() as u64),
        file_wrapped_key: Some(file_wrapped.ciphertext.to_vec()),
        file_nonce: Some(file_wrapped.nonce.to_vec()),
    };
    let envelope_json = serde_json::to_vec(&envelope)?;

    // Encrypt envelope with its own key
    let envelope_key = random_key();
    let padded_envelope = padding::pad_plaintext(&envelope_json);
    let envelope_data = encrypt_blob_v1(&envelope_key, &padded_envelope, &blob_aad)?;
    let envelope_b64 = STANDARD.encode(&envelope_data);

    // Wrap envelope key
    let wrapped = crypto::encrypt_item_v1(enc_key, &*envelope_key, &w_aad)?;

    Ok(PreparedFileItem {
        envelope_b64,
        wrapped_key: wrapped.ciphertext,
        nonce: wrapped.nonce,
        encrypted_file,
    })
}

// ---------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------

/// Prepare the key material for user registration.
///
/// Writes exactly what vault-ui's `generateRegistrationKeys` writes, so
/// every client can unlock the account (#339):
///
/// - a random master key, wrapped under `HKDF(Argon2id(password),
///   "vault-enc")` with an empty AAD, because the user id doesn't exist
///   until the server answers;
/// - an X25519 private key under `HKDF(master_key, "vault-enc")` with AAD
///   `privkey`;
///
/// both in the V1 concatenated framing. Clients re-wrap them under the
/// user-bound AADs (`master:<id>`, `privkey:<id>`) after the first login.
pub fn prepare_registration(password: &str) -> Result<RegistrationPayload, ClientError> {
    let mut client_salt = vec![0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut client_salt);

    let password_key = crypto::derive_master_key(password.as_bytes(), &client_salt)?;
    let auth_key = crypto::derive_subkey(&password_key, b"vault-auth")?;
    let key_wrapping_key = crypto::derive_subkey(&password_key, b"vault-enc")?;

    let master_key = MasterKey::from_bytes(*random_key());
    let encrypted_master_key =
        crypto::encrypt_concat_v1(&key_wrapping_key, master_key.as_bytes(), b"")?;

    let enc_key = crypto::derive_subkey(&master_key, b"vault-enc")?;
    let (privkey, pubkey) = crypto::generate_x25519_keypair();
    let encrypted_private_key = crypto::encrypt_concat_v1(&enc_key, &*privkey, b"privkey")?;

    Ok(RegistrationPayload {
        auth_key_hex: hex::encode(&*auth_key),
        public_key: pubkey,
        encrypted_private_key,
        client_salt,
        encrypted_master_key,
        master_key,
    })
}

/// Derive the master key and auth key for login.
pub fn prepare_login(password: &str, client_salt: &[u8]) -> Result<LoginPayload, ClientError> {
    let master_key = crypto::derive_master_key(password.as_bytes(), client_salt)?;
    let auth_key = crypto::derive_subkey(&master_key, b"vault-auth")?;

    Ok(LoginPayload {
        master_key,
        auth_key_hex: hex::encode(&*auth_key),
    })
}

// ---------------------------------------------------------------------------
// API keys
// ---------------------------------------------------------------------------

/// Prepare a full-access API key that wraps the user's master key.
pub fn prepare_api_key_full(master_key: &MasterKey) -> Result<PreparedApiKeyFull, ClientError> {
    let secret = random_key();
    let (wrapping_key, auth_key) = crypto::derive_api_key_keys(&secret)?;
    let wrapped_master_key = crypto::wrap_master_key(&wrapping_key, master_key)?;

    Ok(PreparedApiKeyFull {
        key_prefix: format!("vk_{}", hex::encode(&secret[..4])),
        secret,
        auth_key_hex: hex::encode(&*auth_key),
        wrapped_master_key,
    })
}

/// Prepare a scoped API key with its own X25519 keypair.
pub fn prepare_api_key_scoped() -> Result<PreparedApiKeyScoped, ClientError> {
    let secret = random_key();
    let (wrapping_key, auth_key) = crypto::derive_api_key_keys(&secret)?;

    let (privkey, pubkey) = crypto::generate_x25519_keypair();
    let wrapped_privkey = crypto::wrap_master_key(&wrapping_key, &MasterKey::from_bytes(*privkey))?;

    Ok(PreparedApiKeyScoped {
        key_prefix: format!("vk_{}", hex::encode(&secret[..4])),
        secret,
        auth_key_hex: hex::encode(&*auth_key),
        encrypted_private_key: wrapped_privkey,
        public_key: pubkey,
    })
}

// ---------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------

/// Encrypt a group name and wrap its key.
///
/// Returns `(encrypted_blob_b64, wrapped_key, nonce)` ready for POST /groups.
pub fn encrypt_group(
    master_key: &MasterKey,
    user_id: &str,
    name: &str,
) -> Result<(String, Vec<u8>, [u8; NONCE_LEN]), ClientError> {
    // Padded like every other item writer (#267), and under the item AAD
    // that vault-ui, Python and mobile use for groups (#362).
    let blob_json =
        crate::padding::pad_plaintext(serde_json::json!({ "name": name }).to_string().as_bytes());
    let g_aad = item_aad(user_id);
    let w_aad = wrap_aad(user_id);

    let group_key = random_key();
    let blob_data = encrypt_blob_v1(&group_key, &blob_json, &g_aad)?;
    let blob_b64 = STANDARD.encode(&blob_data);

    let enc_key = crypto::derive_subkey(master_key, b"vault-enc")?;
    let wrapped = crypto::encrypt_item_v1(&enc_key, &*group_key, &w_aad)?;

    Ok((blob_b64, wrapped.ciphertext, wrapped.nonce))
}

/// Decrypt a group's name from its encrypted blob and wrapped key.
pub fn decrypt_group_name(
    master_key: &MasterKey,
    user_id: &str,
    wrapped_key: &[u8],
    nonce: &[u8],
    encrypted_blob_b64: &str,
) -> Result<String, ClientError> {
    let enc_key = crypto::derive_subkey(master_key, b"vault-enc")?;
    let w_aad = wrap_aad(user_id);
    let group_key = unwrap_item_key(&enc_key, wrapped_key, nonce, &w_aad)?;

    let blob_data = STANDARD
        .decode(encrypted_blob_b64)
        .map_err(|_| ClientError::Base64Decode)?;

    if blob_data.is_empty() {
        return Err(ClientError::Crypto(CryptoError::DecryptionFailed));
    }

    let plaintext = if blob_data[0] == CIPHERTEXT_V1 && blob_data.len() > 25 {
        let nonce = &blob_data[1..25];
        let ciphertext = &blob_data[25..];
        // Groups are written under `item:`; vault-cli wrote `group:`
        // before #362.
        crypto::decrypt_item_auto(&group_key, ciphertext, nonce, &item_aad(user_id)).or_else(
            |_| {
                crypto::decrypt_item_auto(&group_key, ciphertext, nonce, &legacy_group_aad(user_id))
            },
        )?
    } else if blob_data.len() > NONCE_LEN {
        crypto::decrypt_item(&group_key, &blob_data[NONCE_LEN..], &blob_data[..NONCE_LEN])?
    } else {
        return Err(ClientError::Crypto(CryptoError::DecryptionFailed));
    };

    let parsed: serde_json::Value =
        serde_json::from_slice(crate::padding::unpad_exact(&plaintext)?)?;
    parsed["name"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or(ClientError::Crypto(CryptoError::DecryptionFailed))
}

// ---------------------------------------------------------------------------
// Will payload
// ---------------------------------------------------------------------------

/// Prepare a will payload: wrap each item key with a random will key,
/// then wrap the will key for the heir using X25519.
pub fn prepare_will_payload(
    user_id: &str,
    items: &[WillItemKey],
    heir_pubkey: &[u8; 32],
) -> Result<PreparedWillPayload, ClientError> {
    let will_key = random_key();
    let w_aad = will_aad(user_id);

    let mut wrapped_items = serde_json::Map::new();
    for item in items {
        let enc = crypto::encrypt_item_v1(&will_key, &*item.item_key, &w_aad)?;
        // Store as base64(nonce || ciphertext) for each item
        let mut buf = Vec::with_capacity(NONCE_LEN + enc.ciphertext.len());
        buf.extend_from_slice(&enc.nonce);
        buf.extend_from_slice(&enc.ciphertext);
        wrapped_items.insert(
            item.item_id.clone(),
            serde_json::Value::String(STANDARD.encode(&buf)),
        );
    }

    // Wrap will key for heir
    let (encrypted_will_key, ephemeral_pubkey) =
        crypto::wrap_key_for_grant(&will_key, heir_pubkey)?;

    Ok(PreparedWillPayload {
        wrapped_items,
        encrypted_will_key,
        ephemeral_pubkey,
    })
}

// ---------------------------------------------------------------------------
// Password change
// ---------------------------------------------------------------------------

/// Result of [`prepare_password_change`].
#[derive(Debug)]
pub struct PasswordChangePayload {
    /// Hex-encoded new auth key.
    pub new_auth_key_hex: String,
    /// The private key, unchanged, re-wrapped under the master key's
    /// `vault-enc` subkey with AAD `privkey:<user_id>`.
    pub new_encrypted_private_key: Vec<u8>,
    /// New random client salt (16 bytes).
    pub new_client_salt: Vec<u8>,
    /// The master key, unchanged, wrapped under the new password with AAD
    /// `master:<user_id>`.
    pub new_encrypted_master_key: Vec<u8>,
    /// Hex-encoded current auth key (for server verification).
    pub current_auth_key_hex: String,
    /// The key derived from the new password (Argon2id output). Not the
    /// account master key, which a password change doesn't touch.
    pub new_master_key: MasterKey,
}

/// Prepare key material for a password change.
///
/// The master key and private key stay the same; only the master key's
/// wrap moves to the new password. Both are written as vault-ui's
/// `changePassword` writes them (#339).
pub fn prepare_password_change(
    current_password: &str,
    new_password: &str,
    current_client_salt: &[u8],
    encrypted_private_key: &[u8],
    master_key: &MasterKey,
    user_id: &str,
) -> Result<PasswordChangePayload, ClientError> {
    // Derive current auth key (for server verification)
    let current_password_key =
        crypto::derive_master_key(current_password.as_bytes(), current_client_salt)?;
    let current_auth_key = crypto::derive_subkey(&current_password_key, b"vault-auth")?;

    // The private key lives under the master key, not the password.
    let private_key = decrypt_private_key_from_master(master_key, encrypted_private_key, user_id)?;
    let enc_key = crypto::derive_subkey(master_key, b"vault-enc")?;
    let new_encrypted_private_key = crypto::encrypt_concat_v1(
        &enc_key,
        &*private_key,
        format!("privkey:{}", user_id).as_bytes(),
    )?;

    // Generate new salt and derive new keys
    let mut new_client_salt = vec![0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut new_client_salt);

    let new_password_key = crypto::derive_master_key(new_password.as_bytes(), &new_client_salt)?;
    let new_auth_key = crypto::derive_subkey(&new_password_key, b"vault-auth")?;
    let new_key_wrapping_key = crypto::derive_subkey(&new_password_key, b"vault-enc")?;
    let new_encrypted_master_key = crypto::encrypt_concat_v1(
        &new_key_wrapping_key,
        master_key.as_bytes(),
        format!("master:{}", user_id).as_bytes(),
    )?;

    Ok(PasswordChangePayload {
        new_auth_key_hex: hex::encode(&*new_auth_key),
        new_encrypted_private_key,
        new_client_salt,
        new_encrypted_master_key,
        current_auth_key_hex: hex::encode(&*current_auth_key),
        new_master_key: new_password_key,
    })
}

// ---------------------------------------------------------------------------
// Key management helpers
// ---------------------------------------------------------------------------

/// Decrypt a user's X25519 private key using their master key.
/// Derives the enc_subkey internally.
///
/// Accepts every way a client has stored it, in order:
///
/// 1. V1 concatenated framing, AAD `privkey:<user_id>`: after the first
///    login or a password change in vault-ui, and from vault-core's
///    [`prepare_password_change`] on.
/// 2. V1 concatenated framing, AAD `privkey`: registration in vault-ui and
///    vault-mobile, and from vault-core's [`prepare_registration`] on.
/// 3. `nonce(24) || 0x01 || ct`, AAD `privkey`: vault-cli registrations
///    before #339.
///
/// Trying each in turn is safe: the AEAD authenticates, so a wrong guess
/// fails rather than yielding a wrong key.
pub fn decrypt_private_key_from_master(
    master_key: &MasterKey,
    encrypted_private_key: &[u8],
    user_id: &str,
) -> Result<Zeroizing<[u8; KEY_LEN]>, ClientError> {
    let enc_key = crypto::derive_subkey(master_key, b"vault-enc")?;
    let user_aad = format!("privkey:{}", user_id);
    let plaintext = crypto::decrypt_concat_v1(&enc_key, encrypted_private_key, user_aad.as_bytes())
        .or_else(|_| crypto::decrypt_concat_v1(&enc_key, encrypted_private_key, b"privkey"));
    match plaintext {
        Ok(p) if p.len() == KEY_LEN => {
            let mut key = Zeroizing::new([0u8; KEY_LEN]);
            key.copy_from_slice(&p);
            Ok(key)
        }
        Ok(_) => Err(crypto::CryptoError::InvalidKeyLength.into()),
        Err(_) => Ok(crypto::decrypt_private_key(
            &enc_key,
            encrypted_private_key,
        )?),
    }
}

/// Result of [`prepare_will_payload_mnemonic`].
#[cfg(feature = "drops")]
#[derive(Debug, Clone)]
pub struct PreparedWillPayloadMnemonic {
    /// Map of item_id → base64(nonce || ciphertext) for each included item.
    pub wrapped_items: serde_json::Map<String, serde_json::Value>,
    /// Will key wrapped with the mnemonic-derived wrapping key: nonce(24) || ciphertext.
    pub encrypted_will_key: Vec<u8>,
    /// Hex-encoded lookup key for server-side lookup by the heir.
    pub lookup_key: String,
    /// The generated BIP39 mnemonic (must be shared with the heir out-of-band).
    pub mnemonic: String,
}

/// Prepare a will payload using a BIP39 mnemonic for an heir without an account.
///
/// Generates a random will key, wraps each item key with it, then wraps the
/// will key with a key derived from a new BIP39 mnemonic. The heir recovers
/// access by providing the mnemonic.
#[cfg(feature = "drops")]
pub fn prepare_will_payload_mnemonic(
    user_id: &str,
    items: &[WillItemKey],
) -> Result<PreparedWillPayloadMnemonic, ClientError> {
    let will_key = random_key();
    let w_aad = will_aad(user_id);

    let mut wrapped_items = serde_json::Map::new();
    for item in items {
        let enc = crypto::encrypt_item_v1(&will_key, &*item.item_key, &w_aad)?;
        let mut buf = Vec::with_capacity(NONCE_LEN + enc.ciphertext.len());
        buf.extend_from_slice(&enc.nonce);
        buf.extend_from_slice(&enc.ciphertext);
        wrapped_items.insert(
            item.item_id.clone(),
            serde_json::Value::String(STANDARD.encode(&buf)),
        );
    }

    // Generate mnemonic and derive keys
    let mnemonic = crate::drops::generate_bip39_mnemonic();
    let wrapping_key = crate::drops::derive_drop_wrapping_key(&mnemonic, 2);
    let lookup_key = crate::drops::derive_drop_lookup_key(&mnemonic);

    // Wrap will key with mnemonic-derived wrapping key (V1)
    let enc = crypto::encrypt_item_v1(&wrapping_key, &*will_key, b"will-wrap")?;
    let mut encrypted_will_key = Vec::with_capacity(NONCE_LEN + enc.ciphertext.len());
    encrypted_will_key.extend_from_slice(&enc.nonce);
    encrypted_will_key.extend_from_slice(&enc.ciphertext);

    Ok(PreparedWillPayloadMnemonic {
        wrapped_items,
        encrypted_will_key,
        lookup_key,
        mnemonic,
    })
}

/// Result of wrapping a key for the user.
#[derive(Debug, Clone)]
pub struct WrappedKeyResult {
    /// Wrapped key ciphertext (V1 format).
    pub wrapped_key: Vec<u8>,
    /// Nonce used for wrapping.
    pub nonce: [u8; NONCE_LEN],
}

/// Wrap a raw 32-byte key under the user's encryption subkey (V1 with AAD).
pub fn wrap_key_for_user(
    master_key: &MasterKey,
    user_id: &str,
    raw_key: &[u8; 32],
) -> Result<WrappedKeyResult, ClientError> {
    let enc_key = crypto::derive_subkey(master_key, b"vault-enc")?;
    let w_aad = wrap_aad(user_id);
    let wrapped = crypto::encrypt_item_v1(&enc_key, raw_key, &w_aad)?;
    Ok(WrappedKeyResult {
        wrapped_key: wrapped.ciphertext,
        nonce: wrapped.nonce,
    })
}

/// Decrypt a raw encrypted blob (V0/V1 auto-detection).
///
/// This is the canonical way to decrypt item/grant blobs. It handles
/// V1 format (0x01 + nonce + ciphertext) and V0 format (nonce + ciphertext).
pub fn decrypt_blob(
    item_key: &[u8; 32],
    blob_data: &[u8],
    user_id: &str,
) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    Ok(crate::envelope::decrypt_blob_bytes(
        blob_data, item_key, user_id,
    )?)
}

/// Unwrap an owned item key and re-wrap it for an API key's public key.
///
/// Used when granting items to scoped API keys.
pub fn grant_item_to_api_key(
    master_key: &MasterKey,
    user_id: &str,
    item_wrapped_key: &[u8],
    item_nonce: &[u8],
    api_key_pubkey: &[u8; 32],
) -> Result<crypto::WrappedKey, ClientError> {
    let item_key = unwrap_owned_item_key(master_key, user_id, item_wrapped_key, item_nonce)?;
    Ok(crypto::wrap_key_for_recipient_v1(
        &item_key,
        api_key_pubkey,
    )?)
}

// ---------------------------------------------------------------------------
// Link-secret grants
// ---------------------------------------------------------------------------

/// Result of [`prepare_link_grant`].
#[derive(Debug)]
pub struct PreparedLinkGrant {
    /// Item key wrapped with the link_secret (V1 ciphertext, empty AAD).
    pub wrapped_key: Vec<u8>,
    /// Nonce used for wrapping the item key.
    pub nonce: [u8; NONCE_LEN],
    /// The 32-byte link secret (caller must keep to build share URL).
    pub link_secret: Zeroizing<[u8; 32]>,
    /// The 32-byte claim key (caller encodes into share URL).
    pub claim_key: Zeroizing<[u8; 32]>,
    /// The link_secret encrypted with the claim_key (AES-256-GCM).
    pub claim_ciphertext: Vec<u8>,
    /// SHA-256 hash of the claim_key, hex-encoded (for server lookup).
    pub claim_token_hash: String,
    /// If the item has a file blob key, this wraps the file key with link_secret.
    /// Format: nonce(24) || ciphertext.
    pub file_wrapped_key: Option<Vec<u8>>,
}

/// Prepare a link-secret grant for an item.
///
/// This generates a random link_secret and claim_key, wraps the item key
/// with the link_secret, and encrypts the link_secret with the claim_key.
/// The caller builds a share URL containing the base64url-encoded claim_key.
///
/// If `file_key` is provided (for file items), it is also wrapped with the
/// link_secret in nonce(24) || ciphertext format.
pub fn prepare_link_grant(
    item_key: &[u8; 32],
    file_key: Option<&[u8; 32]>,
) -> Result<PreparedLinkGrant, ClientError> {
    use sha2::{Digest, Sha256};

    let link_secret = random_key();
    let claim_key = random_key();

    // Wrap item_key with link_secret (V1, empty AAD for cross-platform compat)
    let ls_wrapped = crypto::encrypt_item_v1(&link_secret, item_key, b"")?;

    // Encrypt link_secret with claim_key (AES-256-GCM)
    let claim_ciphertext = crypto::encrypt_claim_secret(&claim_key, &link_secret)?;

    // Hash claim_key for server-side lookup
    let claim_token_hash = hex::encode(Sha256::digest(&*claim_key));

    // Optionally wrap file key
    let file_wrapped_key = match file_key {
        Some(fk) => {
            let enc = crypto::encrypt_item_v1(&link_secret, fk, b"link-file")?;
            let mut buf = Vec::with_capacity(NONCE_LEN + enc.ciphertext.len());
            buf.extend_from_slice(&enc.nonce);
            buf.extend_from_slice(&enc.ciphertext);
            Some(buf)
        }
        None => None,
    };

    Ok(PreparedLinkGrant {
        wrapped_key: ls_wrapped.ciphertext,
        nonce: ls_wrapped.nonce,
        link_secret,
        claim_key,
        claim_ciphertext,
        claim_token_hash,
        file_wrapped_key,
    })
}

/// Decrypt an item from a link-secret grant.
///
/// Given the claim_key (from the share URL) and the grant's claim_ciphertext
/// and wrapped_key, recovers the item key and decrypts the blob.
pub fn decrypt_link_grant(
    claim_key: &[u8; 32],
    claim_ciphertext: &[u8],
    wrapped_key: &[u8],
    nonce: &[u8],
    blob_data: &[u8],
    grantor_id: &str,
) -> Result<SecretBlob, ClientError> {
    let link_secret = crypto::decrypt_claim_secret(claim_key, claim_ciphertext)?;
    let item_key_plain = crypto::decrypt_item_auto(&link_secret, wrapped_key, nonce, b"")?;
    if item_key_plain.len() != 32 {
        return Err(ClientError::InvalidKeyLength);
    }
    let mut item_key = Zeroizing::new([0u8; 32]);
    item_key.copy_from_slice(&item_key_plain);

    let decrypted = crate::envelope::decrypt_blob_bytes(blob_data, &item_key, grantor_id)?;
    let unpadded = crate::padding::unpad_exact(&decrypted)?;

    match serde_json::from_slice::<SecretBlob>(unpadded) {
        Ok(blob) => Ok(blob),
        Err(_) => {
            let text = String::from_utf8_lossy(unpadded).into_owned();
            Ok(SecretBlob {
                name: String::new(),
                content: Some(text),
                label: None,
                item_type: None,
                value: None,
                filename: None,
                mime_type: None,
                file_size: None,
                file_wrapped_key: None,
                file_nonce: None,
            })
        }
    }
}

/// Unwrap a link-secret grant's item key without decrypting the blob.
///
/// Returns the raw 32-byte item key recovered from the claim_key flow,
/// wrapped in `Zeroizing` so it wipes on drop.
pub fn unwrap_link_grant_key(
    claim_key: &[u8; 32],
    claim_ciphertext: &[u8],
    wrapped_key: &[u8],
    nonce: &[u8],
) -> Result<Zeroizing<[u8; 32]>, ClientError> {
    let link_secret = crypto::decrypt_claim_secret(claim_key, claim_ciphertext)?;
    let item_key_plain = crypto::decrypt_item_auto(&link_secret, wrapped_key, nonce, b"")?;
    if item_key_plain.len() != 32 {
        return Err(ClientError::InvalidKeyLength);
    }
    let mut item_key = Zeroizing::new([0u8; 32]);
    item_key.copy_from_slice(&item_key_plain);
    Ok(item_key)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_master_key() -> MasterKey {
        MasterKey::from_bytes([42u8; 32])
    }

    fn envelope(name: &str, content: &str) -> SecretBlob {
        SecretBlob {
            name: name.into(),
            content: Some(content.into()),
            label: None,
            item_type: Some("note".into()),
            value: None,
            filename: None,
            mime_type: None,
            file_size: None,
            file_wrapped_key: None,
            file_nonce: None,
        }
    }

    // #363: vault-desktop holds only the enc subkey. Its items must be
    // ordinary items that the master-key readers open, and the reverse.
    #[test]
    fn enc_key_writer_and_master_key_reader_agree() {
        let mk = test_master_key();
        let user_id = "desktop-user";
        let enc_key = crypto::derive_subkey(&mk, b"vault-enc").unwrap();

        let p =
            prepare_item_create_with_enc_key(&enc_key, user_id, &envelope("Wifi", "pw")).unwrap();
        let blob = STANDARD.decode(&p.encrypted_blob_b64).unwrap();
        let read = decrypt_owned_item(&mk, user_id, &p.wrapped_key, &p.nonce, &blob).unwrap();
        assert_eq!(read.name, "Wifi");
        assert_eq!(read.secret_value(), Some("pw"));

        let p = prepare_item_create(&mk, user_id, "Web", "x", None).unwrap();
        let blob = STANDARD.decode(&p.encrypted_blob_b64).unwrap();
        let read =
            decrypt_owned_item_with_enc_key(&enc_key, user_id, &p.wrapped_key, &p.nonce, &blob)
                .unwrap();
        assert_eq!(read.name, "Web");
    }

    #[test]
    fn enc_key_file_item_roundtrip() {
        let mk = test_master_key();
        let user_id = "desktop-user";
        let enc_key = crypto::derive_subkey(&mk, b"vault-enc").unwrap();
        let data = b"file bytes".to_vec();

        let p = prepare_file_item_with_enc_key(
            &enc_key,
            user_id,
            "Scan",
            "scan.pdf",
            "application/pdf",
            &data,
        )
        .unwrap();
        // The master-key reader opens the envelope the enc-key writer made.
        let env =
            decrypt_owned_inline_envelope(&mk, user_id, &p.wrapped_key, &p.nonce, &p.envelope_b64)
                .unwrap();
        assert_eq!(env.filename.as_deref(), Some("scan.pdf"));
        let file =
            decrypt_owned_file_with_enc_key(&enc_key, user_id, &env, &p.encrypted_file).unwrap();
        assert_eq!(file, data);
    }

    #[test]
    fn decrypt_owned_file_refuses_an_envelope_without_a_file_key() {
        let enc_key = crypto::derive_subkey(&test_master_key(), b"vault-enc").unwrap();
        let res = decrypt_owned_file_with_enc_key(&enc_key, "u", &envelope("a", "b"), &[1, 2, 3]);
        assert!(res.is_err());
    }

    #[test]
    fn item_create_decrypt_roundtrip() {
        let mk = test_master_key();
        let user_id = "test-user-123";

        let prepared = prepare_item_create(&mk, user_id, "my-secret", "hunter2", None).unwrap();

        let blob_data = STANDARD.decode(&prepared.encrypted_blob_b64).unwrap();
        let blob = decrypt_owned_item(
            &mk,
            user_id,
            &prepared.wrapped_key,
            &prepared.nonce,
            &blob_data,
        )
        .unwrap();

        assert_eq!(blob.display_name(), "my-secret");
        assert_eq!(blob.secret_value(), Some("hunter2"));
    }

    #[test]
    fn grant_roundtrip() {
        let mk = test_master_key();
        let user_id = "grantor-123";

        // Create an item
        let prepared = prepare_item_create(&mk, user_id, "shared-secret", "s3cr3t", None).unwrap();
        let enc_key = crypto::derive_subkey(&mk, b"vault-enc").unwrap();
        let item_key = unwrap_item_key(
            &enc_key,
            &prepared.wrapped_key,
            &prepared.nonce,
            &wrap_aad(user_id),
        )
        .unwrap();

        // Generate recipient keypair
        let (recipient_privkey, recipient_pubkey) = crypto::generate_x25519_keypair();

        // Create grant
        let grant = prepare_grant(&item_key, &recipient_pubkey).unwrap();

        // Recipient decrypts
        let blob_data = STANDARD.decode(&prepared.encrypted_blob_b64).unwrap();
        let blob = decrypt_granted_item(
            &recipient_privkey,
            &recipient_pubkey,
            &grant.ephemeral_pubkey,
            &grant.grant_wrapped_key,
            &blob_data,
            user_id,
        )
        .unwrap();

        assert_eq!(blob.secret_value(), Some("s3cr3t"));
    }

    #[test]
    fn file_item_roundtrip() {
        let mk = test_master_key();
        let user_id = "file-user";

        let file_data = b"hello world file contents";
        let prepared =
            prepare_file_item(&mk, user_id, "my-doc", "hello.txt", "text/plain", file_data)
                .unwrap();

        // Decrypt the envelope
        let envelope = decrypt_owned_inline_envelope(
            &mk,
            user_id,
            &prepared.wrapped_key,
            &prepared.nonce,
            &prepared.envelope_b64,
        )
        .unwrap();

        assert_eq!(envelope.display_name(), "my-doc");
        assert_eq!(envelope.filename.as_deref(), Some("hello.txt"));
        assert_eq!(envelope.mime_type.as_deref(), Some("text/plain"));
        assert_eq!(envelope.file_size, Some(25));
        assert!(envelope.is_file());

        // Decrypt the file data using the file key from the envelope
        let enc_key = crypto::derive_subkey(&mk, b"vault-enc").unwrap();
        let file_key = unwrap_item_key(
            &enc_key,
            envelope.file_wrapped_key.as_deref().unwrap(),
            envelope.file_nonce.as_deref().unwrap(),
            &wrap_aad(user_id),
        )
        .unwrap();

        let decrypted =
            crate::envelope::decrypt_blob_bytes(&prepared.encrypted_file, &file_key, user_id)
                .unwrap();
        let unpadded = padding::unpad_exact(&decrypted).expect("file blob is V1-padded");
        assert_eq!(unpadded, file_data);
    }

    #[test]
    fn registration_login_roundtrip() {
        let reg = prepare_registration("super-secure-password-123").unwrap();
        assert_eq!(reg.client_salt.len(), 16);
        assert!(!reg.auth_key_hex.is_empty());
        assert_eq!(reg.public_key.len(), 32);

        let login = prepare_login("super-secure-password-123", &reg.client_salt).unwrap();
        assert_eq!(login.auth_key_hex, reg.auth_key_hex);

        // Login unwraps the registration master key (empty AAD) and then
        // the private key, as vault-ui does.
        let mk = crate::unlock::unwrap_master_key_from_encrypted(
            &reg.encrypted_master_key,
            &login.master_key,
            "u1",
        )
        .unwrap();
        assert_eq!(mk.as_bytes(), reg.master_key.as_bytes());
        decrypt_private_key_from_master(&mk, &reg.encrypted_private_key, "u1").unwrap();
    }

    #[test]
    fn api_key_full_roundtrip() {
        let mk = test_master_key();
        let prepared = prepare_api_key_full(&mk).unwrap();

        assert!(prepared.key_prefix.starts_with("vk_"));
        assert!(!prepared.auth_key_hex.is_empty());

        // Verify we can unwrap the master key
        let (wrapping_key, _) = crypto::derive_api_key_keys(&prepared.secret).unwrap();
        let unwrapped =
            crypto::unwrap_master_key(&wrapping_key, &prepared.wrapped_master_key).unwrap();
        assert_eq!(unwrapped.as_bytes(), mk.as_bytes());
    }

    #[test]
    fn api_key_scoped_roundtrip() {
        let prepared = prepare_api_key_scoped().unwrap();

        assert!(prepared.key_prefix.starts_with("vk_"));
        assert_eq!(prepared.public_key.len(), 32);

        // Verify we can unwrap the private key
        let (wrapping_key, _) = crypto::derive_api_key_keys(&prepared.secret).unwrap();
        let unwrapped =
            crypto::unwrap_master_key(&wrapping_key, &prepared.encrypted_private_key).unwrap();
        // Verify the keypair is consistent
        use x25519_dalek::{PublicKey, StaticSecret};
        let secret = StaticSecret::from(*unwrapped.as_bytes());
        let public = PublicKey::from(&secret);
        assert_eq!(*public.as_bytes(), prepared.public_key);
    }

    #[test]
    fn group_encrypt_decrypt_roundtrip() {
        let mk = test_master_key();
        let user_id = "group-user";

        let (blob_b64, wrapped_key, nonce) = encrypt_group(&mk, user_id, "My Group").unwrap();

        let name = decrypt_group_name(&mk, user_id, &wrapped_key, &nonce, &blob_b64).unwrap();
        assert_eq!(name, "My Group");
    }

    /// Decrypt a blob under its own key and return the raw plaintext,
    /// to check how a writer framed it.
    fn raw_plaintext(
        mk: &MasterKey,
        user_id: &str,
        wrapped: &[u8],
        nonce: &[u8],
        blob_b64: &str,
        aad: &[u8],
    ) -> Vec<u8> {
        let enc_key = crypto::derive_subkey(mk, b"vault-enc").unwrap();
        let key = unwrap_item_key(&enc_key, wrapped, nonce, &wrap_aad(user_id)).unwrap();
        let blob = STANDARD.decode(blob_b64).unwrap();
        crypto::decrypt_item_auto(&key, &blob[25..], &blob[1..25], aad)
            .unwrap()
            .to_vec()
    }

    // #267: the CLI's secrets, env files and decisions were stored unpadded.
    #[test]
    fn prepare_item_create_pads() {
        let mk = test_master_key();
        let user_id = "pad-user";
        let p = prepare_item_create(&mk, user_id, "label", "value", None).unwrap();
        let raw = raw_plaintext(
            &mk,
            user_id,
            &p.wrapped_key,
            &p.nonce,
            &p.encrypted_blob_b64,
            &item_aad(user_id),
        );
        assert_eq!(raw.len(), 1024);
        let blob: SecretBlob =
            serde_json::from_slice(crate::padding::unpad_exact(&raw).unwrap()).unwrap();
        assert_eq!(blob.secret_value(), Some("value"));
    }

    #[test]
    fn encrypt_group_pads() {
        let mk = test_master_key();
        let user_id = "pad-user";
        let (b64, wrapped, nonce) = encrypt_group(&mk, user_id, "Team").unwrap();
        let raw = raw_plaintext(&mk, user_id, &wrapped, &nonce, &b64, &item_aad(user_id));
        assert_eq!(
            crate::padding::unpad_exact(&raw).unwrap(),
            br#"{"name":"Team"}"#
        );
    }

    /// Encrypt a padded group name under `aad`, as a client other than
    /// vault-core's `encrypt_group` would.
    fn group_written_under(
        mk: &MasterKey,
        user_id: &str,
        name: &str,
        aad: &[u8],
    ) -> (String, Vec<u8>, [u8; NONCE_LEN]) {
        let enc_key = crypto::derive_subkey(mk, b"vault-enc").unwrap();
        let group_key = random_key();
        let plain = crate::padding::pad_plaintext(
            serde_json::json!({ "name": name }).to_string().as_bytes(),
        );
        let blob = encrypt_blob_v1(&group_key, &plain, aad).unwrap();
        let wrapped = crypto::encrypt_item_v1(&enc_key, &*group_key, &wrap_aad(user_id)).unwrap();
        (STANDARD.encode(blob), wrapped.ciphertext, wrapped.nonce)
    }

    // #362: vault-ui, Python and mobile write groups under `item:`.
    #[test]
    fn decrypt_group_name_reads_a_group_written_under_the_item_aad() {
        let mk = test_master_key();
        let user_id = "ui-group";
        let (b64, wrapped, nonce) = group_written_under(&mk, user_id, "Web", &item_aad(user_id));
        let name = decrypt_group_name(&mk, user_id, &wrapped, &nonce, &b64).unwrap();
        assert_eq!(name, "Web");
    }

    // #362: vault-cli wrote groups under `group:` before the fix.
    #[test]
    fn decrypt_group_name_reads_a_group_the_cli_wrote_under_the_group_aad() {
        let mk = test_master_key();
        let user_id = "cli-group";
        let (b64, wrapped, nonce) =
            group_written_under(&mk, user_id, "Cli", &legacy_group_aad(user_id));
        let name = decrypt_group_name(&mk, user_id, &wrapped, &nonce, &b64).unwrap();
        assert_eq!(name, "Cli");
    }

    #[test]
    fn decrypt_group_name_rejects_another_users_aad() {
        let mk = test_master_key();
        let (b64, wrapped, nonce) = group_written_under(&mk, "me", "X", &item_aad("someone-else"));
        assert!(decrypt_group_name(&mk, "me", &wrapped, &nonce, &b64).is_err());
    }

    // Prod held no unpadded group when readers went strict (#267 phase 5).
    #[test]
    fn decrypt_group_name_rejects_an_unpadded_group() {
        let mk = test_master_key();
        let user_id = "legacy-group";
        let enc_key = crypto::derive_subkey(&mk, b"vault-enc").unwrap();
        let group_key = random_key();
        let blob = encrypt_blob_v1(&group_key, br#"{"name":"Old"}"#, &item_aad(user_id)).unwrap();
        let wrapped = crypto::encrypt_item_v1(&enc_key, &*group_key, &wrap_aad(user_id)).unwrap();
        let res = decrypt_group_name(
            &mk,
            user_id,
            &wrapped.ciphertext,
            &wrapped.nonce,
            &STANDARD.encode(blob),
        );
        assert!(matches!(res, Err(ClientError::Padding(_))));
    }

    // vault-ui has always padded its items. A grantee reading one through
    // decrypt_granted_item got the padded buffer back as text. Unpadded items
    // are refused since readers went strict (#267 phase 5).
    #[test]
    fn decrypt_granted_item_reads_padded_and_refuses_unpadded() {
        let grantor = "grantor-267";
        let (privkey, pubkey) = crypto::generate_x25519_keypair();
        for padded in [true, false] {
            let item_key = random_key();
            let json = br#"{"name":"n","content":"secret"}"#;
            let plain = if padded {
                crate::padding::pad_plaintext(json)
            } else {
                json.to_vec()
            };
            let blob = encrypt_blob_v1(&item_key, &plain, &item_aad(grantor)).unwrap();
            let grant = prepare_grant(&item_key, &pubkey).unwrap();
            let got = decrypt_granted_item(
                &privkey,
                &pubkey,
                &grant.ephemeral_pubkey,
                &grant.grant_wrapped_key,
                &blob,
                grantor,
            );
            if padded {
                assert_eq!(got.unwrap().secret_value(), Some("secret"));
            } else {
                assert!(matches!(got, Err(ClientError::Padding(_))));
            }
        }
    }

    #[test]
    fn will_payload_roundtrip() {
        let user_id = "will-owner";
        let (heir_privkey, heir_pubkey) = crypto::generate_x25519_keypair();

        let items = vec![
            WillItemKey {
                item_id: "item-1".into(),
                item_key: Zeroizing::new([1u8; 32]),
            },
            WillItemKey {
                item_id: "item-2".into(),
                item_key: Zeroizing::new([2u8; 32]),
            },
        ];

        let payload = prepare_will_payload(user_id, &items, &heir_pubkey).unwrap();
        assert_eq!(payload.wrapped_items.len(), 2);
        assert!(payload.wrapped_items.contains_key("item-1"));
        assert!(payload.wrapped_items.contains_key("item-2"));

        // Heir unwraps the will key
        let will_key = crypto::unwrap_grant_key(
            &heir_privkey,
            &payload.ephemeral_pubkey,
            &payload.encrypted_will_key,
            &heir_pubkey,
        )
        .unwrap();

        // Heir decrypts each item key
        let w_aad = will_aad(user_id);
        for item in &items {
            let wrapped_b64 = payload.wrapped_items[&item.item_id].as_str().unwrap();
            let wrapped_bytes = STANDARD.decode(wrapped_b64).unwrap();
            let nonce = &wrapped_bytes[..NONCE_LEN];
            let ciphertext = &wrapped_bytes[NONCE_LEN..];
            let decrypted =
                crypto::decrypt_item_auto(&will_key, ciphertext, nonce, &w_aad).unwrap();
            assert_eq!(&*decrypted, &*item.item_key);
        }
    }

    #[test]
    fn decrypt_private_key_from_master_roundtrip() {
        let reg = prepare_registration("test-password-123").unwrap();
        let privkey =
            decrypt_private_key_from_master(&reg.master_key, &reg.encrypted_private_key, "u1")
                .unwrap();
        assert_eq!(privkey.len(), 32);
    }

    /// The private key in each format a client has stored it (#339).
    #[test]
    fn decrypt_private_key_from_master_accepts_every_client_format() {
        let mk = test_master_key();
        let enc = crypto::derive_subkey(&mk, b"vault-enc").unwrap();
        let (sk, _) = crypto::generate_x25519_keypair();

        let upgraded = crypto::encrypt_concat_v1(&enc, &*sk, b"privkey:u1").unwrap();
        let registered = crypto::encrypt_concat_v1(&enc, &*sk, b"privkey").unwrap();
        let old_cli = {
            let e = crypto::encrypt_item_v1(&enc, &*sk, b"privkey").unwrap();
            let mut b = e.nonce.to_vec();
            b.extend_from_slice(&e.ciphertext);
            b
        };
        for blob in [&upgraded, &registered, &old_cli] {
            let got = decrypt_private_key_from_master(&mk, blob, "u1").unwrap();
            assert_eq!(&*got, &*sk);
        }
        // Bound to another user: no fallback opens it.
        let other = crypto::encrypt_concat_v1(&enc, &*sk, b"privkey:u2").unwrap();
        assert!(decrypt_private_key_from_master(&mk, &other, "u1").is_err());
    }

    /// A vault-ui account changes its password through vault-core and
    /// still unlocks: the master key and private key don't change (#339).
    #[test]
    fn password_change_keeps_master_and_private_key() {
        let reg = prepare_registration("old-password-12345").unwrap();
        let change = prepare_password_change(
            "old-password-12345",
            "new-password-67890",
            &reg.client_salt,
            &reg.encrypted_private_key,
            &reg.master_key,
            "u1",
        )
        .unwrap();
        let login = prepare_login("new-password-67890", &change.new_client_salt).unwrap();
        assert_eq!(login.auth_key_hex, change.new_auth_key_hex);
        let mk = crate::unlock::unwrap_master_key_from_encrypted(
            &change.new_encrypted_master_key,
            &login.master_key,
            "u1",
        )
        .unwrap();
        assert_eq!(mk.as_bytes(), reg.master_key.as_bytes());
        let before =
            decrypt_private_key_from_master(&reg.master_key, &reg.encrypted_private_key, "u1")
                .unwrap();
        let after =
            decrypt_private_key_from_master(&mk, &change.new_encrypted_private_key, "u1").unwrap();
        assert_eq!(&*before, &*after);
    }

    #[test]
    fn wrap_key_for_user_roundtrip() {
        let mk = test_master_key();
        let user_id = "test-user";
        let raw_key = [99u8; 32];
        let wrapped = wrap_key_for_user(&mk, user_id, &raw_key).unwrap();
        let unwrapped =
            unwrap_owned_item_key(&mk, user_id, &wrapped.wrapped_key, &wrapped.nonce).unwrap();
        assert_eq!(*unwrapped, raw_key);
    }

    #[test]
    fn grant_item_to_api_key_roundtrip() {
        let mk = test_master_key();
        let user_id = "test-user";

        // Create an item
        let prepared = prepare_item_create(&mk, user_id, "test", "val", None).unwrap();

        // Generate API key pair
        let (api_privkey, api_pubkey) = crypto::generate_x25519_keypair();

        // Grant item to API key
        let grant = grant_item_to_api_key(
            &mk,
            user_id,
            &prepared.wrapped_key,
            &prepared.nonce,
            &api_pubkey,
        )
        .unwrap();

        // API key unwraps (V1)
        let item_key = crypto::unwrap_key_v1(
            &api_privkey,
            &grant.ephemeral_pubkey,
            &grant.wrapped_key,
            &grant.nonce,
            &api_pubkey,
        )
        .unwrap();
        assert_eq!(item_key.len(), 32);
    }

    #[test]
    fn link_grant_roundtrip() {
        let mk = test_master_key();
        let user_id = "link-grant-user";

        // Create an item
        let prepared =
            prepare_item_create(&mk, user_id, "shared-link", "link-secret-val", None).unwrap();
        let item_key =
            unwrap_owned_item_key(&mk, user_id, &prepared.wrapped_key, &prepared.nonce).unwrap();

        // Create link grant
        let lg = prepare_link_grant(&item_key, None).unwrap();
        assert!(!lg.claim_ciphertext.is_empty());
        assert_eq!(lg.claim_token_hash.len(), 64); // hex-encoded SHA-256
        assert!(lg.file_wrapped_key.is_none());

        // Decrypt via link grant
        let blob_data = STANDARD.decode(&prepared.encrypted_blob_b64).unwrap();
        let blob = decrypt_link_grant(
            &*lg.claim_key,
            &lg.claim_ciphertext,
            &lg.wrapped_key,
            &lg.nonce,
            &blob_data,
            user_id,
        )
        .unwrap();
        assert_eq!(blob.secret_value(), Some("link-secret-val"));
    }

    #[test]
    fn link_grant_with_file_key() {
        let item_key = [1u8; 32];
        let file_key = [2u8; 32];

        let lg = prepare_link_grant(&item_key, Some(&file_key)).unwrap();
        assert!(lg.file_wrapped_key.is_some());

        // Unwrap item key
        let recovered = unwrap_link_grant_key(
            &*lg.claim_key,
            &lg.claim_ciphertext,
            &lg.wrapped_key,
            &lg.nonce,
        )
        .unwrap();
        assert_eq!(*recovered, item_key);

        // Unwrap file key from link_secret (nonce(24) || V1 ciphertext)
        let file_wrapped = lg.file_wrapped_key.unwrap();
        let nonce = &file_wrapped[..NONCE_LEN];
        let ct = &file_wrapped[NONCE_LEN..];
        let file_recovered =
            crypto::decrypt_item_auto(&*lg.link_secret, ct, nonce, b"link-file").unwrap();
        assert_eq!(&*file_recovered, &file_key);
    }

    #[test]
    fn unwrap_link_grant_key_roundtrip() {
        let item_key = [42u8; 32];
        let lg = prepare_link_grant(&item_key, None).unwrap();
        let recovered = unwrap_link_grant_key(
            &*lg.claim_key,
            &lg.claim_ciphertext,
            &lg.wrapped_key,
            &lg.nonce,
        )
        .unwrap();
        assert_eq!(*recovered, item_key);
    }

    #[cfg(feature = "drops")]
    #[test]
    fn will_payload_mnemonic_roundtrip() {
        let user_id = "will-owner-mnemonic";
        let items = vec![
            WillItemKey {
                item_id: "item-a".into(),
                item_key: Zeroizing::new([10u8; 32]),
            },
            WillItemKey {
                item_id: "item-b".into(),
                item_key: Zeroizing::new([20u8; 32]),
            },
        ];

        let payload = prepare_will_payload_mnemonic(user_id, &items).unwrap();
        assert_eq!(payload.wrapped_items.len(), 2);
        assert_eq!(payload.mnemonic.split_whitespace().count(), 12);
        assert_eq!(payload.lookup_key.len(), 64); // hex-encoded 32 bytes

        // Heir recovers: derive wrapping key from mnemonic, unwrap will key
        let wrapping_key = crate::drops::derive_drop_wrapping_key(&payload.mnemonic, 2);
        let ewk = &payload.encrypted_will_key;
        let nonce = &ewk[..NONCE_LEN];
        let ct = &ewk[NONCE_LEN..];
        let will_key_plain =
            crypto::decrypt_item_auto(&wrapping_key, ct, nonce, b"will-wrap").unwrap();
        let mut wk_arr = [0u8; 32];
        wk_arr.copy_from_slice(&will_key_plain);
        let will_key = wk_arr;

        // Decrypt each item key
        let w_aad = will_aad(user_id);
        for item in &items {
            let wrapped_b64 = payload.wrapped_items[&item.item_id].as_str().unwrap();
            let wrapped_bytes = STANDARD.decode(wrapped_b64).unwrap();
            let nonce = &wrapped_bytes[..NONCE_LEN];
            let ciphertext = &wrapped_bytes[NONCE_LEN..];
            let decrypted =
                crypto::decrypt_item_auto(&will_key, ciphertext, nonce, &w_aad).unwrap();
            assert_eq!(&*decrypted, &*item.item_key);
        }
    }

    // Regression: keep the secret-bearing fields wrapped in Zeroizing so the
    // bytes wipe on drop. A future "simplification" that strips the wrapper
    // trips this test at compile time.
    #[test]
    fn sensitive_struct_fields_are_zeroizing() {
        let mk = test_master_key();
        let full = prepare_api_key_full(&mk).unwrap();
        let _: Zeroizing<[u8; 32]> = full.secret;

        let scoped = prepare_api_key_scoped().unwrap();
        let _: Zeroizing<[u8; 32]> = scoped.secret;

        let item = WillItemKey {
            item_id: "x".into(),
            item_key: Zeroizing::new([0u8; 32]),
        };
        let _: Zeroizing<[u8; 32]> = item.item_key;
    }
}
