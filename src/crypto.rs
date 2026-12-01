use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// XChaCha20-Poly1305 key length in bytes.
pub const KEY_LEN: usize = 32;
/// XChaCha20-Poly1305 nonce length in bytes (192-bit).
pub const NONCE_LEN: usize = 24;
/// X25519 / Ed25519 public key length in bytes.
pub const PUBKEY_LEN: usize = 32;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("decryption failed")]
    DecryptionFailed,
    #[error("key derivation failed")]
    KeyDerivationFailed,
    #[error("invalid key length")]
    InvalidKeyLength,
    #[error("invalid nonce length")]
    InvalidNonceLength,
    /// A public key failed to parse or is outside the accepted parameters
    /// (for example an RSA modulus below 3072 bits).
    #[error("invalid key")]
    InvalidKey,
    /// Per-row `format_version` column (#122 Phase 2) carried a value
    /// that this build doesn't know how to decode. Distinct from
    /// `DecryptionFailed` so operability tooling can tell a forward-
    /// compat mismatch (likely a deploy ordering issue) from an actual
    /// AEAD authentication failure (likely tampering or a real bug).
    #[error("unsupported format_version: {0}")]
    UnsupportedFormatVersion(i16),
}

#[derive(Zeroize)]
#[zeroize(drop)]
pub struct MasterKey([u8; 32]);

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

impl MasterKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        MasterKey(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

pub struct EncryptedPayload {
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; NONCE_LEN],
}

pub struct WrappedKey {
    pub wrapped_key: Vec<u8>,
    pub ephemeral_pubkey: [u8; PUBKEY_LEN],
    pub nonce: [u8; NONCE_LEN],
}

/// Version byte prepended to V1 ciphertexts.
pub const CIPHERTEXT_V1: u8 = 0x01;

/// Derive a master key from a password using Argon2id.
///
/// Parameters: 64 MiB memory, 3 iterations, 1 parallelism.
/// These exceed OWASP minimum (47 MiB) and provide strong GPU/ASIC resistance.
pub fn derive_master_key(password: &[u8], salt: &[u8]) -> Result<MasterKey, CryptoError> {
    use argon2::{Argon2, Params};

    let params = Params::new(64 * 1024, 3, 1, Some(KEY_LEN))
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(password, salt, &mut key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(MasterKey(key))
}

/// Legacy derivation using Argon2::default() (19 MiB, 2 iterations, 1 parallelism).
/// Used to decrypt data encrypted before the parameter upgrade.
pub fn derive_master_key_legacy(password: &[u8], salt: &[u8]) -> Result<MasterKey, CryptoError> {
    use argon2::Argon2;

    let argon2 = Argon2::default();

    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(password, salt, &mut key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(MasterKey(key))
}

/// Derive a subkey from a master key using HKDF-SHA256.
pub fn derive_subkey(
    master: &MasterKey,
    info: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    use hkdf::Hkdf;
    use sha2::Sha256;

    let hkdf = Hkdf::<Sha256>::new(None, master.as_bytes());
    let mut subkey = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(info, subkey.as_mut())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(subkey)
}

/// V0 emit primitive (XChaCha20-Poly1305, no AAD). Test-only fixture:
/// every production V0 emitter was removed in #176 (item blob/master/key
/// wraps) and #178 (X25519 grant wrap). Kept compileable so the V0 read
/// primitives (`decrypt_item`, `unwrap_key`) — which still serve legacy
/// rows — remain testable against fresh ciphertext rather than only
/// against vintage fixtures.
#[cfg(test)]
pub(crate) fn encrypt_item(
    key: &[u8; KEY_LEN],
    plaintext: &[u8],
) -> Result<EncryptedPayload, CryptoError> {
    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        XChaCha20Poly1305, XNonce,
    };
    use rand::rngs::OsRng;
    use rand::RngCore;

    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::InvalidKeyLength)?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(EncryptedPayload {
        ciphertext,
        nonce: nonce_bytes,
    })
}

/// Decrypt ciphertext with a 256-bit key using XChaCha20-Poly1305.
/// Returns Zeroizing<Vec<u8>> so plaintext is wiped from memory on drop.
pub fn decrypt_item(
    key: &[u8; KEY_LEN],
    ciphertext: &[u8],
    nonce: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        XChaCha20Poly1305, XNonce,
    };

    if nonce.len() != NONCE_LEN {
        return Err(CryptoError::InvalidNonceLength);
    }

    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::InvalidKeyLength)?;
    let nonce = XNonce::from_slice(nonce);

    cipher
        .decrypt(nonce, ciphertext)
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::DecryptionFailed)
}

/// V0 X25519 grant wrap test-only fixture. The production emitter was
/// deleted in #178 (residual #122 cleanup) — every live emit path now
/// uses [`wrap_key_for_recipient_v1`] with key-bound HKDF and AAD. Kept
/// compileable so [`unwrap_key`], which still serves legacy
/// `format_version = 0` rows on `api_key_grants`, can be exercised
/// against a fresh roundtrip and not just static fixtures.
#[cfg(test)]
fn wrap_key_for_recipient_v0_for_test(
    item_key: &[u8; KEY_LEN],
    recipient_public_key: &[u8; PUBKEY_LEN],
) -> Result<WrappedKey, CryptoError> {
    use hkdf::Hkdf;
    use sha2::Sha256;
    use x25519_dalek::{EphemeralSecret, PublicKey};

    let ephemeral_secret = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
    let ephemeral_public = PublicKey::from(&ephemeral_secret);

    let recipient_pk = PublicKey::from(*recipient_public_key);
    let shared_secret = ephemeral_secret.diffie_hellman(&recipient_pk);

    // Reject non-contributory inputs (low-order points yield all-zero shared secret).
    if shared_secret.as_bytes().iter().all(|&b| b == 0) {
        return Err(CryptoError::KeyDerivationFailed);
    }

    let hkdf = Hkdf::<Sha256>::new(None, shared_secret.as_bytes());
    let mut wrap_key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(b"vault-grant-wrap", wrap_key.as_mut())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let encrypted = encrypt_item(&wrap_key, item_key)?;

    Ok(WrappedKey {
        wrapped_key: encrypted.ciphertext,
        ephemeral_pubkey: *ephemeral_public.as_bytes(),
        nonce: encrypted.nonce,
    })
}

/// Unwrap an item key using the recipient's private key.
pub fn unwrap_key(
    recipient_private_key: &[u8; KEY_LEN],
    ephemeral_pubkey: &[u8; PUBKEY_LEN],
    wrapped_key: &[u8],
    nonce: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    use hkdf::Hkdf;
    use sha2::Sha256;
    use x25519_dalek::{PublicKey, StaticSecret};

    let secret = StaticSecret::from(*recipient_private_key);
    let ephemeral_pk = PublicKey::from(*ephemeral_pubkey);
    let shared_secret = secret.diffie_hellman(&ephemeral_pk);

    if shared_secret.as_bytes().iter().all(|&b| b == 0) {
        return Err(CryptoError::KeyDerivationFailed);
    }

    let hkdf = Hkdf::<Sha256>::new(None, shared_secret.as_bytes());
    let mut wrap_key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(b"vault-grant-wrap", wrap_key.as_mut())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let plaintext = decrypt_item(&wrap_key, wrapped_key, nonce)?;
    if plaintext.len() != KEY_LEN {
        return Err(CryptoError::InvalidKeyLength);
    }

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&plaintext);
    Ok(key)
}

/// Derive a subkey from a master key using HKDF-SHA256 with an explicit salt.
pub fn derive_subkey_salted(
    master: &MasterKey,
    salt: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    use hkdf::Hkdf;
    use sha2::Sha256;

    let hkdf = Hkdf::<Sha256>::new(Some(salt), master.as_bytes());
    let mut subkey = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(info, subkey.as_mut())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(subkey)
}

/// Encrypt plaintext with a 256-bit key using XChaCha20-Poly1305 with AAD.
/// Returns ciphertext prefixed with CIPHERTEXT_V1 version byte.
pub fn encrypt_item_v1(
    key: &[u8; KEY_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<EncryptedPayload, CryptoError> {
    use chacha20poly1305::{
        aead::{Aead, KeyInit, Payload},
        XChaCha20Poly1305, XNonce,
    };
    use rand::rngs::OsRng;
    use rand::RngCore;

    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::InvalidKeyLength)?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    // Prepend version byte
    let mut versioned = Vec::with_capacity(1 + ciphertext.len());
    versioned.push(CIPHERTEXT_V1);
    versioned.extend_from_slice(&ciphertext);

    Ok(EncryptedPayload {
        ciphertext: versioned,
        nonce: nonce_bytes,
    })
}

/// Decrypt ciphertext with automatic version detection.
/// V1 (first byte == 0x01): strips version byte, decrypts with AAD.
/// V0 (legacy): delegates to decrypt_item (no AAD).
/// Returns Zeroizing<Vec<u8>> so plaintext is wiped from memory on drop.
pub fn decrypt_item_auto(
    key: &[u8; KEY_LEN],
    ciphertext: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if nonce.len() != NONCE_LEN {
        return Err(CryptoError::InvalidNonceLength);
    }

    if ciphertext.first() == Some(&CIPHERTEXT_V1) {
        use chacha20poly1305::{
            aead::{Aead, KeyInit, Payload},
            XChaCha20Poly1305, XNonce,
        };

        let cipher =
            XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::InvalidKeyLength)?;
        let xnonce = XNonce::from_slice(nonce);
        let raw_ciphertext = &ciphertext[1..]; // strip version byte

        cipher
            .decrypt(
                xnonce,
                Payload {
                    msg: raw_ciphertext,
                    aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::DecryptionFailed)
    } else {
        // V0 legacy: no AAD
        decrypt_item(key, ciphertext, nonce)
    }
}

/// Encrypt into the V1 concatenated framing every client stores:
///
/// ```text
/// 0x01 || nonce(24) || 0x01 || AEAD ciphertext
/// ```
///
/// The first `0x01` frames the blob, the second is the ciphertext's own
/// version byte. vault-mobile once dropped the second one, so nothing else
/// could read what it wrote (#336); this is the one implementation now.
pub fn encrypt_concat_v1(
    key: &[u8; KEY_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let enc = encrypt_item_v1(key, plaintext, aad)?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + enc.ciphertext.len());
    out.push(CIPHERTEXT_V1);
    out.extend_from_slice(&enc.nonce);
    out.extend_from_slice(&enc.ciphertext);
    Ok(out)
}

/// Decrypt the V1 concatenated framing written by [`encrypt_concat_v1`].
///
/// Strict: both version bytes must be present, so a blob in any other
/// framing fails here instead of reaching a fallback.
pub fn decrypt_concat_v1(
    key: &[u8; KEY_LEN],
    data: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if data.len() <= 1 + NONCE_LEN + 1
        || data[0] != CIPHERTEXT_V1
        || data[1 + NONCE_LEN] != CIPHERTEXT_V1
    {
        return Err(CryptoError::DecryptionFailed);
    }
    decrypt_item_auto(key, &data[1 + NONCE_LEN..], &data[1..1 + NONCE_LEN], aad)
}

/// Decrypt a concatenated blob of either version, dispatching on the
/// first byte as vault-ui's `decryptConcatAuto` does: `0x01` is V1 (read
/// strictly by [`decrypt_concat_v1`]), anything else V0 (`nonce(24) ||
/// ciphertext`, no AAD). No cross-version retry.
pub fn decrypt_concat_auto(
    key: &[u8; KEY_LEN],
    data: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    match data.first() {
        Some(&CIPHERTEXT_V1) => decrypt_concat_v1(key, data, aad),
        Some(_) if data.len() > NONCE_LEN => {
            decrypt_item(key, &data[NONCE_LEN..], &data[..NONCE_LEN])
        }
        _ => Err(CryptoError::DecryptionFailed),
    }
}

/// Wrap an item key for a recipient using X25519 with key-bound HKDF and AAD.
/// HKDF salt = ephemeral_pubkey(32) || recipient_pubkey(32).
/// AAD on inner encryption = same 64-byte salt.
pub fn wrap_key_for_recipient_v1(
    item_key: &[u8; KEY_LEN],
    recipient_public_key: &[u8; PUBKEY_LEN],
) -> Result<WrappedKey, CryptoError> {
    use hkdf::Hkdf;
    use sha2::Sha256;
    use x25519_dalek::{EphemeralSecret, PublicKey};

    let ephemeral_secret = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
    let ephemeral_public = PublicKey::from(&ephemeral_secret);

    let recipient_pk = PublicKey::from(*recipient_public_key);
    let shared_secret = ephemeral_secret.diffie_hellman(&recipient_pk);

    if shared_secret.as_bytes().iter().all(|&b| b == 0) {
        return Err(CryptoError::KeyDerivationFailed);
    }

    // Key-bound salt: ephemeral_pubkey || recipient_pubkey
    let mut salt = [0u8; PUBKEY_LEN * 2];
    salt[..PUBKEY_LEN].copy_from_slice(ephemeral_public.as_bytes());
    salt[PUBKEY_LEN..].copy_from_slice(recipient_public_key);

    let hkdf = Hkdf::<Sha256>::new(Some(&salt), shared_secret.as_bytes());
    let mut wrap_key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(b"vault-grant-wrap", wrap_key.as_mut())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let encrypted = encrypt_item_v1(&wrap_key, item_key, &salt)?;

    Ok(WrappedKey {
        wrapped_key: encrypted.ciphertext,
        ephemeral_pubkey: *ephemeral_public.as_bytes(),
        nonce: encrypted.nonce,
    })
}

/// Unwrap an item key using V1 key-bound wrapping.
/// Requires recipient_public_key to reconstruct the HKDF salt and AAD.
pub fn unwrap_key_v1(
    recipient_private_key: &[u8; KEY_LEN],
    ephemeral_pubkey: &[u8; PUBKEY_LEN],
    wrapped_key: &[u8],
    nonce: &[u8],
    recipient_public_key: &[u8; PUBKEY_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    use hkdf::Hkdf;
    use sha2::Sha256;
    use x25519_dalek::{PublicKey, StaticSecret};

    let secret = StaticSecret::from(*recipient_private_key);
    let ephemeral_pk = PublicKey::from(*ephemeral_pubkey);
    let shared_secret = secret.diffie_hellman(&ephemeral_pk);

    if shared_secret.as_bytes().iter().all(|&b| b == 0) {
        return Err(CryptoError::KeyDerivationFailed);
    }

    // Key-bound salt: ephemeral_pubkey || recipient_pubkey
    let mut salt = [0u8; PUBKEY_LEN * 2];
    salt[..PUBKEY_LEN].copy_from_slice(ephemeral_pubkey);
    salt[PUBKEY_LEN..].copy_from_slice(recipient_public_key);

    let hkdf = Hkdf::<Sha256>::new(Some(&salt), shared_secret.as_bytes());
    let mut wrap_key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(b"vault-grant-wrap", wrap_key.as_mut())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let plaintext = decrypt_item_auto(&wrap_key, wrapped_key, nonce, &salt)?;
    if plaintext.len() != KEY_LEN {
        return Err(CryptoError::InvalidKeyLength);
    }

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&plaintext);
    Ok(key)
}

/// Wrap an item key for a grant recipient using V1 key-bound wrapping.
/// Returns the grant-format wrapped key (nonce(24) || ciphertext) and the ephemeral public key.
/// This is the canonical way to wrap a key for user-to-user grants.
pub fn wrap_key_for_grant(
    item_key: &[u8; KEY_LEN],
    recipient_public_key: &[u8; PUBKEY_LEN],
) -> Result<(Vec<u8>, [u8; PUBKEY_LEN]), CryptoError> {
    let wrapped = wrap_key_for_recipient_v1(item_key, recipient_public_key)?;
    let mut grant_key = Vec::with_capacity(NONCE_LEN + wrapped.wrapped_key.len());
    grant_key.extend_from_slice(&wrapped.nonce);
    grant_key.extend_from_slice(&wrapped.wrapped_key);
    Ok((grant_key, wrapped.ephemeral_pubkey))
}

/// Unwrap a grant-format wrapped key (nonce(24) || ciphertext).
/// Uses V1 key-bound unwrapping. `recipient_public_key` is required to reconstruct the HKDF salt.
pub fn unwrap_grant_key(
    recipient_private_key: &[u8; KEY_LEN],
    ephemeral_pubkey: &[u8; PUBKEY_LEN],
    grant_wrapped_key: &[u8],
    recipient_public_key: &[u8; PUBKEY_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    if grant_wrapped_key.len() < NONCE_LEN + 1 {
        return Err(CryptoError::DecryptionFailed);
    }
    let nonce = &grant_wrapped_key[..NONCE_LEN];
    let ciphertext = &grant_wrapped_key[NONCE_LEN..];

    unwrap_key_v1(
        recipient_private_key,
        ephemeral_pubkey,
        ciphertext,
        nonce,
        recipient_public_key,
    )
}

/// Decrypt a user's private key from the stored format (nonce(24) || ciphertext).
/// Supports both V0 (legacy) and V1 (with AAD) formats.
/// The `enc_key` is typically derived via `derive_subkey(master_key, b"vault-enc")`.
pub fn decrypt_private_key(
    enc_key: &[u8; KEY_LEN],
    encrypted_private_key: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    if encrypted_private_key.len() < NONCE_LEN + 1 {
        return Err(CryptoError::DecryptionFailed);
    }
    let nonce = &encrypted_private_key[..NONCE_LEN];
    let ciphertext = &encrypted_private_key[NONCE_LEN..];
    let plaintext = decrypt_item_auto(enc_key, ciphertext, nonce, b"privkey")?;
    if plaintext.len() != KEY_LEN {
        return Err(CryptoError::InvalidKeyLength);
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&plaintext);
    Ok(key)
}

/// Generate a random X25519 keypair.
/// Returns (private_key, public_key). Private key is wrapped in `Zeroizing`
/// so it wipes on drop; public key is not sensitive.
pub fn generate_x25519_keypair() -> (Zeroizing<[u8; KEY_LEN]>, [u8; PUBKEY_LEN]) {
    use x25519_dalek::{PublicKey, StaticSecret};
    let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = PublicKey::from(&secret);
    (Zeroizing::new(secret.to_bytes()), *public.as_bytes())
}

/// Derive the X25519 public key from a 32-byte private key (scalar). This
/// is `pubkey = scalar * basepoint`; use it when a consumer holds only the
/// private half (e.g. a scoped api-key client unwrapping a V1 grant) and
/// the V1 wrap helper needs the recipient's public key to reconstruct the
/// HKDF salt and AAD.
pub fn x25519_pubkey_from_privkey(private_key: &[u8; KEY_LEN]) -> [u8; PUBKEY_LEN] {
    use x25519_dalek::{PublicKey, StaticSecret};
    let secret = StaticSecret::from(*private_key);
    *PublicKey::from(&secret).as_bytes()
}

/// Derive a wrapping key and auth key from an API key secret using HKDF-SHA256.
/// Returns (wrapping_key, auth_key) both as 32-byte arrays.
#[allow(clippy::type_complexity)]
pub fn derive_api_key_keys(
    secret: &[u8; KEY_LEN],
) -> Result<(Zeroizing<[u8; KEY_LEN]>, Zeroizing<[u8; KEY_LEN]>), CryptoError> {
    use hkdf::Hkdf;
    use sha2::Sha256;

    let hkdf = Hkdf::<Sha256>::new(Some(b"vault-apikey"), secret);

    let mut wrapping_key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(b"wrap", wrapping_key.as_mut())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let mut auth_key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(b"auth", auth_key.as_mut())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    Ok((wrapping_key, auth_key))
}

/// Wrap a master key with a symmetric wrapping key (for API key storage).
/// Returns nonce(24) || ciphertext concatenated (V1 format with AAD).
pub fn wrap_master_key(
    wrapping_key: &[u8; KEY_LEN],
    master_key: &MasterKey,
) -> Result<Vec<u8>, CryptoError> {
    let enc = encrypt_item_v1(wrapping_key, master_key.as_bytes(), b"apikey-wrap")?;
    let mut out = Vec::with_capacity(NONCE_LEN + enc.ciphertext.len());
    out.extend_from_slice(&enc.nonce);
    out.extend_from_slice(&enc.ciphertext);
    Ok(out)
}

/// Unwrap a master key from API key wrapped form.
/// Input is nonce(24) || ciphertext. Supports both V0 and V1 formats.
pub fn unwrap_master_key(
    wrapping_key: &[u8; KEY_LEN],
    wrapped: &[u8],
) -> Result<MasterKey, CryptoError> {
    if wrapped.len() < NONCE_LEN + 1 {
        return Err(CryptoError::DecryptionFailed);
    }
    let nonce = &wrapped[..NONCE_LEN];
    let ciphertext = &wrapped[NONCE_LEN..];
    let plaintext = decrypt_item_auto(wrapping_key, ciphertext, nonce, b"apikey-wrap")?;
    if plaintext.len() != KEY_LEN {
        return Err(CryptoError::InvalidKeyLength);
    }
    let mut bytes = [0u8; KEY_LEN];
    bytes.copy_from_slice(&plaintext);
    Ok(MasterKey::from_bytes(bytes))
}

/// Verify an Ed25519 notarization signature.
/// Message format: content_hash(32) || timestamp_millis(8, BE) || tree_root(32).
/// Uses verify_strict to reject malleable (non-canonical) signatures.
pub fn verify_notarization_signature(
    public_key: &[u8; PUBKEY_LEN],
    content_hash: &[u8; PUBKEY_LEN],
    blob_hash: Option<&[u8; 32]>,
    timestamp_millis: i64,
    tree_root: &[u8; PUBKEY_LEN],
    signature: &[u8; 64],
) -> bool {
    use ed25519_dalek::{Signature, VerifyingKey};

    let vk = match VerifyingKey::from_bytes(public_key) {
        Ok(k) => k,
        Err(_) => return false,
    };

    let mut msg = Vec::with_capacity(104);
    msg.extend_from_slice(content_hash);
    msg.extend_from_slice(blob_hash.unwrap_or(&[0u8; 32]));
    msg.extend_from_slice(&timestamp_millis.to_be_bytes());
    msg.extend_from_slice(tree_root);

    let sig = Signature::from_bytes(signature);
    vk.verify_strict(&msg, &sig).is_ok()
}

// ---------------------------------------------------------------------------
// AES-256-GCM claim token encryption (link-secret grants)
// ---------------------------------------------------------------------------

/// Encrypt a 32-byte link secret with a claim key using AES-256-GCM.
///
/// Returns `iv(12) || ciphertext(32 + 16-byte tag)`.
/// Compatible with Web UI's SubtleCrypto AES-GCM.
pub fn encrypt_claim_secret(
    claim_key: &[u8; 32],
    link_secret: &[u8; 32],
) -> Result<Vec<u8>, CryptoError> {
    use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
    use rand::RngCore;

    let cipher = Aes256Gcm::new(claim_key.into());
    let mut iv = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    let nonce = Nonce::from_slice(&iv);
    let ciphertext = cipher
        .encrypt(nonce, link_secret.as_ref())
        .map_err(|_| CryptoError::EncryptionFailed)?;
    let mut result = Vec::with_capacity(12 + ciphertext.len());
    result.extend_from_slice(&iv);
    result.extend_from_slice(&ciphertext);
    Ok(result)
}

/// Decrypt a 32-byte link secret from `iv(12) || ciphertext` using AES-256-GCM.
pub fn decrypt_claim_secret(
    claim_key: &[u8; 32],
    claim_ciphertext: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};

    if claim_ciphertext.len() < 12 {
        return Err(CryptoError::DecryptionFailed);
    }
    let iv = &claim_ciphertext[..12];
    let ct = &claim_ciphertext[12..];
    let cipher = Aes256Gcm::new(claim_key.into());
    let nonce = Nonce::from_slice(iv);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(nonce, ct)
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );
    if plaintext.len() != 32 {
        return Err(CryptoError::DecryptionFailed);
    }
    let mut result = Zeroizing::new([0u8; 32]);
    result.copy_from_slice(&plaintext);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_encrypt_decrypt_roundtrip() {
        let key = [42u8; 32];
        let plaintext = b"hello world";
        let aad = b"item:user123";

        let encrypted = encrypt_item_v1(&key, plaintext, aad).unwrap();
        assert_eq!(encrypted.ciphertext[0], CIPHERTEXT_V1);

        let decrypted =
            decrypt_item_auto(&key, &encrypted.ciphertext, &encrypted.nonce, aad).unwrap();
        assert_eq!(&*decrypted, plaintext);
    }

    #[test]
    fn v1_decrypt_rejects_wrong_aad() {
        let key = [42u8; 32];
        let plaintext = b"hello world";
        let aad = b"item:user123";

        let encrypted = encrypt_item_v1(&key, plaintext, aad).unwrap();

        let result = decrypt_item_auto(&key, &encrypted.ciphertext, &encrypted.nonce, b"wrong:aad");
        assert!(result.is_err());
    }

    #[test]
    fn v0_data_decrypts_via_auto() {
        let key = [42u8; 32];
        let plaintext = b"legacy data";

        // Retry until we get V0 ciphertext that doesn't start with 0x01
        // (expected on first try with overwhelming probability)
        loop {
            let encrypted = encrypt_item(&key, plaintext).unwrap();
            if encrypted.ciphertext[0] == CIPHERTEXT_V1 {
                continue; // extremely unlikely, but skip ambiguous case
            }
            let decrypted =
                decrypt_item_auto(&key, &encrypted.ciphertext, &encrypted.nonce, b"any:aad")
                    .unwrap();
            assert_eq!(&*decrypted, plaintext);
            break;
        }
    }

    #[test]
    fn v1_tagged_data_does_not_fallback_to_v0() {
        let key = [42u8; 32];
        let plaintext = b"v1 data";
        let aad = b"correct:aad";

        let encrypted = encrypt_item_v1(&key, plaintext, aad).unwrap();
        assert_eq!(encrypted.ciphertext[0], CIPHERTEXT_V1);

        // Decrypting with wrong AAD must fail — no fallback to V0
        let result = decrypt_item_auto(&key, &encrypted.ciphertext, &encrypted.nonce, b"wrong:aad");
        assert!(result.is_err());
    }

    #[test]
    fn decrypt_item_rejects_bad_nonce_length() {
        let key = [42u8; 32];
        let encrypted = encrypt_item(&key, b"test").unwrap();

        // Too short
        let result = decrypt_item(&key, &encrypted.ciphertext, &[0u8; 12]);
        assert!(matches!(result, Err(CryptoError::InvalidNonceLength)));

        // Too long
        let result = decrypt_item(&key, &encrypted.ciphertext, &[0u8; 32]);
        assert!(matches!(result, Err(CryptoError::InvalidNonceLength)));

        // Empty
        let result = decrypt_item(&key, &encrypted.ciphertext, &[]);
        assert!(matches!(result, Err(CryptoError::InvalidNonceLength)));
    }

    #[test]
    fn concat_v1_roundtrip_and_framing() {
        let key = [7u8; 32];
        let blob = encrypt_concat_v1(&key, b"secret", b"item:u1").unwrap();
        assert_eq!(blob[0], CIPHERTEXT_V1);
        assert_eq!(blob[1 + NONCE_LEN], CIPHERTEXT_V1);
        let plain = decrypt_concat_v1(&key, &blob, b"item:u1").unwrap();
        assert_eq!(&plain[..], b"secret");
        assert!(decrypt_concat_v1(&key, &blob, b"item:u2").is_err());
    }

    #[test]
    fn concat_auto_reads_v0_and_v1() {
        let key = [9u8; 32];
        let v1 = encrypt_concat_v1(&key, b"one", b"master:u").unwrap();
        assert_eq!(
            &decrypt_concat_auto(&key, &v1, b"master:u").unwrap()[..],
            b"one"
        );
        // A V0 blob whose random nonce starts with 0x01 is read as V1 and
        // fails; that ambiguity is why rows now carry a format_version.
        let blob = loop {
            let v0 = encrypt_item(&key, b"zero").unwrap();
            if v0.nonce[0] != CIPHERTEXT_V1 {
                let mut b = v0.nonce.to_vec();
                b.extend_from_slice(&v0.ciphertext);
                break b;
            }
        };
        assert_eq!(
            &decrypt_concat_auto(&key, &blob, b"ignored").unwrap()[..],
            b"zero"
        );
        assert!(decrypt_concat_auto(&key, &[], b"").is_err());
    }

    #[test]
    fn concat_v1_rejects_stripped_framing() {
        // The framing vault-mobile wrote before #336: the ciphertext's own
        // version byte removed.
        let key = [7u8; 32];
        // Skip the 1-in-256 blob whose raw ciphertext starts with 0x01: the
        // stripped form of that one is byte-identical to a canonical prefix.
        let blob = loop {
            let b = encrypt_concat_v1(&key, b"secret", b"").unwrap();
            if b[2 + NONCE_LEN] != CIPHERTEXT_V1 {
                break b;
            }
        };
        let mut stripped = blob[..1 + NONCE_LEN].to_vec();
        stripped.extend_from_slice(&blob[2 + NONCE_LEN..]);
        assert!(decrypt_concat_v1(&key, &stripped, b"").is_err());
    }

    #[test]
    fn decrypt_item_auto_rejects_bad_nonce_length() {
        let key = [42u8; 32];
        let encrypted = encrypt_item_v1(&key, b"test", b"aad").unwrap();

        let result = decrypt_item_auto(&key, &encrypted.ciphertext, &[0u8; 12], b"aad");
        assert!(matches!(result, Err(CryptoError::InvalidNonceLength)));
    }

    #[test]
    fn v1_wrap_unwrap_roundtrip() {
        use x25519_dalek::{PublicKey, StaticSecret};

        let item_key = [99u8; 32];
        let recipient_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let recipient_public = PublicKey::from(&recipient_secret);

        let wrapped = wrap_key_for_recipient_v1(&item_key, recipient_public.as_bytes()).unwrap();
        assert_eq!(wrapped.wrapped_key[0], CIPHERTEXT_V1);

        let unwrapped = unwrap_key_v1(
            &recipient_secret.to_bytes(),
            &wrapped.ephemeral_pubkey,
            &wrapped.wrapped_key,
            &wrapped.nonce,
            recipient_public.as_bytes(),
        )
        .unwrap();

        assert_eq!(*unwrapped, item_key);
    }

    #[test]
    fn v0_wrap_unwrap_still_works() {
        use x25519_dalek::{PublicKey, StaticSecret};

        let item_key = [77u8; 32];
        let recipient_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let recipient_public = PublicKey::from(&recipient_secret);

        let wrapped =
            wrap_key_for_recipient_v0_for_test(&item_key, recipient_public.as_bytes()).unwrap();

        let unwrapped = unwrap_key(
            &recipient_secret.to_bytes(),
            &wrapped.ephemeral_pubkey,
            &wrapped.wrapped_key,
            &wrapped.nonce,
        )
        .unwrap();

        assert_eq!(*unwrapped, item_key);
    }

    #[test]
    fn salted_vs_unsalted_subkeys_differ() {
        let master = MasterKey::from_bytes([1u8; 32]);
        let info = b"test-info";
        let salt = b"test-salt";

        let unsalted = derive_subkey(&master, info).unwrap();
        let salted = derive_subkey_salted(&master, salt, info).unwrap();

        assert_ne!(unsalted, salted);
    }

    #[test]
    fn derive_master_key_deterministic() {
        let password = b"correct horse battery staple";
        let salt = b"sixteen-byte-sa!"; // 16 bytes

        let k1 = derive_master_key(password, salt).unwrap();
        let k2 = derive_master_key(password, salt).unwrap();
        assert_eq!(k1.as_bytes(), k2.as_bytes());
    }

    #[test]
    fn derive_master_key_differs_with_password() {
        let salt = b"sixteen-byte-sa!";
        let k1 = derive_master_key(b"password1", salt).unwrap();
        let k2 = derive_master_key(b"password2", salt).unwrap();
        assert_ne!(k1.as_bytes(), k2.as_bytes());
    }

    #[test]
    fn derive_master_key_differs_with_salt() {
        let password = b"same-password";
        let k1 = derive_master_key(password, b"salt-one-16byte!").unwrap();
        let k2 = derive_master_key(password, b"salt-two-16byte!").unwrap();
        assert_ne!(k1.as_bytes(), k2.as_bytes());
    }

    #[test]
    fn legacy_vs_current_derivation_differ() {
        let password = b"test-password";
        let salt = b"sixteen-byte-sa!";
        let legacy = derive_master_key_legacy(password, salt).unwrap();
        let current = derive_master_key(password, salt).unwrap();
        assert_ne!(legacy.as_bytes(), current.as_bytes());
    }

    #[test]
    fn derive_subkey_deterministic() {
        let master = MasterKey::from_bytes([1u8; 32]);
        let s1 = derive_subkey(&master, b"info").unwrap();
        let s2 = derive_subkey(&master, b"info").unwrap();
        assert_eq!(s1, s2);
    }

    #[test]
    fn derive_subkey_different_info_different_key() {
        let master = MasterKey::from_bytes([1u8; 32]);
        let s1 = derive_subkey(&master, b"auth").unwrap();
        let s2 = derive_subkey(&master, b"encrypt").unwrap();
        assert_ne!(s1, s2);
    }

    #[test]
    fn encrypt_decrypt_empty_plaintext() {
        let key = [42u8; 32];
        let encrypted = encrypt_item(&key, b"").unwrap();
        let decrypted = decrypt_item(&key, &encrypted.ciphertext, &encrypted.nonce).unwrap();
        assert!(decrypted.is_empty());
    }

    #[test]
    fn encrypt_decrypt_large_plaintext() {
        let key = [42u8; 32];
        let plaintext = vec![0xAB; 100_000];
        let encrypted = encrypt_item(&key, &plaintext).unwrap();
        let decrypted = decrypt_item(&key, &encrypted.ciphertext, &encrypted.nonce).unwrap();
        assert_eq!(&*decrypted, &plaintext);
    }

    #[test]
    fn decrypt_wrong_key_fails() {
        let key = [42u8; 32];
        let wrong_key = [99u8; 32];
        let encrypted = encrypt_item(&key, b"secret").unwrap();
        assert!(decrypt_item(&wrong_key, &encrypted.ciphertext, &encrypted.nonce).is_err());
    }

    #[test]
    fn decrypt_tampered_ciphertext_fails() {
        let key = [42u8; 32];
        let encrypted = encrypt_item(&key, b"secret").unwrap();
        let mut tampered = encrypted.ciphertext.clone();
        tampered[0] ^= 0xFF;
        assert!(decrypt_item(&key, &tampered, &encrypted.nonce).is_err());
    }

    #[test]
    fn v1_encrypt_decrypt_empty() {
        let key = [42u8; 32];
        let encrypted = encrypt_item_v1(&key, b"", b"aad").unwrap();
        let decrypted =
            decrypt_item_auto(&key, &encrypted.ciphertext, &encrypted.nonce, b"aad").unwrap();
        assert!(decrypted.is_empty());
    }

    #[test]
    fn verify_notarization_signature_roundtrip() {
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[42u8; 32]);
        let content_hash = [0xAB; 32];
        let blob_hash = [0xEF; 32];
        let timestamp = 1_700_000_000_000i64;
        let tree_root = [0xCD; 32];

        // Build signature manually matching the function's 104-byte format
        let mut msg = Vec::with_capacity(104);
        msg.extend_from_slice(&content_hash);
        msg.extend_from_slice(&blob_hash);
        msg.extend_from_slice(&timestamp.to_be_bytes());
        msg.extend_from_slice(&tree_root);

        use ed25519_dalek::Signer;
        let sig = key.sign(&msg);

        assert!(verify_notarization_signature(
            &key.verifying_key().to_bytes(),
            &content_hash,
            Some(&blob_hash),
            timestamp,
            &tree_root,
            &sig.to_bytes(),
        ));
    }

    #[test]
    fn verify_notarization_signature_roundtrip_no_blob() {
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[42u8; 32]);
        let content_hash = [0xAB; 32];
        let timestamp = 1_700_000_000_000i64;
        let tree_root = [0xCD; 32];

        // None blob_hash uses 32 zero bytes
        let mut msg = Vec::with_capacity(104);
        msg.extend_from_slice(&content_hash);
        msg.extend_from_slice(&[0u8; 32]);
        msg.extend_from_slice(&timestamp.to_be_bytes());
        msg.extend_from_slice(&tree_root);

        use ed25519_dalek::Signer;
        let sig = key.sign(&msg);

        assert!(verify_notarization_signature(
            &key.verifying_key().to_bytes(),
            &content_hash,
            None,
            timestamp,
            &tree_root,
            &sig.to_bytes(),
        ));
    }

    #[test]
    fn verify_notarization_signature_rejects_bad_key() {
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[42u8; 32]);
        let other_key = SigningKey::from_bytes(&[99u8; 32]);
        let content_hash = [0xAB; 32];
        let timestamp = 1000i64;
        let tree_root = [0xCD; 32];

        let mut msg = Vec::with_capacity(104);
        msg.extend_from_slice(&content_hash);
        msg.extend_from_slice(&[0u8; 32]);
        msg.extend_from_slice(&timestamp.to_be_bytes());
        msg.extend_from_slice(&tree_root);

        use ed25519_dalek::Signer;
        let sig = key.sign(&msg);

        assert!(!verify_notarization_signature(
            &other_key.verifying_key().to_bytes(),
            &content_hash,
            None,
            timestamp,
            &tree_root,
            &sig.to_bytes(),
        ));
    }

    #[test]
    fn api_key_derive_deterministic() {
        let secret = [42u8; 32];
        let (w1, a1) = derive_api_key_keys(&secret).unwrap();
        let (w2, a2) = derive_api_key_keys(&secret).unwrap();
        assert_eq!(w1, w2);
        assert_eq!(a1, a2);
    }

    #[test]
    fn api_key_wrapping_and_auth_keys_differ() {
        let secret = [42u8; 32];
        let (wrapping, auth) = derive_api_key_keys(&secret).unwrap();
        assert_ne!(wrapping, auth);
    }

    #[test]
    fn api_key_different_secrets_different_keys() {
        let (w1, a1) = derive_api_key_keys(&[1u8; 32]).unwrap();
        let (w2, a2) = derive_api_key_keys(&[2u8; 32]).unwrap();
        assert_ne!(w1, w2);
        assert_ne!(a1, a2);
    }

    #[test]
    fn wrap_unwrap_master_key_roundtrip() {
        let secret = [42u8; 32];
        let (wrapping_key, _) = derive_api_key_keys(&secret).unwrap();
        let master = MasterKey::from_bytes([99u8; 32]);

        let wrapped = wrap_master_key(&wrapping_key, &master).unwrap();
        let unwrapped = unwrap_master_key(&wrapping_key, &wrapped).unwrap();

        assert_eq!(unwrapped.as_bytes(), master.as_bytes());
    }

    #[test]
    fn unwrap_master_key_wrong_key_fails() {
        let secret = [42u8; 32];
        let (wrapping_key, _) = derive_api_key_keys(&secret).unwrap();
        let master = MasterKey::from_bytes([99u8; 32]);

        let wrapped = wrap_master_key(&wrapping_key, &master).unwrap();

        let wrong_key = [0u8; 32];
        assert!(unwrap_master_key(&wrong_key, &wrapped).is_err());
    }

    #[test]
    fn unwrap_master_key_truncated_input_fails() {
        assert!(unwrap_master_key(&[0u8; 32], &[0u8; 10]).is_err());
        assert!(unwrap_master_key(&[0u8; 32], &[]).is_err());
    }

    #[test]
    fn master_key_zeroize_on_drop() {
        let bytes = [42u8; 32];
        let key = MasterKey::from_bytes(bytes);
        assert_eq!(key.as_bytes(), &bytes);
        // After drop, the memory should be zeroed (we can't test this directly
        // without unsafe, but we verify the type implements Zeroize)
        drop(key);
    }

    #[test]
    fn wrap_unwrap_grant_key_roundtrip() {
        use x25519_dalek::{PublicKey, StaticSecret};

        let item_key = [55u8; 32];
        let recipient_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let recipient_public = PublicKey::from(&recipient_secret);

        let (grant_wrapped_key, ephemeral_pubkey) =
            wrap_key_for_grant(&item_key, recipient_public.as_bytes()).unwrap();

        // Verify format: nonce(24) || 0x01 || ciphertext
        assert!(grant_wrapped_key.len() > NONCE_LEN);
        assert_eq!(grant_wrapped_key[NONCE_LEN], CIPHERTEXT_V1);

        let unwrapped = unwrap_grant_key(
            &recipient_secret.to_bytes(),
            &ephemeral_pubkey,
            &grant_wrapped_key,
            recipient_public.as_bytes(),
        )
        .unwrap();

        assert_eq!(*unwrapped, item_key);
    }

    #[test]
    fn unwrap_grant_key_truncated_fails() {
        assert!(unwrap_grant_key(&[0u8; 32], &[0u8; 32], &[0u8; 10], &[0u8; 32]).is_err());
    }

    // Regression: keep these returning Zeroizing<[u8; KEY_LEN]> so item keys
    // wipe on drop. A future "simplification" that strips the wrapper trips
    // this test at compile time.
    #[test]
    fn unwrap_returns_zeroizing() {
        use x25519_dalek::{PublicKey, StaticSecret};

        let item_key = [1u8; 32];
        let recipient_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let recipient_public = PublicKey::from(&recipient_secret);

        let v1 = wrap_key_for_recipient_v1(&item_key, recipient_public.as_bytes()).unwrap();
        let _: Zeroizing<[u8; KEY_LEN]> = unwrap_key_v1(
            &recipient_secret.to_bytes(),
            &v1.ephemeral_pubkey,
            &v1.wrapped_key,
            &v1.nonce,
            recipient_public.as_bytes(),
        )
        .unwrap();

        let (gwk, eph) = wrap_key_for_grant(&item_key, recipient_public.as_bytes()).unwrap();
        let _: Zeroizing<[u8; KEY_LEN]> = unwrap_grant_key(
            &recipient_secret.to_bytes(),
            &eph,
            &gwk,
            recipient_public.as_bytes(),
        )
        .unwrap();
    }

    // Regression: generate_x25519_keypair must keep its private-key half
    // wrapped in Zeroizing.
    #[test]
    fn generate_x25519_keypair_returns_zeroizing_privkey() {
        let (_privkey, _pubkey): (Zeroizing<[u8; KEY_LEN]>, [u8; PUBKEY_LEN]) =
            generate_x25519_keypair();
    }

    #[test]
    fn decrypt_private_key_roundtrip() {
        let enc_key = [42u8; 32];
        let private_key = [77u8; 32];

        // Encrypt in nonce || ciphertext format
        let encrypted = encrypt_item(&enc_key, &private_key).unwrap();
        let mut stored = Vec::new();
        stored.extend_from_slice(&encrypted.nonce);
        stored.extend_from_slice(&encrypted.ciphertext);

        let decrypted = decrypt_private_key(&enc_key, &stored).unwrap();
        assert_eq!(*decrypted, private_key);
    }

    #[test]
    fn decrypt_private_key_truncated_fails() {
        assert!(decrypt_private_key(&[0u8; 32], &[0u8; 10]).is_err());
    }

    #[test]
    fn decrypt_private_key_wrong_key_fails() {
        let enc_key = [42u8; 32];
        let private_key = [77u8; 32];

        let encrypted = encrypt_item(&enc_key, &private_key).unwrap();
        let mut stored = Vec::new();
        stored.extend_from_slice(&encrypted.nonce);
        stored.extend_from_slice(&encrypted.ciphertext);

        let wrong_key = [99u8; 32];
        assert!(decrypt_private_key(&wrong_key, &stored).is_err());
    }

    #[test]
    fn claim_secret_roundtrip() {
        let claim_key = [42u8; 32];
        let link_secret = [77u8; 32];
        let encrypted = encrypt_claim_secret(&claim_key, &link_secret).unwrap();
        assert_eq!(encrypted.len(), 12 + 32 + 16); // iv + plaintext + tag
        let decrypted = decrypt_claim_secret(&claim_key, &encrypted).unwrap();
        assert_eq!(*decrypted, link_secret);
    }

    #[test]
    fn claim_secret_wrong_key_fails() {
        let claim_key = [42u8; 32];
        let link_secret = [77u8; 32];
        let encrypted = encrypt_claim_secret(&claim_key, &link_secret).unwrap();
        let wrong_key = [99u8; 32];
        assert!(decrypt_claim_secret(&wrong_key, &encrypted).is_err());
    }

    #[test]
    fn claim_secret_truncated_fails() {
        let claim_key = [42u8; 32];
        assert!(decrypt_claim_secret(&claim_key, &[0u8; 5]).is_err());
    }
}
