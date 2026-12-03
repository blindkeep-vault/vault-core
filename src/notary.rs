//! Offline verification of BlindKeep notary certificates (#110).
//!
//! A certificate is trustworthy when three things hold:
//!
//! - Its Ed25519 signature verifies under the key it names.
//! - Its Merkle inclusion proof leads to the tree root it names.
//! - The key it names is a BlindKeep notary key.
//!
//! The first two are checks on the certificate alone. The third needs a
//! list of keys that a compromised server can't rewrite, so verifiers check
//! against [`builtin_keys`], compiled from `notary-keys.json` in this
//! repository, rather than against the server's `/notary/keys`. Keys are
//! added to that file by a reviewed commit when the notary key rotates.
//!
//! [`verify_certificate`] reads both certificate shapes the server issues:
//! notarization certificates (`GET /notarizations/{id}/certificate`) and
//! event-log entry certificates (`kind: "event_log_entry"`).

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::merkle::{leaf_hash, verify_inclusion};

/// `notary-keys.json`, the published list of BlindKeep notary keys.
pub const BUILTIN_KEYS_JSON: &str = include_str!("../notary-keys.json");

/// A notary key a verifier trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    pub key_id: String,
    pub public_key: [u8; 32],
    /// Unix milliseconds. Set once the key is retired: a certificate
    /// timestamped after this was signed after the key stopped being used.
    pub valid_until: Option<i64>,
    /// Unix milliseconds. Set if the key was compromised: no certificate
    /// signed by it can be verified offline.
    pub revoked_at: Option<i64>,
}

impl TrustedKey {
    /// A key trusted as current, for a verifier pointed at a server that
    /// isn't BlindKeep's production notary (a self-hosted or dev server).
    pub fn current(public_key: [u8; 32]) -> Self {
        TrustedKey {
            key_id: key_id(&public_key),
            public_key,
            valid_until: None,
            revoked_at: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CertificateError {
    #[error("certificate field `{0}` is missing or malformed")]
    Field(&'static str),
    #[error("notary key list: {0}")]
    KeyList(String),
}

/// The lookup handle the server uses for a notary key: the first 16 hex
/// characters of SHA-256 over the 32-byte public key.
pub fn key_id(public_key: &[u8; 32]) -> String {
    Sha256::digest(public_key)[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Event type of the record that hands the notary over from one key to the
/// next. The retiring key signs it, so it can only be written by whoever held
/// that key.
pub const KEY_ROTATION_EVENT: &str = "notary.key_rotation";

/// Domain separator for [`rotation_content_hash`].
const KEY_ROTATION_DOMAIN: &[u8] = b"blindkeep/notary-key-rotation/v1";

/// Content hash of a key-rotation record:
/// `SHA-256("blindkeep/notary-key-rotation/v1" || old_public_key || new_public_key)`.
/// A verifier recomputes it to confirm that a `notary.key_rotation`
/// certificate, signed by the old key, names the new one.
pub fn rotation_content_hash(old_public_key: &[u8; 32], new_public_key: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(KEY_ROTATION_DOMAIN);
    h.update(old_public_key);
    h.update(new_public_key);
    h.finalize().into()
}

#[derive(Deserialize)]
struct KeyListFile {
    version: u32,
    keys: Vec<KeyListEntry>,
}

#[derive(Deserialize)]
struct KeyListEntry {
    key_id: String,
    algorithm: String,
    public_key: String,
    valid_until: Option<String>,
    revoked_at: Option<String>,
}

/// Parse a key list in the `notary-keys.json` format.
pub fn parse_key_list(json: &str) -> Result<Vec<TrustedKey>, CertificateError> {
    let bad = |msg: String| CertificateError::KeyList(msg);
    let file: KeyListFile = serde_json::from_str(json).map_err(|e| bad(e.to_string()))?;
    if file.version != 1 {
        return Err(bad(format!("unsupported version {}", file.version)));
    }
    let millis = |field: &Option<String>| -> Result<Option<i64>, CertificateError> {
        field
            .as_deref()
            .map(|s| {
                crate::timestamp::parse_rfc3339(s)
                    .map(crate::timestamp::millis)
                    .map_err(|e| bad(format!("bad timestamp {s}: {e}")))
            })
            .transpose()
    };
    file.keys
        .iter()
        .map(|k| {
            if k.algorithm != "Ed25519" {
                return Err(bad(format!("key {}: unsupported algorithm", k.key_id)));
            }
            let public_key: [u8; 32] = STANDARD
                .decode(&k.public_key)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| bad(format!("key {}: bad public_key", k.key_id)))?;
            if key_id(&public_key) != k.key_id {
                return Err(bad(format!(
                    "key {}: key_id doesn't match public_key",
                    k.key_id
                )));
            }
            Ok(TrustedKey {
                key_id: k.key_id.clone(),
                public_key,
                valid_until: millis(&k.valid_until)?,
                revoked_at: millis(&k.revoked_at)?,
            })
        })
        .collect()
}

/// The BlindKeep notary keys compiled into this build.
pub fn builtin_keys() -> Vec<TrustedKey> {
    parse_key_list(BUILTIN_KEYS_JSON).expect("notary-keys.json is valid (tested)")
}

/// Parse a server's `GET /notary/keys` response into the same form as the
/// published list, so the two can be compared with [`compare_key_lists`].
pub fn parse_server_keys(json: &serde_json::Value) -> Result<Vec<TrustedKey>, CertificateError> {
    let bad = |msg: String| CertificateError::KeyList(msg);
    let millis = |v: &serde_json::Value| -> Result<Option<i64>, CertificateError> {
        match v {
            serde_json::Value::Null => Ok(None),
            serde_json::Value::String(s) => crate::timestamp::parse_rfc3339(s)
                .map(|t| Some(crate::timestamp::millis(t)))
                .map_err(|e| bad(format!("bad timestamp {s}: {e}"))),
            other => Err(bad(format!("bad timestamp {other}"))),
        }
    };
    json["keys"]
        .as_array()
        .ok_or_else(|| bad("response has no `keys` array".into()))?
        .iter()
        .map(|k| {
            let key_id = k["key_id"]
                .as_str()
                .ok_or_else(|| bad("key without key_id".into()))?
                .to_string();
            let public_key: [u8; 32] = k["public_key"]
                .as_str()
                .and_then(|s| STANDARD.decode(s).ok())
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| bad(format!("key {key_id}: bad public_key")))?;
            Ok(TrustedKey {
                key_id,
                public_key,
                valid_until: millis(&k["valid_until"])?,
                revoked_at: millis(&k["revoked_at"])?,
            })
        })
        .collect()
}

/// Differences between the published key list and a server's key history,
/// one line each. Empty means they agree.
///
/// A server key missing from the published list means a rotation whose key
/// wasn't published yet, or a key the server shouldn't have. A published key
/// missing from the server, or a key whose public key, `valid_until` or
/// `revoked_at` differs, means one side was changed without the other.
/// Timestamps are compared to the millisecond.
pub fn compare_key_lists(published: &[TrustedKey], server: &[TrustedKey]) -> Vec<String> {
    let fmt = |t: Option<i64>| match t {
        None => "none".to_string(),
        Some(ms) => crate::timestamp::from_millis(ms)
            .map(crate::timestamp::to_rfc3339)
            .unwrap_or_else(|| ms.to_string()),
    };
    let mut out = Vec::new();
    for s in server {
        match published.iter().find(|p| p.key_id == s.key_id) {
            None => out.push(format!(
                "{}: on the server, not in the published list",
                s.key_id
            )),
            Some(p) => {
                if p.public_key != s.public_key {
                    out.push(format!("{}: public keys differ", s.key_id));
                }
                if p.valid_until != s.valid_until {
                    out.push(format!(
                        "{}: valid_until is {} published, {} on the server",
                        s.key_id,
                        fmt(p.valid_until),
                        fmt(s.valid_until)
                    ));
                }
                if p.revoked_at != s.revoked_at {
                    out.push(format!(
                        "{}: revoked_at is {} published, {} on the server",
                        s.key_id,
                        fmt(p.revoked_at),
                        fmt(s.revoked_at)
                    ));
                }
            }
        }
    }
    for p in published {
        if !server.iter().any(|s| s.key_id == p.key_id) {
            out.push(format!(
                "{}: in the published list, not on the server",
                p.key_id
            ));
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    Current,
    Retired,
    Revoked,
    /// Not in the trusted list, or the certificate's `key_id` doesn't match
    /// its `signing_key`.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Valid,
    Invalid,
    /// The signature and proof check out, but the key is revoked. The
    /// certificate is trustworthy only if an RFC 3161 anchor created before
    /// the revocation covers it, which needs checking with `openssl ts`.
    Unverifiable,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertificateReport {
    /// `notarization` or `event_log_entry`.
    pub kind: &'static str,
    pub verdict: Verdict,
    pub signature: bool,
    pub inclusion: bool,
    pub key_status: KeyStatus,
    /// The trusted key the certificate's `signing_key` matched.
    pub key_id: Option<String>,
    /// For a retired key: whether the certificate is timestamped before the
    /// key's `valid_until`.
    pub key_in_validity: Option<bool>,
    /// For a revoked key: when it was revoked, in Unix milliseconds.
    pub revoked_at: Option<i64>,
    /// RFC 3161 anchors the certificate lists. Not verified here.
    pub anchors: usize,
}

/// The fields every certificate carries, whichever shape it has.
struct Fields {
    kind: &'static str,
    id: Uuid,
    content_hash: [u8; 32],
    blob_hash: Option<[u8; 32]>,
    timestamp_millis: i64,
    tree_index: i64,
    tree_size: i64,
    tree_root: [u8; 32],
    proof: Vec<Vec<u8>>,
    signature: [u8; 64],
    signing_key: [u8; 32],
    key_id: Option<String>,
    anchors: usize,
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn parse_fields(cert: &serde_json::Value) -> Result<Fields, CertificateError> {
    use CertificateError::Field;
    let event_log = cert["kind"].as_str() == Some("event_log_entry");
    let (kind, id, content_hash, ts, index, size, root, sig) = if event_log {
        (
            "event_log_entry",
            &cert["entry"]["id"],
            &cert["entry"]["payload_hash"],
            &cert["entry"]["timestamp_millis"],
            &cert["tree"]["index"],
            &cert["tree"]["size"],
            &cert["tree"]["root"],
            &cert["server_signature"],
        )
    } else {
        (
            "notarization",
            &cert["notarization_id"],
            &cert["content_hash"],
            &cert["timestamp_millis"],
            &cert["tree_index"],
            &cert["tree_size"],
            &cert["tree_root"],
            &cert["signature"],
        )
    };
    let hex32 = |v: &serde_json::Value, name| -> Result<[u8; 32], CertificateError> {
        v.as_str()
            .and_then(decode_hex)
            .and_then(|b| b.try_into().ok())
            .ok_or(Field(name))
    };
    let blob_hash = match &cert["blob_hash"] {
        serde_json::Value::Null => None,
        v if !event_log => Some(hex32(v, "blob_hash")?),
        _ => None,
    };
    let proof = cert["inclusion_proof"]
        .as_array()
        .ok_or(Field("inclusion_proof"))?
        .iter()
        .map(|h| {
            h.as_str()
                .and_then(decode_hex)
                .ok_or(Field("inclusion_proof"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Fields {
        kind,
        id: id
            .as_str()
            .and_then(|s| Uuid::parse_str(s).ok())
            .ok_or(Field("id"))?,
        content_hash: hex32(content_hash, "content_hash")?,
        blob_hash,
        timestamp_millis: ts.as_i64().ok_or(Field("timestamp_millis"))?,
        tree_index: index.as_i64().ok_or(Field("tree_index"))?,
        tree_size: size.as_i64().ok_or(Field("tree_size"))?,
        tree_root: hex32(root, "tree_root")?,
        proof,
        signature: sig
            .as_str()
            .and_then(|s| STANDARD.decode(s).ok())
            .and_then(|b| b.try_into().ok())
            .ok_or(Field("signature"))?,
        signing_key: cert["signing_key"]
            .as_str()
            .and_then(|s| STANDARD.decode(s).ok())
            .and_then(|b| b.try_into().ok())
            .ok_or(Field("signing_key"))?,
        key_id: cert["key_id"].as_str().map(str::to_string),
        anchors: cert["anchors"].as_array().map_or(0, Vec::len),
    })
}

/// Verify a certificate against `trusted` keys, offline.
///
/// Returns an error only when the certificate can't be read. A certificate
/// that reads but doesn't check out gets a report with
/// [`Verdict::Invalid`].
pub fn verify_certificate(
    cert: &serde_json::Value,
    trusted: &[TrustedKey],
) -> Result<CertificateReport, CertificateError> {
    let f = parse_fields(cert)?;

    let signature = crate::crypto::verify_notarization_signature(
        &f.signing_key,
        &f.content_hash,
        f.blob_hash.as_ref(),
        f.timestamp_millis,
        &f.tree_root,
        &f.signature,
    );
    let leaf = leaf_hash(
        f.id,
        &f.content_hash,
        f.blob_hash.as_ref(),
        f.timestamp_millis,
    );
    let inclusion = verify_inclusion(&leaf, f.tree_index, f.tree_size, &f.proof, &f.tree_root);

    let key = trusted
        .iter()
        .find(|k| k.public_key == f.signing_key)
        .filter(|k| f.key_id.as_deref().is_none_or(|id| id == k.key_id));
    let (key_status, key_in_validity) = match key {
        None => (KeyStatus::Unknown, None),
        Some(k) if k.revoked_at.is_some() => (KeyStatus::Revoked, None),
        Some(k) => match k.valid_until {
            Some(until) => (KeyStatus::Retired, Some(f.timestamp_millis <= until)),
            None => (KeyStatus::Current, None),
        },
    };

    let verdict = if !(signature && inclusion) {
        Verdict::Invalid
    } else {
        match (key_status, key_in_validity) {
            (KeyStatus::Unknown, _) | (KeyStatus::Retired, Some(false)) => Verdict::Invalid,
            (KeyStatus::Revoked, _) => Verdict::Unverifiable,
            _ => Verdict::Valid,
        }
    };

    Ok(CertificateReport {
        kind: f.kind,
        verdict,
        signature,
        inclusion,
        key_status,
        key_id: key.map(|k| k.key_id.clone()),
        key_in_validity,
        revoked_at: key.and_then(|k| k.revoked_at),
        anchors: f.anchors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::node_hash;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// A notarization certificate for leaf 1 of a 3-leaf tree, signed by `sk`.
    fn notarization_cert(sk: &SigningKey, blob_hash: Option<[u8; 32]>) -> serde_json::Value {
        let id = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let content_hash = [0xAB; 32];
        let ts = 1_700_000_000_000i64;
        let leaf = leaf_hash(id, &content_hash, blob_hash.as_ref(), ts);
        let (l0, l2) = ([0x11; 32], [0x22; 32]);
        let root = node_hash(&node_hash(&l0, &leaf), &l2);

        let mut msg = Vec::new();
        msg.extend_from_slice(&content_hash);
        msg.extend_from_slice(&blob_hash.unwrap_or([0; 32]));
        msg.extend_from_slice(&ts.to_be_bytes());
        msg.extend_from_slice(&root);
        let pk = sk.verifying_key().to_bytes();
        json!({
            "version": 2,
            "notarization_id": id.to_string(),
            "content_hash": hex(&content_hash),
            "blob_hash": blob_hash.map(|b| hex(&b)),
            "timestamp_millis": ts,
            "tree_index": 1,
            "tree_size": 3,
            "tree_root": hex(&root),
            "inclusion_proof": [hex(&l0), hex(&l2)],
            "signature": STANDARD.encode(sk.sign(&msg).to_bytes()),
            "signing_key": STANDARD.encode(pk),
            "key_id": key_id(&pk),
            "anchors": [],
        })
    }

    fn sk(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    #[test]
    fn rotation_content_hash_is_ordered_and_domain_separated() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert_ne!(rotation_content_hash(&a, &b), rotation_content_hash(&b, &a));
        let mut plain = Sha256::new();
        plain.update(a);
        plain.update(b);
        let plain: [u8; 32] = plain.finalize().into();
        assert_ne!(rotation_content_hash(&a, &b), plain);
    }

    #[test]
    fn key_lists_agree_and_differences_are_named() {
        let a = TrustedKey {
            valid_until: Some(1_764_766_614_526),
            ..TrustedKey::current(sk(1).verifying_key().to_bytes())
        };
        let b = TrustedKey::current(sk(2).verifying_key().to_bytes());
        let server = json!({"keys": [
            {"key_id": a.key_id, "public_key": STANDARD.encode(a.public_key),
             "valid_until": "2025-12-03T12:56:54.526+00:00", "revoked_at": null, "current": false},
            {"key_id": b.key_id, "public_key": STANDARD.encode(b.public_key),
             "valid_until": null, "revoked_at": null, "current": true},
        ]});
        let parsed = parse_server_keys(&server).unwrap();
        assert!(compare_key_lists(&[a.clone(), b.clone()], &parsed).is_empty());

        // The rotation's key not published yet.
        let diffs = compare_key_lists(std::slice::from_ref(&a), &parsed);
        assert_eq!(diffs.len(), 1);
        assert!(diffs[0].contains("not in the published list"), "{diffs:?}");

        // A revocation recorded on one side only.
        let mut revoked = a.clone();
        revoked.revoked_at = Some(1);
        let diffs = compare_key_lists(&[revoked, b.clone()], &parsed);
        assert!(diffs.iter().any(|d| d.contains("revoked_at")), "{diffs:?}");

        // A published key the server doesn't know.
        let c = TrustedKey::current(sk(3).verifying_key().to_bytes());
        let diffs = compare_key_lists(&[a, b, c], &parsed);
        assert!(
            diffs.iter().any(|d| d.contains("not on the server")),
            "{diffs:?}"
        );
    }

    #[test]
    fn builtin_key_list_parses() {
        let keys = builtin_keys();
        assert!(!keys.is_empty());
        assert_eq!(
            keys.iter()
                .filter(|k| k.valid_until.is_none() && k.revoked_at.is_none())
                .count(),
            1,
            "exactly one current key"
        );
    }

    #[test]
    fn current_key_is_valid() {
        let cert = notarization_cert(&sk(1), None);
        let r = verify_certificate(
            &cert,
            &[TrustedKey::current(sk(1).verifying_key().to_bytes())],
        )
        .unwrap();
        assert!(r.signature && r.inclusion);
        assert_eq!(r.key_status, KeyStatus::Current);
        assert_eq!(r.verdict, Verdict::Valid);
    }

    /// The pre-#110 CLI always passed `blob_hash = None`, so certificates
    /// with a blob hash failed.
    #[test]
    fn blob_hash_is_part_of_the_check() {
        let cert = notarization_cert(&sk(1), Some([0xCD; 32]));
        let trusted = [TrustedKey::current(sk(1).verifying_key().to_bytes())];
        assert_eq!(
            verify_certificate(&cert, &trusted).unwrap().verdict,
            Verdict::Valid
        );

        let mut stripped = cert.clone();
        stripped["blob_hash"] = serde_json::Value::Null;
        let r = verify_certificate(&stripped, &trusted).unwrap();
        assert!(!r.signature && !r.inclusion);
    }

    /// A certificate signed with someone else's key passed the pre-#110 CLI,
    /// which trusted whatever key the certificate named.
    #[test]
    fn self_signed_certificate_is_invalid() {
        let cert = notarization_cert(&sk(9), None);
        let r = verify_certificate(
            &cert,
            &[TrustedKey::current(sk(1).verifying_key().to_bytes())],
        )
        .unwrap();
        assert!(r.signature && r.inclusion);
        assert_eq!(r.key_status, KeyStatus::Unknown);
        assert_eq!(r.verdict, Verdict::Invalid);
    }

    #[test]
    fn mismatched_key_id_makes_the_key_unknown() {
        let mut cert = notarization_cert(&sk(1), None);
        cert["key_id"] = json!("0000000000000000");
        let r = verify_certificate(
            &cert,
            &[TrustedKey::current(sk(1).verifying_key().to_bytes())],
        )
        .unwrap();
        assert_eq!(r.key_status, KeyStatus::Unknown);
        assert_eq!(r.verdict, Verdict::Invalid);
    }

    #[test]
    fn tampered_proof_is_invalid() {
        let mut cert = notarization_cert(&sk(1), None);
        cert["inclusion_proof"][0] = json!(hex(&[0x12; 32]));
        let r = verify_certificate(
            &cert,
            &[TrustedKey::current(sk(1).verifying_key().to_bytes())],
        )
        .unwrap();
        assert!(r.signature && !r.inclusion);
        assert_eq!(r.verdict, Verdict::Invalid);
    }

    #[test]
    fn retired_and_revoked_keys() {
        let cert = notarization_cert(&sk(1), None);
        let ts = cert["timestamp_millis"].as_i64().unwrap();
        let mut key = TrustedKey::current(sk(1).verifying_key().to_bytes());

        key.valid_until = Some(ts + 1);
        let r = verify_certificate(&cert, std::slice::from_ref(&key)).unwrap();
        assert_eq!(
            (r.key_status, r.verdict),
            (KeyStatus::Retired, Verdict::Valid)
        );

        key.valid_until = Some(ts - 1);
        let r = verify_certificate(&cert, std::slice::from_ref(&key)).unwrap();
        assert_eq!(r.key_in_validity, Some(false));
        assert_eq!(r.verdict, Verdict::Invalid);

        key.revoked_at = Some(ts + 1);
        let r = verify_certificate(&cert, std::slice::from_ref(&key)).unwrap();
        assert_eq!(
            (r.key_status, r.verdict),
            (KeyStatus::Revoked, Verdict::Unverifiable)
        );
    }

    #[test]
    fn event_log_entry_certificate() {
        let s = sk(1);
        let id = Uuid::parse_str("650e8400-e29b-41d4-a716-446655440000").unwrap();
        let payload_hash = [0x5A; 32];
        let ts = 1_700_000_000_123i64;
        let root = leaf_hash(id, &payload_hash, None, ts);
        let mut msg = Vec::new();
        msg.extend_from_slice(&payload_hash);
        msg.extend_from_slice(&[0; 32]);
        msg.extend_from_slice(&ts.to_be_bytes());
        msg.extend_from_slice(&root);
        let pk = s.verifying_key().to_bytes();
        let cert = json!({
            "version": 2,
            "kind": "event_log_entry",
            "entry": {
                "id": id.to_string(),
                "seq": 1,
                "payload_hash": hex(&payload_hash),
                "timestamp_millis": ts,
            },
            "tree": { "index": 0, "size": 1, "root": hex(&root) },
            "inclusion_proof": [],
            "server_signature": STANDARD.encode(s.sign(&msg).to_bytes()),
            "signing_key": STANDARD.encode(pk),
            "key_id": key_id(&pk),
            "anchors": [],
        });
        let r = verify_certificate(&cert, &[TrustedKey::current(pk)]).unwrap();
        assert_eq!(r.kind, "event_log_entry");
        assert_eq!(r.verdict, Verdict::Valid, "{r:?}");
    }

    #[test]
    fn unreadable_certificate_is_an_error() {
        let mut cert = notarization_cert(&sk(1), None);
        cert["tree_root"] = json!("not hex");
        assert!(matches!(
            verify_certificate(&cert, &[]),
            Err(CertificateError::Field("tree_root"))
        ));
    }

    #[test]
    fn key_list_rejects_a_key_id_that_doesnt_match() {
        let pk = sk(1).verifying_key().to_bytes();
        let json = format!(
            r#"{{"version":1,"keys":[{{"key_id":"0000000000000000","algorithm":"Ed25519","public_key":"{}","valid_until":null,"revoked_at":null}}]}}"#,
            STANDARD.encode(pk)
        );
        assert!(parse_key_list(&json).is_err());
        let json = json.replace("0000000000000000", &key_id(&pk));
        assert_eq!(parse_key_list(&json).unwrap()[0].public_key, pk);
    }
}
