use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ApiError;

/// Create JWT validation pinned to HS256 algorithm to prevent algorithm confusion attacks.
fn jwt_validation() -> Validation {
    Validation::new(jsonwebtoken::Algorithm::HS256)
}

/// Which tier of access this session represents.
///
/// - `Full` — client has (or can derive) the vault master key: password login,
///   passkey+PRF login, API key auth, legacy tokens.
/// - `Limited` — authenticated via magic link only; the server has no evidence
///   the client holds the vault key. The server's auth middleware enforces a
///   path allow-list for this tier; vault-content routes return 403.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    #[default]
    Full,
    Limited,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: Uuid,
    pub email: String,
    pub email_verified: bool,
    #[serde(default)]
    pub needs_password_setup: bool,
    pub exp: usize,
    #[serde(default)]
    pub iat: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
    #[serde(default)]
    pub session_kind: SessionKind,
    /// Per-log read whitelist. `None` = no constraint (session JWT or
    /// full-access API key); `Some(vec)` = scoped API key may only read
    /// these log IDs and their entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_log_read: Option<Vec<Uuid>>,
    /// Per-log write whitelist. `None` = no constraint; `Some(vec)` =
    /// scoped API key may only append to these log IDs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_log_write: Option<Vec<Uuid>>,
    /// Active organization context for this session (issue #82). `None`
    /// means the session is operating against the user's personal vault —
    /// every pre-org-accounts JWT decodes with this defaulted to `None`,
    /// preserving backward compatibility. When set, `ensure_access`
    /// consults it alongside `org_role` to authorize org-owned resources.
    /// The middleware re-validates membership on each request (plan task
    /// 3.3) so a removed member's old token cannot ride forever on the
    /// cached claim here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_org_id: Option<Uuid>,
    /// Caller's role in `active_org_id` at issue time. Stored as the
    /// canonical string form (`"owner"` / `"billing_admin"` / `"member"`)
    /// matching `vault_core::types::OrgRole::as_str` and the
    /// `org_members.role` CHECK constraint, so the JWT round-trips through
    /// clients that don't know the typed enum.
    ///
    /// **Validation contract:** the field is typed as `String` (not
    /// `OrgRole`) so a malformed payload still decodes — every server
    /// consumer MUST parse via `OrgRole::from_str` at the point of use
    /// and reject `Err`. The middleware also re-checks the live
    /// `org_members` row on each request rather than trusting this
    /// snapshot, so a stale role won't grant elevated access either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_role: Option<String>,
    /// Unix time of the session's last passkey step-up (#44), set only by
    /// `POST /auth/step-up/finish`. Grants with `policy.mfa_required` accept
    /// the session while this is recent. Every other issuer leaves it
    /// `None`, and `POST /auth/refresh` never carries it forward.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa_at: Option<usize>,
}

pub fn encode_jwt(
    user_id: Uuid,
    email: &str,
    email_verified: bool,
    secret: &str,
) -> Result<String, jsonwebtoken::errors::Error> {
    encode_jwt_full(user_id, email, email_verified, false, secret)
}

pub fn encode_jwt_full(
    user_id: Uuid,
    email: &str,
    email_verified: bool,
    needs_password_setup: bool,
    secret: &str,
) -> Result<String, jsonwebtoken::errors::Error> {
    let now = time::OffsetDateTime::now_utc();
    let exp = now
        .checked_add(time::Duration::hours(24))
        .expect("valid timestamp")
        .unix_timestamp() as usize;
    let iat = now.unix_timestamp() as usize;

    let claims = Claims {
        sub: user_id,
        email: email.to_owned(),
        email_verified,
        needs_password_setup,
        exp,
        iat,
        api_key_id: None,
        read_only: None,
        session_kind: SessionKind::Full,
        event_log_read: None,
        event_log_write: None,
        active_org_id: None,
        org_role: None,
        mfa_at: None,
    };

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
}

/// Issue a Limited session JWT (magic-link login: authenticated but vault locked).
///
/// The auth middleware's path allow-list blocks this tier from routes that
/// need the vault master key on the client. The client can swap this for a
/// `Full` JWT via the `/auth/upgrade-session` endpoint by supplying the
/// password-derived `auth_key`.
pub fn encode_jwt_limited(
    user_id: Uuid,
    email: &str,
    needs_password_setup: bool,
    secret: &str,
) -> Result<String, jsonwebtoken::errors::Error> {
    let now = time::OffsetDateTime::now_utc();
    let exp = now
        .checked_add(time::Duration::hours(24))
        .expect("valid timestamp")
        .unix_timestamp() as usize;
    let iat = now.unix_timestamp() as usize;

    let claims = Claims {
        sub: user_id,
        email: email.to_owned(),
        email_verified: true,
        needs_password_setup,
        exp,
        iat,
        api_key_id: None,
        read_only: None,
        session_kind: SessionKind::Limited,
        event_log_read: None,
        event_log_write: None,
        active_org_id: None,
        org_role: None,
        mfa_at: None,
    };

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
}

/// Mint a Full session JWT carrying an `active_org_id` + `org_role`.
///
/// Used by `POST /auth/login` and `POST /auth/switch-org` to bind an org
/// context to the session at issue time. `active_org_id = None` (and
/// therefore `org_role = None`) yields a token byte-identical to one
/// from [`encode_jwt`] for the same inputs — `skip_serializing_if`
/// elides the org claims from the payload, which keeps wire-format
/// parity with pre-org-accounts clients.
///
/// **Caller responsibility.** This helper does NOT consult `org_members`
/// or `users.default_org_id`. The route layer must look up the caller's
/// live role and pass it as `org_role`; minting a token with a role the
/// user no longer holds would let the middleware re-validate-or-fail
/// path catch the drift only on the *next* request, leaking elevated
/// access for the duration of the issued JWT until that next call.
#[allow(clippy::too_many_arguments)]
pub fn encode_jwt_with_org(
    user_id: Uuid,
    email: &str,
    email_verified: bool,
    needs_password_setup: bool,
    active_org_id: Option<Uuid>,
    org_role: Option<String>,
    secret: &str,
) -> Result<String, jsonwebtoken::errors::Error> {
    let now = time::OffsetDateTime::now_utc();
    let exp = now
        .checked_add(time::Duration::hours(24))
        .expect("valid timestamp")
        .unix_timestamp() as usize;
    let iat = now.unix_timestamp() as usize;

    let claims = Claims {
        sub: user_id,
        email: email.to_owned(),
        email_verified,
        needs_password_setup,
        exp,
        iat,
        api_key_id: None,
        read_only: None,
        session_kind: SessionKind::Full,
        event_log_read: None,
        event_log_write: None,
        active_org_id,
        org_role,
        mfa_at: None,
    };

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
}

/// Re-sign `claims` with `mfa_at` set: the token a passkey step-up returns
/// (#44). Everything else is copied, including `iat` and `exp`, so a step-up
/// neither extends the session nor escapes a revocation that covers it.
pub fn encode_jwt_step_up(
    claims: &Claims,
    mfa_at: usize,
    secret: &str,
) -> Result<String, jsonwebtoken::errors::Error> {
    let stepped_up = Claims {
        mfa_at: Some(mfa_at),
        ..claims.clone()
    };
    encode(
        &Header::default(),
        &stepped_up,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
}

pub fn encode_jwt_api_key(
    user_id: Uuid,
    email: &str,
    api_key_id: Uuid,
    read_only: bool,
    secret: &str,
) -> Result<String, jsonwebtoken::errors::Error> {
    encode_jwt_api_key_full(user_id, email, api_key_id, read_only, None, None, secret)
}

/// Same as [`encode_jwt_api_key`] but lets the caller pin per-log read and
/// write whitelists into the JWT. Either field set to `None` keeps the
/// legacy "no constraint" behavior (back-compat for keys without the new
/// scope); `Some(vec)` produces a scoped JWT. The token is personal: it
/// carries no org.
#[allow(clippy::too_many_arguments)]
pub fn encode_jwt_api_key_full(
    user_id: Uuid,
    email: &str,
    api_key_id: Uuid,
    read_only: bool,
    event_log_read: Option<Vec<Uuid>>,
    event_log_write: Option<Vec<Uuid>>,
    secret: &str,
) -> Result<String, jsonwebtoken::errors::Error> {
    encode_jwt_api_key_with_org(
        user_id,
        email,
        api_key_id,
        read_only,
        event_log_read,
        event_log_write,
        None,
        None,
        secret,
    )
}

/// [`encode_jwt_api_key_full`] for an org-scoped key (#87 task 6.3). API
/// keys are single-org (design D2): the org is fixed when the key is
/// created, and the token carries it as `active_org_id`. `org_role` must be
/// the key creator's live role in that org, as for
/// [`encode_jwt_with_org`]: the middleware re-checks it on every request,
/// so the key stops working once its creator leaves the org.
#[allow(clippy::too_many_arguments)]
pub fn encode_jwt_api_key_with_org(
    user_id: Uuid,
    email: &str,
    api_key_id: Uuid,
    read_only: bool,
    event_log_read: Option<Vec<Uuid>>,
    event_log_write: Option<Vec<Uuid>>,
    active_org_id: Option<Uuid>,
    org_role: Option<String>,
    secret: &str,
) -> Result<String, jsonwebtoken::errors::Error> {
    let now = time::OffsetDateTime::now_utc();
    let exp = now
        .checked_add(time::Duration::hours(24))
        .expect("valid timestamp")
        .unix_timestamp() as usize;
    let iat = now.unix_timestamp() as usize;

    let claims = Claims {
        sub: user_id,
        email: email.to_owned(),
        email_verified: true,
        needs_password_setup: false,
        exp,
        iat,
        api_key_id: Some(api_key_id),
        read_only: Some(read_only),
        session_kind: SessionKind::Full,
        event_log_read,
        event_log_write,
        active_org_id,
        org_role,
        mfa_at: None,
    };

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
}

pub fn decode_jwt(token: &str, secret: &str) -> Result<Claims, jsonwebtoken::errors::Error> {
    decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &jwt_validation(),
    )
    .map(|td| td.claims)
}

/// Decode a JWT without enforcing the `exp` claim.
///
/// Refresh-only escape hatch. This MUST NOT be used for authentication —
/// returning claims here is not proof the bearer is currently authorized.
/// Callers must combine it with their own bounded freshness check
/// (e.g. reject if `now - claims.exp > refresh_window`).
pub fn decode_jwt_allow_expired(
    token: &str,
    secret: &str,
) -> Result<Claims, jsonwebtoken::errors::Error> {
    let mut validation = jwt_validation();
    validation.validate_exp = false;
    decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )
    .map(|td| td.claims)
}

/// Check that the current session is allowed to perform write operations.
/// Returns Forbidden if the session is from a read-only API key.
pub fn check_write_allowed(claims: &Claims) -> Result<(), ApiError> {
    if claims.read_only == Some(true) {
        return Err(ApiError::Forbidden);
    }
    Ok(())
}

/// Check that the current session is allowed to append to the given event log.
///
/// Layered on top of [`check_write_allowed`]: the global `read_only` check
/// runs first, then the per-log whitelist. `event_log_write = None` (session
/// JWTs and unscoped API keys) imposes no per-log constraint — log ownership
/// is checked at the route layer where the log row is loaded.
pub fn check_event_log_write_allowed(claims: &Claims, log_id: Uuid) -> Result<(), ApiError> {
    check_write_allowed(claims)?;
    if let Some(allowed) = &claims.event_log_write {
        if !allowed.contains(&log_id) {
            return Err(ApiError::Forbidden);
        }
    }
    Ok(())
}

/// Check that the current session is allowed to read the given event log
/// (the log row, its entries, and inclusion proofs).
///
/// `event_log_read = None` (session JWTs and unscoped API keys) imposes no
/// per-log constraint; the route layer enforces ownership against the log
/// row's `user_id`. A scoped API key with `event_log_read = Some(vec)` may
/// only see logs whose UUID is in the list.
pub fn check_event_log_read_allowed(claims: &Claims, log_id: Uuid) -> Result<(), ApiError> {
    if let Some(allowed) = &claims.event_log_read {
        if !allowed.contains(&log_id) {
            return Err(ApiError::Forbidden);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn step_up_sets_mfa_at_and_keeps_the_rest() {
        let secret = "step-up-test-secret";
        let org = Uuid::new_v4();
        let token = encode_jwt_with_org(
            Uuid::new_v4(),
            "a@example.com",
            true,
            false,
            Some(org),
            Some("member".into()),
            secret,
        )
        .unwrap();
        let before = decode_jwt(&token, secret).unwrap();
        assert_eq!(before.mfa_at, None);

        let stepped = encode_jwt_step_up(&before, 1_700_000_000, secret).unwrap();
        let after = decode_jwt(&stepped, secret).unwrap();
        assert_eq!(after.mfa_at, Some(1_700_000_000));
        assert_eq!(after.sub, before.sub);
        assert_eq!(after.iat, before.iat);
        assert_eq!(after.exp, before.exp);
        assert_eq!(after.active_org_id, Some(org));
        assert_eq!(after.org_role.as_deref(), Some("member"));
    }

    use super::*;
    use crate::types::OrgRole;

    const TEST_SECRET: &str = "test-secret-key-for-jwt-tests";

    fn test_user_id() -> Uuid {
        Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap()
    }

    /// Decode the (unverified) JWT payload to a JSON value. Used by
    /// shape-pinning tests that need to inspect the on-the-wire claim
    /// keys, not the round-tripped struct.
    fn decode_payload(token: &str) -> serde_json::Value {
        let payload_b64 = token.split('.').nth(1).unwrap();
        let pad = (4 - payload_b64.len() % 4) % 4;
        let padded = format!("{payload_b64}{}", "=".repeat(pad));
        let bytes = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE,
            padded.as_bytes(),
        )
        .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn encode_decode_roundtrip() {
        let uid = test_user_id();
        let token = encode_jwt(uid, "user@example.com", true, TEST_SECRET).unwrap();
        let claims = decode_jwt_allow_expired(&token, TEST_SECRET).unwrap();

        assert_eq!(claims.sub, uid);
        assert_eq!(claims.email, "user@example.com");
        assert!(claims.email_verified);
        assert!(!claims.needs_password_setup);
    }

    #[test]
    fn encode_full_with_needs_password_setup() {
        let uid = test_user_id();
        let token = encode_jwt_full(uid, "user@example.com", true, true, TEST_SECRET).unwrap();
        let claims = decode_jwt_allow_expired(&token, TEST_SECRET).unwrap();

        assert!(claims.needs_password_setup);
    }

    #[test]
    fn decode_rejects_wrong_secret() {
        let token = encode_jwt(test_user_id(), "user@example.com", true, TEST_SECRET).unwrap();

        let mut validation = jwt_validation();
        validation.validate_exp = false;
        let result = decode::<Claims>(
            &token,
            &DecodingKey::from_secret(b"wrong-secret"),
            &validation,
        );
        assert!(result.is_err());
    }

    #[test]
    fn decode_rejects_garbage_token() {
        let result = decode_jwt_allow_expired("not-a-jwt", TEST_SECRET);
        assert!(result.is_err());
    }

    #[test]
    fn jwt_expiry_is_in_future() {
        let token = encode_jwt(test_user_id(), "user@example.com", true, TEST_SECRET).unwrap();
        let claims = decode_jwt_allow_expired(&token, TEST_SECRET).unwrap();

        let now = time::OffsetDateTime::now_utc().unix_timestamp() as usize;
        assert!(claims.exp > now);
        assert!(claims.exp <= now + 86401);
        assert!(claims.exp >= now + 86399 - 2);
    }

    #[test]
    fn jwt_validation_pins_hs256() {
        let v = jwt_validation();
        assert_eq!(v.algorithms, vec![jsonwebtoken::Algorithm::HS256]);
    }

    #[test]
    fn decode_jwt_allow_expired_accepts_expired_token() {
        let claims = Claims {
            sub: test_user_id(),
            email: "user@example.com".to_string(),
            email_verified: true,
            needs_password_setup: false,
            exp: 1,
            iat: 0,
            api_key_id: None,
            read_only: None,
            session_kind: SessionKind::Full,
            event_log_read: None,
            event_log_write: None,
            active_org_id: None,
            org_role: None,
            mfa_at: None,
        };
        let token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(TEST_SECRET.as_bytes()),
        )
        .unwrap();

        let result = decode_jwt_allow_expired(&token, TEST_SECRET);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().sub, test_user_id());
    }

    #[test]
    fn default_session_kind_is_full() {
        // Tokens issued before the session_kind claim existed must keep working.
        // Construct a minimal JSON payload without the field and confirm it
        // deserializes as Full.
        use serde_json::json;
        let payload = json!({
            "sub": test_user_id().to_string(),
            "email": "user@example.com",
            "email_verified": true,
            "exp": (time::OffsetDateTime::now_utc().unix_timestamp() as usize) + 3600,
        });
        let claims: Claims = serde_json::from_value(payload).unwrap();
        assert_eq!(claims.session_kind, SessionKind::Full);
    }

    #[test]
    fn encode_jwt_limited_roundtrip() {
        let uid = test_user_id();
        let token = encode_jwt_limited(uid, "user@example.com", false, TEST_SECRET).unwrap();
        let claims = decode_jwt_allow_expired(&token, TEST_SECRET).unwrap();

        assert_eq!(claims.sub, uid);
        assert_eq!(claims.session_kind, SessionKind::Limited);
        assert!(claims.email_verified);
        assert!(!claims.needs_password_setup);
    }

    #[test]
    fn encode_jwt_limited_carries_needs_password_setup() {
        let token =
            encode_jwt_limited(test_user_id(), "user@example.com", true, TEST_SECRET).unwrap();
        let claims = decode_jwt_allow_expired(&token, TEST_SECRET).unwrap();
        assert_eq!(claims.session_kind, SessionKind::Limited);
        assert!(claims.needs_password_setup);
    }

    #[test]
    fn regular_jwt_is_full_session() {
        let token = encode_jwt(test_user_id(), "user@example.com", true, TEST_SECRET).unwrap();
        let claims = decode_jwt_allow_expired(&token, TEST_SECRET).unwrap();
        assert_eq!(claims.session_kind, SessionKind::Full);
    }

    #[test]
    fn session_kind_wire_format_is_snake_case() {
        // Guard against a rename that breaks on-the-wire compatibility.
        // The client parses this value directly from the JWT payload.
        let token =
            encode_jwt_limited(test_user_id(), "user@example.com", false, TEST_SECRET).unwrap();
        assert_eq!(decode_payload(&token)["session_kind"], "limited");

        let token2 = encode_jwt(test_user_id(), "user@example.com", true, TEST_SECRET).unwrap();
        assert_eq!(decode_payload(&token2)["session_kind"], "full");
    }

    #[test]
    fn claims_email_verified_false_preserved() {
        let token = encode_jwt(test_user_id(), "user@example.com", false, TEST_SECRET).unwrap();
        let claims = decode_jwt_allow_expired(&token, TEST_SECRET).unwrap();
        assert!(!claims.email_verified);
    }

    #[test]
    fn encode_api_key_jwt_sets_fields() {
        let uid = test_user_id();
        let ak_id = Uuid::parse_str("660e8400-e29b-41d4-a716-446655440000").unwrap();
        let token = encode_jwt_api_key(uid, "user@example.com", ak_id, true, TEST_SECRET).unwrap();
        let claims = decode_jwt_allow_expired(&token, TEST_SECRET).unwrap();

        assert_eq!(claims.sub, uid);
        assert_eq!(claims.api_key_id, Some(ak_id));
        assert_eq!(claims.read_only, Some(true));
        assert!(claims.email_verified);
        assert!(!claims.needs_password_setup);
        assert_eq!(claims.active_org_id, None);
        assert_eq!(claims.org_role, None);
    }

    #[test]
    fn org_scoped_api_key_jwt_carries_its_org() {
        let ak_id = Uuid::parse_str("660e8400-e29b-41d4-a716-446655440000").unwrap();
        let org_id = Uuid::parse_str("770e8400-e29b-41d4-a716-446655440000").unwrap();
        let token = encode_jwt_api_key_with_org(
            test_user_id(),
            "user@example.com",
            ak_id,
            false,
            None,
            None,
            Some(org_id),
            Some("member".into()),
            TEST_SECRET,
        )
        .unwrap();
        let claims = decode_jwt_allow_expired(&token, TEST_SECRET).unwrap();

        assert_eq!(claims.api_key_id, Some(ak_id));
        assert_eq!(claims.active_org_id, Some(org_id));
        assert_eq!(claims.org_role.as_deref(), Some("member"));
    }

    #[test]
    fn regular_jwt_has_no_api_key_fields() {
        let token = encode_jwt(test_user_id(), "user@example.com", true, TEST_SECRET).unwrap();
        let claims = decode_jwt_allow_expired(&token, TEST_SECRET).unwrap();
        assert_eq!(claims.api_key_id, None);
        assert_eq!(claims.read_only, None);
    }

    #[test]
    fn check_write_allowed_permits_normal_session() {
        let token = encode_jwt(test_user_id(), "user@example.com", true, TEST_SECRET).unwrap();
        let claims = decode_jwt_allow_expired(&token, TEST_SECRET).unwrap();
        assert!(check_write_allowed(&claims).is_ok());
    }

    #[test]
    fn check_write_allowed_blocks_read_only() {
        let ak_id = Uuid::parse_str("660e8400-e29b-41d4-a716-446655440000").unwrap();
        let token =
            encode_jwt_api_key(test_user_id(), "user@example.com", ak_id, true, TEST_SECRET)
                .unwrap();
        let claims = decode_jwt_allow_expired(&token, TEST_SECRET).unwrap();
        assert!(check_write_allowed(&claims).is_err());
    }

    #[test]
    fn check_write_allowed_permits_readwrite_api_key() {
        let ak_id = Uuid::parse_str("660e8400-e29b-41d4-a716-446655440000").unwrap();
        let token = encode_jwt_api_key(
            test_user_id(),
            "user@example.com",
            ak_id,
            false,
            TEST_SECRET,
        )
        .unwrap();
        let claims = decode_jwt_allow_expired(&token, TEST_SECRET).unwrap();
        assert!(check_write_allowed(&claims).is_ok());
    }

    #[test]
    fn pre_org_jwt_decodes_with_no_org_context() {
        // Forward-compat: any JWT issued before the org-accounts claims
        // existed (i.e. without `active_org_id` / `org_role` in the payload)
        // must decode with both defaulted to `None`. Build a payload that
        // omits the new fields entirely and confirm.
        use serde_json::json;
        let payload = json!({
            "sub": test_user_id().to_string(),
            "email": "user@example.com",
            "email_verified": true,
            "exp": (time::OffsetDateTime::now_utc().unix_timestamp() as usize) + 3600,
        });
        let claims: Claims = serde_json::from_value(payload).unwrap();
        assert!(claims.active_org_id.is_none());
        assert!(claims.org_role.is_none());
    }

    #[test]
    fn regular_jwt_omits_org_context_on_wire() {
        // `skip_serializing_if = "Option::is_none"` keeps the JWT payload
        // byte-identical to pre-org-accounts for sessions without an
        // active org. Important for diff-noise-free upgrades and for any
        // client that compares payloads against a recorded snapshot.
        let token = encode_jwt(test_user_id(), "user@example.com", true, TEST_SECRET).unwrap();
        let payload = decode_payload(&token);
        assert!(
            payload.get("active_org_id").is_none(),
            "active_org_id must be omitted when None"
        );
        assert!(
            payload.get("org_role").is_none(),
            "org_role must be omitted when None"
        );
    }

    #[test]
    fn encode_jwt_with_org_roundtrips() {
        let uid = test_user_id();
        let org_id = Uuid::parse_str("770e8400-e29b-41d4-a716-446655440000").unwrap();
        let token = encode_jwt_with_org(
            uid,
            "user@example.com",
            true,
            false,
            Some(org_id),
            Some("billing_admin".to_string()),
            TEST_SECRET,
        )
        .unwrap();
        let claims = decode_jwt_allow_expired(&token, TEST_SECRET).unwrap();

        assert_eq!(claims.sub, uid);
        assert_eq!(claims.active_org_id, Some(org_id));
        assert_eq!(claims.org_role.as_deref(), Some("billing_admin"));
        assert_eq!(claims.session_kind, SessionKind::Full);
        assert!(claims.email_verified);
    }

    #[test]
    fn encode_jwt_with_org_none_omits_fields_on_wire() {
        // When the caller passes None/None we must produce a payload that
        // does NOT carry active_org_id / org_role — that's how a personal
        // session stays wire-compatible with pre-org-accounts clients.
        let token = encode_jwt_with_org(
            test_user_id(),
            "user@example.com",
            true,
            false,
            None,
            None,
            TEST_SECRET,
        )
        .unwrap();
        let payload = decode_payload(&token);
        assert!(payload.get("active_org_id").is_none());
        assert!(payload.get("org_role").is_none());
    }

    #[test]
    fn org_context_roundtrips_through_payload() {
        // Direct payload construction with the new fields populated:
        // ensures decode honors them, since no encode helper takes org
        // context as a parameter yet (Phase 3's `/auth/switch-org` route
        // is what will mint these claims in production).
        use serde_json::json;
        let org_id = Uuid::parse_str("770e8400-e29b-41d4-a716-446655440000").unwrap();
        let payload = json!({
            "sub": test_user_id().to_string(),
            "email": "user@example.com",
            "email_verified": true,
            "exp": (time::OffsetDateTime::now_utc().unix_timestamp() as usize) + 3600,
            "active_org_id": org_id.to_string(),
            "org_role": "billing_admin",
        });
        let claims: Claims = serde_json::from_value(payload).unwrap();
        assert_eq!(claims.active_org_id, Some(org_id));
        assert_eq!(claims.org_role.as_deref(), Some("billing_admin"));
    }

    #[test]
    fn personal_jwt_payload_keys_are_pinned() {
        // Pin the exact claim key set on a personal-session JWT. Adding
        // a new field to `Claims` without `skip_serializing_if` would
        // silently widen every issued token; pre-org-accounts clients
        // that snapshot or proxy the payload would see drift. Forcing
        // this assertion to update is the explicit signoff.
        let token = encode_jwt(test_user_id(), "user@example.com", true, TEST_SECRET).unwrap();
        let payload = decode_payload(&token);
        let obj = payload
            .as_object()
            .expect("JWT payload must be a JSON object");
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "email",
                "email_verified",
                "exp",
                "iat",
                "needs_password_setup",
                "session_kind",
                "sub",
            ],
            "personal JWT payload key set drifted",
        );
    }

    #[test]
    fn org_bound_jwt_payload_keys_are_pinned() {
        let org_id = Uuid::parse_str("770e8400-e29b-41d4-a716-446655440000").unwrap();
        let token = encode_jwt_with_org(
            test_user_id(),
            "user@example.com",
            true,
            false,
            Some(org_id),
            Some(OrgRole::Owner.as_str().to_string()),
            TEST_SECRET,
        )
        .unwrap();
        let payload = decode_payload(&token);
        let obj = payload
            .as_object()
            .expect("JWT payload must be a JSON object");
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "active_org_id",
                "email",
                "email_verified",
                "exp",
                "iat",
                "needs_password_setup",
                "org_role",
                "session_kind",
                "sub",
            ],
            "org-bound JWT payload key set drifted",
        );
    }

    #[test]
    fn org_role_wire_strings_are_pinned() {
        // Pin the *literal* wire strings the JWT payload is required to
        // carry — independently of `OrgRole::as_str`. A rename in
        // `as_str()` (e.g. "billing_admin" -> "billingAdmin") would
        // break this test even if `from_str` was updated in lockstep,
        // because these literals are the public contract — clients,
        // the `org_members.role` CHECK constraint (migration 041), and
        // any external consumer pinning the JWT shape rely on them.
        use std::str::FromStr;

        let org_id = Uuid::parse_str("770e8400-e29b-41d4-a716-446655440000").unwrap();
        let cases: &[(OrgRole, &str)] = &[
            (OrgRole::Owner, "owner"),
            (OrgRole::BillingAdmin, "billing_admin"),
            (OrgRole::Member, "member"),
        ];

        for &(role, expected_wire) in cases {
            let token = encode_jwt_with_org(
                test_user_id(),
                "user@example.com",
                true,
                false,
                Some(org_id),
                Some(role.as_str().to_string()),
                TEST_SECRET,
            )
            .unwrap();
            let wire = decode_payload(&token)["org_role"]
                .as_str()
                .expect("org_role must be a JSON string")
                .to_owned();
            assert_eq!(
                wire, expected_wire,
                "JWT wire string for {role:?} drifted from contract",
            );
            assert_eq!(
                OrgRole::from_str(&wire).unwrap(),
                role,
                "wire string {wire:?} no longer parses to {role:?}",
            );
        }
    }
}
