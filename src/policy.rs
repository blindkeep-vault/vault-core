use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::timestamp::serde_opt"
    )]
    pub expires_at: Option<OffsetDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_views: Option<i32>,
    #[serde(default = "default_allowed_ops")]
    pub allowed_ops: Vec<String>,
    #[serde(default)]
    pub notify_on_access: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_allowlist: Option<Vec<String>>,
    /// Revoke the grant after the first successful retrieval through
    /// `POST /grants/:id/access`. The revoke runs in the same UPDATE as the
    /// view-count increment, and subsequent access attempts return 410 Gone.
    /// Governs grant-based access only — the underlying item's `one_shot`
    /// flag (if any) governs direct owner/API-key reads independently.
    #[serde(default, skip_serializing_if = "is_false")]
    pub one_shot: bool,
    /// Emit a notarized `grant.retrieve` event on every successful retrieval
    /// through `POST /grants/:id/access`. The notarization commits in the same
    /// transaction as the view-count increment, so there is no window where a
    /// retrieval succeeded but was never attested.
    #[serde(default, skip_serializing_if = "is_false")]
    pub notarize_on_use: bool,
    /// Require a fresh second factor for every retrieval through
    /// `POST /grants/:id/access` and `GET /grants/:id/blob` (#44). The
    /// grantee proves it with a passkey step-up (`POST /auth/step-up/*`),
    /// which stamps `mfa_at` into their session token; the server accepts it
    /// for `MFA_FRESHNESS_SECS`. Satisfies the classification rule for
    /// Confidential and Restricted items in place of `one_shot`. Only valid
    /// on item and collection grants to a registered recipient: link-secret
    /// previews have no session to step up.
    #[serde(default, skip_serializing_if = "is_false")]
    pub mfa_required: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn default_allowed_ops() -> Vec<String> {
    vec!["view".to_string(), "download".to_string()]
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            expires_at: None,
            ttl_seconds: None,
            max_views: None,
            allowed_ops: default_allowed_ops(),
            notify_on_access: false,
            ip_allowlist: None,
            one_shot: false,
            notarize_on_use: false,
            mfa_required: false,
        }
    }
}

impl Policy {
    /// Check whether access is currently allowed given the current time,
    /// view count, the time of first access, and the requested operation.
    /// Returns true if the grant is permanently expired due to time or view
    /// count limits. These conditions cannot be reversed by a different request.
    pub fn is_expired(
        &self,
        now: OffsetDateTime,
        view_count: i32,
        first_accessed_at: Option<OffsetDateTime>,
    ) -> bool {
        if let Some(expires_at) = self.expires_at {
            if now >= expires_at {
                return true;
            }
        }

        if let (Some(ttl), Some(first)) = (self.ttl_seconds, first_accessed_at) {
            let deadline = first + time::Duration::seconds(ttl);
            if now >= deadline {
                return true;
            }
        }

        if let Some(max) = self.max_views {
            if view_count >= max {
                return true;
            }
        }

        false
    }

    /// Check whether access is currently allowed given the current time,
    /// view count, the time of first access, and the requested operation.
    pub fn is_access_allowed(
        &self,
        now: OffsetDateTime,
        view_count: i32,
        first_accessed_at: Option<OffsetDateTime>,
        operation: &str,
        client_ip: Option<&str>,
    ) -> bool {
        // Check permanent expiry conditions
        if self.is_expired(now, view_count, first_accessed_at) {
            return false;
        }

        // Check allowed operations
        if !self.allowed_ops.contains(&operation.to_string()) {
            return false;
        }

        // Check IP allowlist (supports exact IPs and CIDR notation)
        if let Some(ref allowlist) = self.ip_allowlist {
            match client_ip {
                Some(ip) => {
                    if !ip_matches_allowlist(ip, allowlist) {
                        return false;
                    }
                }
                None => return false,
            }
        }

        true
    }
}

fn ip_matches_allowlist(client_ip: &str, allowlist: &[String]) -> bool {
    let addr: IpAddr = match client_ip.parse() {
        Ok(a) => a,
        Err(_) => return false,
    };

    allowlist.iter().any(|entry| {
        if let Some((network, prefix_str)) = entry.split_once('/') {
            // CIDR notation: e.g. "10.0.0.0/24" or "fd00::/64"
            let net_addr: IpAddr = match network.parse() {
                Ok(a) => a,
                Err(_) => return false,
            };
            let prefix_len: u32 = match prefix_str.parse() {
                Ok(p) => p,
                Err(_) => return false,
            };
            ip_in_cidr(addr, net_addr, prefix_len)
        } else {
            // Exact IP match
            entry.parse::<IpAddr>() == Ok(addr)
        }
    })
}

fn ip_in_cidr(addr: IpAddr, network: IpAddr, prefix_len: u32) -> bool {
    match (addr, network) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            if prefix_len > 32 {
                return false;
            }
            let mask = if prefix_len == 0 {
                0u32
            } else {
                u32::MAX << (32 - prefix_len)
            };
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            if prefix_len > 128 {
                return false;
            }
            let mask = if prefix_len == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix_len)
            };
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false, // v4 vs v6 mismatch
    }
}

/// Classification-driven handling rules.
///
/// The rule table maps each classification level to which grant policies are
/// permitted. [`ClassificationPolicy`] reifies that table so operators can
/// override stricter handling per deployment without forking the crate — see
/// issue #43. The default matches the historical hardcoded behavior byte-for-
/// byte, so callers that omit a config observe no change.
pub mod classification {
    use serde::{Deserialize, Serialize};

    use crate::error::ApiError;
    use crate::policy::Policy;
    use crate::types::Classification;

    /// Stable, canonical index into `ClassificationPolicy` arrays:
    /// `Public=0, Standard=1, Confidential=2, Restricted=3`. Kept as a `const
    /// fn` so the mapping is a single compile-time source of truth — the
    /// `index_matches_classification_variants` test pins the ordering so
    /// reordering the enum cannot silently corrupt the rule table.
    pub const fn index(c: Classification) -> usize {
        match c {
            Classification::Public => 0,
            Classification::Standard => 1,
            Classification::Confidential => 2,
            Classification::Restricted => 3,
        }
    }

    /// Config-driven classification rule table. Fields are arrays indexed by
    /// [`index`] — `[Public, Standard, Confidential, Restricted]`.
    ///
    /// [`Self::default`] matches the pre-refactor hardcoded table: Confidential
    /// and Restricted both require a protected (one-shot, or once MFA lands,
    /// step-up-re-authenticated) grant. Operators who need stricter handling
    /// override via JSON config at startup — see [`Self::from_json_str`].
    ///
    /// Missing / malformed config must fail on startup, not at request time.
    /// The `deny_unknown_fields` attribute turns a typo in the config file
    /// into a hard error instead of a silently-ignored setting.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct ClassificationPolicy {
        /// Whether a grant for an item at each classification level must be
        /// protected: set `policy.one_shot` or `policy.mfa_required`. The
        /// name predates MFA-gated retrieval (#44) and stays for config
        /// compatibility. Indexed by [`index`].
        pub requires_one_shot: [bool; 4],
    }

    impl Default for ClassificationPolicy {
        fn default() -> Self {
            // Matches the pre-refactor hardcoded table:
            // `Confidential` and `Restricted` require a protected grant.
            Self {
                requires_one_shot: [false, false, true, true],
            }
        }
    }

    impl ClassificationPolicy {
        /// Deserialize from JSON, with a startup-appropriate error message.
        /// JSON (rather than TOML) keeps the dependency footprint identical to
        /// what vault-core already carries via `serde_json`.
        pub fn from_json_str(s: &str) -> Result<Self, String> {
            serde_json::from_str(s)
                .map_err(|e| format!("invalid classification policy config: {e}"))
        }

        /// Whether a direct grant for an item of this classification must be
        /// protected: created with `one_shot` or `mfa_required`.
        pub fn requires_protected_grant(&self, c: Classification) -> bool {
            self.requires_one_shot[index(c)]
        }

        /// Enforce the grant rule: if the item's classification requires a
        /// protected grant, the policy must set `one_shot` or `mfa_required`
        /// (#44). Returns
        /// [`ApiError::PolicyDenied`] otherwise. Classifications whose
        /// `requires_one_shot` entry is `false` pass through unchanged.
        ///
        /// Single point that translates the rule table into an API refusal —
        /// tests nail down every classification × `one_shot` combination so
        /// the behavior at the boundary doesn't drift.
        pub fn enforce_grant_policy(
            &self,
            c: Classification,
            policy: &Policy,
        ) -> Result<(), ApiError> {
            if self.requires_protected_grant(c) && !policy.one_shot && !policy.mfa_required {
                return Err(ApiError::PolicyDenied(format!(
                    "grants for {} items must set one_shot or mfa_required",
                    c.as_str()
                )));
            }
            Ok(())
        }
    }

    /// Enforce the api-key grant rule. api_key_grants are persistent
    /// wrapped-key handoffs: they carry no per-grant `Policy`, so the
    /// one_shot-based check used for user grants does not apply. The analog
    /// is the parent api_key's scope. The table:
    ///
    /// - `Public` / `Standard`: any api_key_grant is fine.
    /// - `Confidential`: the parent api_key must be `read_only`, so the grant
    ///   can observe but never mutate the item.
    /// - `Restricted`: refused outright — there is no api_key equivalent of a
    ///   `one_shot` single-use retrieval today.
    ///
    /// Keeps the `patch_item_classification` grant-compliance scan symmetric
    /// with the user-grant path (issue #58 follow-up to #42).
    pub fn enforce_api_key_grant_policy(
        c: Classification,
        api_key_read_only: bool,
    ) -> Result<(), ApiError> {
        match c {
            Classification::Public | Classification::Standard => Ok(()),
            Classification::Confidential if api_key_read_only => Ok(()),
            Classification::Confidential => Err(ApiError::PolicyDenied(format!(
                "api_key grants for {} items require a read_only api_key",
                c.as_str()
            ))),
            Classification::Restricted => Err(ApiError::PolicyDenied(format!(
                "api_key grants are not allowed for {} items",
                c.as_str()
            ))),
        }
    }

    /// Ordered strictness: higher is stricter. `Restricted` > `Confidential` >
    /// `Standard` > `Public`. Kept private so the ordering is never exposed as
    /// a meaningful numeric ABI — callers use `is_downgrade` /
    /// `downgrade_requires_notarization` instead.
    const fn strictness(c: Classification) -> u8 {
        match c {
            Classification::Public => 0,
            Classification::Standard => 1,
            Classification::Confidential => 2,
            Classification::Restricted => 3,
        }
    }

    /// True when `new` is strictly less strict than `old` (e.g. `Restricted` →
    /// `Standard`). Upgrades and no-ops return `false`. Ordering is a
    /// classification *property*, not a rule-table entry, so this stays a free
    /// fn rather than a method on [`ClassificationPolicy`].
    pub fn is_downgrade(old: Classification, new: Classification) -> bool {
        strictness(new) < strictness(old)
    }

    /// Whether a reclassify from `old` to `new` must be notarized. The spec's
    /// *Acceptance* for issue #9 only requires notarization on downgrades, so
    /// upgrades and no-ops return `false`. The predicate is the single point
    /// of policy — the route handler must consult it before deciding to skip
    /// the notarization step.
    pub fn downgrade_requires_notarization(old: Classification, new: Classification) -> bool {
        is_downgrade(old, new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    #[test]
    fn test_unlimited_policy_allows_access() {
        let policy = Policy {
            expires_at: None,
            ttl_seconds: None,
            max_views: None,
            allowed_ops: vec!["view".into(), "download".into()],
            notify_on_access: false,
            ip_allowlist: None,
            one_shot: false,
            notarize_on_use: false,
            mfa_required: false,
        };
        assert!(policy.is_access_allowed(OffsetDateTime::now_utc(), 0, None, "view", None));
        assert!(policy.is_access_allowed(OffsetDateTime::now_utc(), 100, None, "download", None));
    }

    #[test]
    fn test_expired_policy_denies() {
        let policy = Policy {
            expires_at: Some(OffsetDateTime::now_utc() - Duration::hours(1)),
            ttl_seconds: None,
            max_views: None,
            allowed_ops: vec!["view".into()],
            notify_on_access: false,
            ip_allowlist: None,
            one_shot: false,
            notarize_on_use: false,
            mfa_required: false,
        };
        assert!(!policy.is_access_allowed(OffsetDateTime::now_utc(), 0, None, "view", None));
    }

    #[test]
    fn test_max_views_enforced() {
        let policy = Policy {
            expires_at: None,
            ttl_seconds: None,
            max_views: Some(3),
            allowed_ops: vec!["view".into()],
            notify_on_access: false,
            ip_allowlist: None,
            one_shot: false,
            notarize_on_use: false,
            mfa_required: false,
        };
        assert!(policy.is_access_allowed(OffsetDateTime::now_utc(), 2, None, "view", None));
        assert!(!policy.is_access_allowed(OffsetDateTime::now_utc(), 3, None, "view", None));
    }

    #[test]
    fn test_disallowed_operation() {
        let policy = Policy {
            expires_at: None,
            ttl_seconds: None,
            max_views: None,
            allowed_ops: vec!["view".into()],
            notify_on_access: false,
            ip_allowlist: None,
            one_shot: false,
            notarize_on_use: false,
            mfa_required: false,
        };
        assert!(!policy.is_access_allowed(OffsetDateTime::now_utc(), 0, None, "download", None));
    }

    #[test]
    fn test_ttl_from_first_access() {
        let first = OffsetDateTime::now_utc() - Duration::seconds(3600);
        let policy = Policy {
            expires_at: None,
            ttl_seconds: Some(1800), // 30 minutes
            max_views: None,
            allowed_ops: vec!["view".into()],
            notify_on_access: false,
            ip_allowlist: None,
            one_shot: false,
            notarize_on_use: false,
            mfa_required: false,
        };
        // 1 hour since first access, TTL is 30 min → denied
        assert!(!policy.is_access_allowed(OffsetDateTime::now_utc(), 0, Some(first), "view", None));
    }

    #[test]
    fn test_ip_allowlist_allows_listed_ip() {
        let policy = Policy {
            expires_at: None,
            ttl_seconds: None,
            max_views: None,
            allowed_ops: vec!["view".into()],
            notify_on_access: false,
            ip_allowlist: Some(vec!["10.0.0.1".into(), "192.168.1.100".into()]),
            one_shot: false,
            notarize_on_use: false,
            mfa_required: false,
        };
        assert!(policy.is_access_allowed(
            OffsetDateTime::now_utc(),
            0,
            None,
            "view",
            Some("10.0.0.1")
        ));
        assert!(policy.is_access_allowed(
            OffsetDateTime::now_utc(),
            0,
            None,
            "view",
            Some("192.168.1.100")
        ));
    }

    #[test]
    fn test_ip_allowlist_denies_unlisted_ip() {
        let policy = Policy {
            expires_at: None,
            ttl_seconds: None,
            max_views: None,
            allowed_ops: vec!["view".into()],
            notify_on_access: false,
            ip_allowlist: Some(vec!["10.0.0.1".into()]),
            one_shot: false,
            notarize_on_use: false,
            mfa_required: false,
        };
        assert!(!policy.is_access_allowed(
            OffsetDateTime::now_utc(),
            0,
            None,
            "view",
            Some("10.0.0.2")
        ));
    }

    #[test]
    fn test_ip_allowlist_denies_when_no_client_ip() {
        let policy = Policy {
            expires_at: None,
            ttl_seconds: None,
            max_views: None,
            allowed_ops: vec!["view".into()],
            notify_on_access: false,
            ip_allowlist: Some(vec!["10.0.0.1".into()]),
            one_shot: false,
            notarize_on_use: false,
            mfa_required: false,
        };
        assert!(!policy.is_access_allowed(OffsetDateTime::now_utc(), 0, None, "view", None));
    }

    #[test]
    fn test_no_ip_allowlist_allows_any_ip() {
        let policy = Policy {
            expires_at: None,
            ttl_seconds: None,
            max_views: None,
            allowed_ops: vec!["view".into()],
            notify_on_access: false,
            ip_allowlist: None,
            one_shot: false,
            notarize_on_use: false,
            mfa_required: false,
        };
        assert!(policy.is_access_allowed(
            OffsetDateTime::now_utc(),
            0,
            None,
            "view",
            Some("1.2.3.4")
        ));
        assert!(policy.is_access_allowed(OffsetDateTime::now_utc(), 0, None, "view", None));
    }

    #[test]
    fn test_ip_cidr_v4_match() {
        let policy = Policy {
            expires_at: None,
            ttl_seconds: None,
            max_views: None,
            allowed_ops: vec!["view".into()],
            notify_on_access: false,
            ip_allowlist: Some(vec!["10.0.0.0/24".into()]),
            one_shot: false,
            notarize_on_use: false,
            mfa_required: false,
        };
        assert!(policy.is_access_allowed(
            OffsetDateTime::now_utc(),
            0,
            None,
            "view",
            Some("10.0.0.1")
        ));
        assert!(policy.is_access_allowed(
            OffsetDateTime::now_utc(),
            0,
            None,
            "view",
            Some("10.0.0.254")
        ));
        assert!(!policy.is_access_allowed(
            OffsetDateTime::now_utc(),
            0,
            None,
            "view",
            Some("10.0.1.1")
        ));
        assert!(!policy.is_access_allowed(
            OffsetDateTime::now_utc(),
            0,
            None,
            "view",
            Some("192.168.0.1")
        ));
    }

    #[test]
    fn test_ip_cidr_v4_wide() {
        let policy = Policy {
            expires_at: None,
            ttl_seconds: None,
            max_views: None,
            allowed_ops: vec!["view".into()],
            notify_on_access: false,
            ip_allowlist: Some(vec!["10.0.0.0/8".into()]),
            one_shot: false,
            notarize_on_use: false,
            mfa_required: false,
        };
        assert!(policy.is_access_allowed(
            OffsetDateTime::now_utc(),
            0,
            None,
            "view",
            Some("10.255.255.255")
        ));
        assert!(!policy.is_access_allowed(
            OffsetDateTime::now_utc(),
            0,
            None,
            "view",
            Some("11.0.0.1")
        ));
    }

    #[test]
    fn test_ip_cidr_v6() {
        let policy = Policy {
            expires_at: None,
            ttl_seconds: None,
            max_views: None,
            allowed_ops: vec!["view".into()],
            notify_on_access: false,
            ip_allowlist: Some(vec!["fd00::/16".into()]),
            one_shot: false,
            notarize_on_use: false,
            mfa_required: false,
        };
        assert!(policy.is_access_allowed(
            OffsetDateTime::now_utc(),
            0,
            None,
            "view",
            Some("fd00::1")
        ));
        assert!(policy.is_access_allowed(
            OffsetDateTime::now_utc(),
            0,
            None,
            "view",
            Some("fd00:abcd::1")
        ));
        assert!(!policy.is_access_allowed(
            OffsetDateTime::now_utc(),
            0,
            None,
            "view",
            Some("fe80::1")
        ));
    }

    #[test]
    fn test_one_shot_defaults_false_when_absent_in_json() {
        let policy: Policy = serde_json::from_str("{}").unwrap();
        assert!(!policy.one_shot);
        assert!(!policy.notarize_on_use);
    }

    #[test]
    fn test_one_shot_round_trip() {
        let policy = Policy {
            one_shot: true,
            notarize_on_use: true,
            mfa_required: false,
            ..Default::default()
        };
        let json = serde_json::to_string(&policy).unwrap();
        assert!(json.contains("\"one_shot\":true"));
        assert!(json.contains("\"notarize_on_use\":true"));
        let back: Policy = serde_json::from_str(&json).unwrap();
        assert!(back.one_shot);
        assert!(back.notarize_on_use);
    }

    #[test]
    fn test_false_flags_omitted_from_json() {
        let policy = Policy::default();
        let json = serde_json::to_string(&policy).unwrap();
        assert!(!json.contains("one_shot"));
        assert!(!json.contains("notarize_on_use"));
    }

    #[test]
    fn test_ip_mixed_exact_and_cidr() {
        let policy = Policy {
            expires_at: None,
            ttl_seconds: None,
            max_views: None,
            allowed_ops: vec!["view".into()],
            notify_on_access: false,
            ip_allowlist: Some(vec!["192.168.1.50".into(), "10.0.0.0/24".into()]),
            one_shot: false,
            notarize_on_use: false,
            mfa_required: false,
        };
        assert!(policy.is_access_allowed(
            OffsetDateTime::now_utc(),
            0,
            None,
            "view",
            Some("192.168.1.50")
        ));
        assert!(policy.is_access_allowed(
            OffsetDateTime::now_utc(),
            0,
            None,
            "view",
            Some("10.0.0.42")
        ));
        assert!(!policy.is_access_allowed(
            OffsetDateTime::now_utc(),
            0,
            None,
            "view",
            Some("192.168.1.51")
        ));
    }

    mod classification_rules {
        use super::super::classification::*;
        use crate::error::ApiError;
        use crate::policy::Policy;
        use crate::types::Classification;

        /// Canonical ordering pin: if anyone reorders `Classification`
        /// variants, this test fails loudly — any array-indexed field in
        /// `ClassificationPolicy` would otherwise silently shift meaning.
        #[test]
        fn index_matches_classification_variants() {
            assert_eq!(index(Classification::Public), 0);
            assert_eq!(index(Classification::Standard), 1);
            assert_eq!(index(Classification::Confidential), 2);
            assert_eq!(index(Classification::Restricted), 3);
        }

        #[test]
        fn default_matches_pre_refactor_hardcoded_table() {
            // Byte-for-byte equivalence with the old hardcoded predicates.
            let p = ClassificationPolicy::default();
            assert!(!p.requires_protected_grant(Classification::Public));
            assert!(!p.requires_protected_grant(Classification::Standard));
            assert!(p.requires_protected_grant(Classification::Confidential));
            assert!(p.requires_protected_grant(Classification::Restricted));
        }

        fn policy_with_one_shot(one_shot: bool) -> Policy {
            Policy {
                one_shot,
                ..Policy::default()
            }
        }

        #[test]
        fn enforce_grant_accepts_public_and_standard_regardless_of_one_shot() {
            let p = ClassificationPolicy::default();
            for c in [Classification::Public, Classification::Standard] {
                assert!(p
                    .enforce_grant_policy(c, &policy_with_one_shot(false))
                    .is_ok());
                assert!(p
                    .enforce_grant_policy(c, &policy_with_one_shot(true))
                    .is_ok());
            }
        }

        #[test]
        fn enforce_grant_refuses_confidential_and_restricted_without_one_shot() {
            let p = ClassificationPolicy::default();
            for c in [Classification::Confidential, Classification::Restricted] {
                let err = p
                    .enforce_grant_policy(c, &policy_with_one_shot(false))
                    .expect_err("must deny");
                assert!(
                    matches!(err, ApiError::PolicyDenied(ref m) if m.contains(c.as_str())),
                    "expected PolicyDenied mentioning {}, got {:?}",
                    c.as_str(),
                    err,
                );
            }
        }

        #[test]
        fn enforce_grant_accepts_confidential_and_restricted_with_one_shot() {
            let p = ClassificationPolicy::default();
            for c in [Classification::Confidential, Classification::Restricted] {
                assert!(p
                    .enforce_grant_policy(c, &policy_with_one_shot(true))
                    .is_ok());
            }
        }

        /// #44: `mfa_required` protects a grant as well as `one_shot` does,
        /// and setting both is fine.
        #[test]
        fn enforce_grant_accepts_mfa_required_in_place_of_one_shot() {
            let p = ClassificationPolicy::default();
            for c in [
                Classification::Public,
                Classification::Standard,
                Classification::Confidential,
                Classification::Restricted,
            ] {
                for (one_shot, mfa_required) in [(false, true), (true, true)] {
                    let policy = Policy {
                        one_shot,
                        mfa_required,
                        ..Policy::default()
                    };
                    assert!(
                        p.enforce_grant_policy(c, &policy).is_ok(),
                        "{} with one_shot={one_shot} mfa_required={mfa_required}",
                        c.as_str()
                    );
                }
            }
        }

        #[test]
        fn mfa_required_round_trips_and_is_omitted_when_false() {
            let on: Policy = serde_json::from_str(r#"{"mfa_required":true}"#).unwrap();
            assert!(on.mfa_required);
            assert!(serde_json::to_string(&on)
                .unwrap()
                .contains("\"mfa_required\":true"));
            let off: Policy = serde_json::from_str("{}").unwrap();
            assert!(!off.mfa_required);
            assert!(!serde_json::to_string(&off)
                .unwrap()
                .contains("mfa_required"));
        }

        /// Acceptance from issue #43: operator override of `requires_one_shot`
        /// changes enforcement at request time with no code change.
        #[test]
        fn custom_policy_can_tighten_standard_to_require_one_shot() {
            let p = ClassificationPolicy {
                requires_one_shot: [false, true, true, true],
            };
            assert!(p.requires_protected_grant(Classification::Standard));
            let err = p
                .enforce_grant_policy(Classification::Standard, &policy_with_one_shot(false))
                .expect_err("tightened Standard must refuse non-one-shot grant");
            assert!(matches!(err, ApiError::PolicyDenied(_)));
            assert!(p
                .enforce_grant_policy(Classification::Standard, &policy_with_one_shot(true))
                .is_ok());
        }

        #[test]
        fn custom_policy_can_loosen_confidential_to_allow_any_grant() {
            let p = ClassificationPolicy {
                requires_one_shot: [false, false, false, true],
            };
            assert!(p
                .enforce_grant_policy(Classification::Confidential, &policy_with_one_shot(false))
                .is_ok());
            // Restricted unchanged.
            assert!(p
                .enforce_grant_policy(Classification::Restricted, &policy_with_one_shot(false))
                .is_err());
        }

        #[test]
        fn from_json_str_parses_full_table() {
            let json = r#"{"requires_one_shot":[false,true,true,true]}"#;
            let p = ClassificationPolicy::from_json_str(json).expect("valid config");
            assert!(!p.requires_protected_grant(Classification::Public));
            assert!(p.requires_protected_grant(Classification::Standard));
            assert!(p.requires_protected_grant(Classification::Confidential));
            assert!(p.requires_protected_grant(Classification::Restricted));
        }

        #[test]
        fn from_json_str_rejects_malformed_input() {
            // Wrong array length — serde fails before enforcement ever runs.
            assert!(
                ClassificationPolicy::from_json_str(r#"{"requires_one_shot":[true,true]}"#)
                    .is_err()
            );
            // Missing required field.
            assert!(ClassificationPolicy::from_json_str("{}").is_err());
            // Unknown field — typo in config must be a hard error.
            assert!(ClassificationPolicy::from_json_str(
                r#"{"requires_one_shot":[false,false,true,true],"allows_drop":[true,true,true,true]}"#
            )
            .is_err());
            // Not JSON at all.
            assert!(ClassificationPolicy::from_json_str("not json").is_err());
        }

        #[test]
        fn default_round_trips_through_json() {
            let p = ClassificationPolicy::default();
            let json = serde_json::to_string(&p).unwrap();
            let back = ClassificationPolicy::from_json_str(&json).unwrap();
            assert_eq!(p, back);
        }

        #[test]
        fn enforce_api_key_grant_accepts_public_and_standard_regardless_of_scope() {
            for c in [Classification::Public, Classification::Standard] {
                assert!(enforce_api_key_grant_policy(c, false).is_ok());
                assert!(enforce_api_key_grant_policy(c, true).is_ok());
            }
        }

        #[test]
        fn enforce_api_key_grant_confidential_requires_read_only() {
            let err = enforce_api_key_grant_policy(Classification::Confidential, false)
                .expect_err("writable api_key must be refused on confidential");
            assert!(
                matches!(err, ApiError::PolicyDenied(ref m) if m.contains("read_only")),
                "expected PolicyDenied mentioning read_only, got {err:?}",
            );
            assert!(enforce_api_key_grant_policy(Classification::Confidential, true).is_ok());
        }

        #[test]
        fn enforce_api_key_grant_refuses_restricted_always() {
            for read_only in [false, true] {
                let err = enforce_api_key_grant_policy(Classification::Restricted, read_only)
                    .expect_err("restricted must refuse api_key grants regardless of scope");
                assert!(
                    matches!(err, ApiError::PolicyDenied(ref m) if m.contains("restricted")),
                    "expected PolicyDenied mentioning restricted, got {err:?}",
                );
            }
        }

        #[test]
        fn is_downgrade_detects_relaxations() {
            use Classification::*;
            assert!(is_downgrade(Restricted, Confidential));
            assert!(is_downgrade(Restricted, Standard));
            assert!(is_downgrade(Restricted, Public));
            assert!(is_downgrade(Confidential, Standard));
            assert!(is_downgrade(Confidential, Public));
            assert!(is_downgrade(Standard, Public));
        }

        #[test]
        fn is_downgrade_rejects_upgrades_and_noops() {
            use Classification::*;
            for c in [Public, Standard, Confidential, Restricted] {
                assert!(!is_downgrade(c, c), "{c:?} → {c:?} must not be a downgrade");
            }
            assert!(!is_downgrade(Public, Standard));
            assert!(!is_downgrade(Standard, Confidential));
            assert!(!is_downgrade(Confidential, Restricted));
            assert!(!is_downgrade(Public, Restricted));
        }

        #[test]
        fn downgrade_requires_notarization_matches_is_downgrade() {
            use Classification::*;
            for old in [Public, Standard, Confidential, Restricted] {
                for new in [Public, Standard, Confidential, Restricted] {
                    assert_eq!(
                        downgrade_requires_notarization(old, new),
                        is_downgrade(old, new),
                        "{old:?} → {new:?}: predicate must track is_downgrade",
                    );
                }
            }
        }
    }
}
