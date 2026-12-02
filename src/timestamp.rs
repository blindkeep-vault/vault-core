//! UTC timestamps, written exactly as `chrono` wrote them (#376).
//!
//! BlindKeep moved from `chrono`, which is unmaintained (RUSTSEC-2026-0543),
//! to `time`. Clients, stored records and the vault-cli database hold
//! timestamp strings in chrono's formats, and some compare them as text, so
//! the formats here reproduce chrono's byte for byte:
//!
//! - [`to_rfc3339`] matches `DateTime<Utc>::to_rfc3339()`:
//!   `2024-01-02T03:04:05.123+00:00`.
//! - [`serde`] and [`serde_opt`] match chrono's `Serialize` for
//!   `DateTime<Utc>`: `2024-01-02T03:04:05.123Z`.
//!
//! Both write no fraction for whole seconds and otherwise the fewest of 3, 6
//! or 9 digits that hold the value exactly.
//!
//! `time` is used without its `serde` feature, so an [`OffsetDateTime`] that
//! reaches serde without `#[serde(with = "vault_core::timestamp::serde")]`
//! fails to compile instead of changing format.

use std::fmt::Write;

use time::{format_description::well_known::Rfc3339, UtcOffset};
pub use time::{Duration, OffsetDateTime};

/// The current time in UTC.
pub fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// Milliseconds since the Unix epoch, rounded toward negative infinity like
/// chrono's `timestamp_millis()`.
pub fn millis(t: OffsetDateTime) -> i64 {
    t.unix_timestamp_nanos().div_euclid(1_000_000) as i64
}

/// The UTC time `ms` milliseconds after the Unix epoch, or `None` when it's
/// out of range.
pub fn from_millis(ms: i64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp_nanos(ms as i128 * 1_000_000).ok()
}

/// The UTC time `secs` seconds after the Unix epoch, or `None` when it's out
/// of range.
pub fn from_secs(secs: i64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(secs).ok()
}

fn write_utc(t: OffsetDateTime, zone: &str) -> String {
    let t = t.to_offset(UtcOffset::UTC);
    let mut s = String::with_capacity(35);
    let year = t.year();
    if (0..=9999).contains(&year) {
        let _ = write!(s, "{year:04}");
    } else {
        let _ = write!(s, "{year:+05}");
    }
    let _ = write!(
        s,
        "-{:02}-{:02}T{:02}:{:02}:{:02}",
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    );
    let nanos = t.nanosecond();
    if nanos == 0 {
        // Whole seconds: no fraction.
    } else if nanos.is_multiple_of(1_000_000) {
        let _ = write!(s, ".{:03}", nanos / 1_000_000);
    } else if nanos.is_multiple_of(1_000) {
        let _ = write!(s, ".{:06}", nanos / 1_000);
    } else {
        let _ = write!(s, ".{nanos:09}");
    }
    s.push_str(zone);
    s
}

/// `2024-01-02T03:04:05.123+00:00`, as chrono's `to_rfc3339()` wrote it.
pub fn to_rfc3339(t: OffsetDateTime) -> String {
    write_utc(t, "+00:00")
}

/// `2024-01-02T03:04:05.123Z`, as chrono's `Serialize` wrote it.
pub fn to_json(t: OffsetDateTime) -> String {
    write_utc(t, "Z")
}

/// [`to_json`] for an optional time; `None` becomes JSON `null`.
pub fn to_json_opt(t: Option<OffsetDateTime>) -> Option<String> {
    t.map(to_json)
}

/// Parse an RFC 3339 timestamp into UTC. Like chrono, it also accepts a space
/// or a lowercase `t` between the date and the time, and a lowercase `z`.
pub fn parse_rfc3339(s: &str) -> Result<OffsetDateTime, time::error::Parse> {
    let mut owned;
    let mut input = s;
    if s.len() > 10 && matches!(s.as_bytes()[10], b' ' | b't') || s.ends_with('z') {
        owned = s.to_owned();
        if owned.len() > 10 && matches!(owned.as_bytes()[10], b' ' | b't') {
            owned.replace_range(10..11, "T");
        }
        if owned.ends_with('z') {
            owned.pop();
            owned.push('Z');
        }
        input = &owned;
    }
    Ok(OffsetDateTime::parse(input, &Rfc3339)?.to_offset(UtcOffset::UTC))
}

/// `#[serde(with = "vault_core::timestamp::serde")]` for an
/// [`OffsetDateTime`] field, in chrono's JSON format.
pub mod serde {
    use ::serde::{de::Error, Deserialize, Deserializer, Serializer};
    use time::OffsetDateTime;

    pub fn serialize<S: Serializer>(t: &OffsetDateTime, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::to_json(*t))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<OffsetDateTime, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        super::parse_rfc3339(&s).map_err(D::Error::custom)
    }
}

/// `#[serde(default, with = "vault_core::timestamp::serde_opt")]` for an
/// `Option<OffsetDateTime>` field.
pub mod serde_opt {
    use ::serde::{de::Error, Deserialize, Deserializer, Serializer};
    use time::OffsetDateTime;

    pub fn serialize<S: Serializer>(t: &Option<OffsetDateTime>, s: S) -> Result<S::Ok, S::Error> {
        match t {
            Some(t) => s.serialize_str(&super::to_json(*t)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<OffsetDateTime>, D::Error> {
        match <Option<std::borrow::Cow<'de, str>>>::deserialize(d)? {
            Some(s) => super::parse_rfc3339(&s).map(Some).map_err(D::Error::custom),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(nanos: i128) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp_nanos(nanos).unwrap()
    }

    const BASE: i128 = 1_704_164_645_000_000_000; // 2024-01-02T03:04:05Z

    #[test]
    fn fractions_use_the_fewest_of_three_six_or_nine_digits() {
        let cases = [
            (0, "2024-01-02T03:04:05"),
            (120_000_000, "2024-01-02T03:04:05.120"),
            (123_400_000, "2024-01-02T03:04:05.123400"),
            (123_456_000, "2024-01-02T03:04:05.123456"),
            (123_456_700, "2024-01-02T03:04:05.123456700"),
            (1, "2024-01-02T03:04:05.000000001"),
        ];
        for (nanos, want) in cases {
            assert_eq!(to_rfc3339(at(BASE + nanos)), format!("{want}+00:00"));
            assert_eq!(to_json(at(BASE + nanos)), format!("{want}Z"));
        }
    }

    #[test]
    fn other_offsets_are_written_in_utc() {
        let t = parse_rfc3339("2024-01-02T05:04:05+02:00").unwrap();
        assert_eq!(to_rfc3339(t), "2024-01-02T03:04:05+00:00");
    }

    #[test]
    fn parsing_accepts_what_chrono_accepted() {
        for s in [
            "2024-01-02T03:04:05Z",
            "2024-01-02T03:04:05+00:00",
            "2024-01-02t03:04:05z",
            "2024-01-02 03:04:05Z",
            "2024-01-02T04:04:05+01:00",
        ] {
            assert_eq!(parse_rfc3339(s).unwrap(), at(BASE), "{s}");
        }
        assert!(parse_rfc3339("2024-01-02").is_err());
    }

    #[test]
    fn millis_round_down_like_chrono() {
        assert_eq!(millis(at(BASE + 1_999_999)), 1_704_164_645_001);
        assert_eq!(millis(at(-1)), -1);
        assert_eq!(from_millis(1_704_164_645_001), Some(at(BASE + 1_000_000)));
    }

    #[derive(::serde::Serialize, ::serde::Deserialize, PartialEq, Debug)]
    struct Row {
        #[serde(with = "super::serde")]
        at: OffsetDateTime,
        #[serde(default, with = "super::serde_opt")]
        until: Option<OffsetDateTime>,
    }

    #[test]
    fn serde_round_trips() {
        let row = Row {
            at: at(BASE + 5_000_000),
            until: None,
        };
        let json = serde_json::to_string(&row).unwrap();
        assert_eq!(json, r#"{"at":"2024-01-02T03:04:05.005Z","until":null}"#);
        assert_eq!(serde_json::from_str::<Row>(&json).unwrap(), row);
        let missing: Row = serde_json::from_str(r#"{"at":"2024-01-02T03:04:05Z"}"#).unwrap();
        assert_eq!(missing.until, None);
    }
}
