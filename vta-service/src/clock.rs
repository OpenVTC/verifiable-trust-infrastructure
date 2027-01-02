//! Instants as [`SystemTime`] and spans as [`Duration`], written as this crate
//! wrote them with chrono.
//!
//! The text forms come from [`vta_sdk::tt_time`], the workspace's one home for
//! them; this module adds what the service's own arithmetic needs on top:
//!
//! - Arithmetic saturates at the instants RFC 3339 can write (years
//!   0000–9999), so a remote span or a far instant never panics and never
//!   wraps. A comparison against a saturated instant still reads as later, so
//!   an expiry stays fail-closed.
//! - A span between two instants is never negative: [`since`] is zero when the
//!   first is not after the second, and [`secs_between`] is signed for the
//!   places that compared chrono's signed `num_seconds()`.
//! - The writers here never fail: an instant RFC 3339 cannot write (which no
//!   clock here reaches) is written at the nearest one it can.
//!
//! Stored and wire fields use `#[serde(with = "affinidi_time::serde_rfc3339")]`
//! (`serde_rfc3339_option` with `default` for an optional one): it writes and
//! reads exactly what chrono's serde did for a `DateTime<Utc>`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// `9999-12-31T23:59:59Z`: the latest whole second RFC 3339 can write.
const LATEST_SECS: u64 = 253_402_300_799;
/// `0000-01-01T00:00:00Z`, as seconds before the epoch.
const EARLIEST_SECS_BEFORE_EPOCH: u64 = 62_167_219_200;

/// The latest instant RFC 3339 can write.
pub(crate) fn latest() -> SystemTime {
    UNIX_EPOCH + Duration::new(LATEST_SECS, 999_999_999)
}

/// The earliest instant RFC 3339 can write.
pub(crate) fn earliest() -> SystemTime {
    UNIX_EPOCH - Duration::from_secs(EARLIEST_SECS_BEFORE_EPOCH)
}

fn clamp(t: SystemTime) -> SystemTime {
    t.clamp(earliest(), latest())
}

/// The clock.
pub(crate) fn now() -> SystemTime {
    affinidi_time::now()
}

/// Seconds since the epoch, negative before it, a fraction dropped toward the
/// earlier second (chrono's `timestamp()`).
pub(crate) fn unix_secs(t: SystemTime) -> i64 {
    affinidi_time::unix_seconds(t)
}

/// The clock as [`unix_secs`] (chrono's `Utc::now().timestamp()`).
pub(crate) fn now_secs() -> i64 {
    unix_secs(now())
}

/// The instant `secs` after the epoch (before it when negative), or `None`
/// outside the years RFC 3339 can write (chrono's `DateTime::from_timestamp`,
/// whose own range was wider but which no record here reaches).
pub(crate) fn from_unix_secs(secs: i64) -> Option<SystemTime> {
    let t = affinidi_time::from_unix_seconds(secs)?;
    (t >= earliest() && t <= latest()).then_some(t)
}

/// Milliseconds since the epoch, floored (chrono's `timestamp_millis()`).
#[cfg_attr(not(any(feature = "didcomm", feature = "tsp")), allow(dead_code))]
pub(crate) fn unix_millis(t: SystemTime) -> i64 {
    let nanos: i128 = match t.duration_since(UNIX_EPOCH) {
        Ok(after) => i128::try_from(after.as_nanos()).unwrap_or(i128::MAX),
        Err(before) => -i128::try_from(before.duration().as_nanos()).unwrap_or(i128::MAX),
    };
    let millis = nanos.div_euclid(1_000_000);
    i64::try_from(millis).unwrap_or(if millis < 0 { i64::MIN } else { i64::MAX })
}

/// `t + d`, saturating at [`latest`].
pub(crate) fn add(t: SystemTime, d: Duration) -> SystemTime {
    t.checked_add(d).map_or_else(latest, |t| t.min(latest()))
}

/// `t - d`, saturating at [`earliest`].
pub(crate) fn sub(t: SystemTime, d: Duration) -> SystemTime {
    t.checked_sub(d)
        .map_or_else(earliest, |t| t.max(earliest()))
}

/// `t` moved by a signed count of seconds, saturating either way (chrono's
/// `t + Duration::seconds(secs)`, for a count that may be negative or come
/// from a request or a stored record).
pub(crate) fn add_secs(t: SystemTime, secs: i64) -> SystemTime {
    let d = Duration::from_secs(secs.unsigned_abs());
    if secs >= 0 { add(t, d) } else { sub(t, d) }
}

/// How long after `earlier` `later` is; zero when it is not after.
pub(crate) fn since(later: SystemTime, earlier: SystemTime) -> Duration {
    later.duration_since(earlier).unwrap_or(Duration::ZERO)
}

/// Whole seconds from `earlier` to `later`, negative when `later` is before,
/// truncated toward zero (chrono's `(later - earlier).num_seconds()`).
pub(crate) fn secs_between(later: SystemTime, earlier: SystemTime) -> i64 {
    match later.duration_since(earlier) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

#[cfg(test)]
/// A signed count of seconds as a span: `None` when negative (chrono's
/// `Duration::to_std` refusing a negative one).
pub(crate) fn secs(secs: i64) -> Option<Duration> {
    u64::try_from(secs).ok().map(Duration::from_secs)
}

/// Epoch seconds as RFC 3339 in whole seconds with `Z` (chrono's
/// `DateTime::from_timestamp(secs, 0).unwrap_or_default()` written with
/// `to_rfc3339_opts(Secs, true)`): a count RFC 3339 cannot write is the epoch.
#[cfg_attr(not(feature = "webvh"), allow(dead_code))]
pub(crate) fn unix_rfc3339_secs(secs: i64) -> String {
    rfc3339_secs(from_unix_secs(secs).unwrap_or(UNIX_EPOCH))
}

/// RFC 3339 with `Z` and the fraction digits chrono's serde chose (none, 3, 6
/// or 9).
pub(crate) fn rfc3339(t: SystemTime) -> String {
    affinidi_time::format_rfc3339(clamp(t)).unwrap_or_default()
}

/// RFC 3339 in whole seconds with `Z`, the fraction truncated (chrono's
/// `to_rfc3339_opts(SecondsFormat::Secs, true)`).
pub(crate) fn rfc3339_secs(t: SystemTime) -> String {
    vta_sdk::tt_time::rfc3339_secs(clamp(t)).unwrap_or_default()
}

/// RFC 3339 as chrono's `to_rfc3339()` wrote it: the fraction digits of
/// [`rfc3339`], and `+00:00` for `Z`.
pub(crate) fn rfc3339_offset(t: SystemTime) -> String {
    vta_sdk::tt_time::rfc3339_offset(clamp(t)).unwrap_or_default()
}

/// `t` as chrono's `Display` for a `DateTime<Utc>` wrote it, for messages and
/// logs: `2026-12-13 05:00:00.500 UTC`, the fraction digits of [`rfc3339`].
pub(crate) fn display(t: SystemTime) -> String {
    let text = rfc3339(t);
    let text = text.strip_suffix('Z').unwrap_or(&text);
    format!("{} UTC", text.replacen('T', " ", 1))
}

/// An RFC 3339 date-time at any offset, as the instant it names; `None` when
/// it is not one (chrono's `DateTime::parse_from_rfc3339`).
pub(crate) fn parse(text: &str) -> Option<SystemTime> {
    affinidi_time::parse_rfc3339(text).ok()
}

/// [`now_secs`], zero before the epoch (`u64::try_from(..timestamp())
/// .unwrap_or(0)`).
pub(crate) fn now_secs_u64() -> u64 {
    u64::try_from(now_secs()).unwrap_or(0)
}

/// `n` whole days, saturating.
pub(crate) const fn days(n: u64) -> Duration {
    Duration::from_secs(n.saturating_mul(86_400))
}

/// When a refused caller may retry: `now + wait`, or an hour from `now` when
/// that is past what RFC 3339 can write. The hour is the fallback the Trust
/// Task handlers took when chrono could not represent the wait, kept so a huge
/// `wait` (one a provider or remote party chose) never reads as "do not
/// retry".
#[cfg(any(feature = "hcp", test))]
pub(crate) fn retry_at(now: SystemTime, wait: Duration) -> SystemTime {
    now.checked_add(wait)
        .filter(|t| *t <= latest())
        .unwrap_or_else(|| add(now, RETRY_FALLBACK))
}

/// What [`retry_at`] answers for a wait it cannot represent.
#[cfg(any(feature = "hcp", test))]
const RETRY_FALLBACK: Duration = Duration::from_hours(1);

/// An optional instant as chrono's `Debug` wrote an `Option<DateTime<Utc>>`
/// (`Some(2026-12-13T05:00:00Z)`, the digits of [`rfc3339`], or `None`): the
/// form cursor bindings made with `{:?}` were keyed by, so a cursor issued
/// before still reads.
pub(crate) fn debug_opt(t: Option<SystemTime>) -> String {
    match t {
        Some(t) => format!("Some({})", rfc3339(t)),
        None => "None".to_string(),
    }
}

/// Now, `days` whole days ahead (behind when negative). Tests only.
#[cfg(test)]
pub(crate) fn in_days(days: i64) -> SystemTime {
    let span = self::days(days.unsigned_abs());
    if days >= 0 {
        add(now(), span)
    } else {
        sub(now(), span)
    }
}

/// `t` in UTC laid out by a strftime subset (`%Y %m %d %H %M %S`, anything
/// else literal), as chrono's `format` wrote it. Tests only.
#[cfg(test)]
pub(crate) fn utc_layout(t: SystemTime, layout: &str) -> String {
    // `YYYY-MM-DDTHH:MM:SSZ`
    let text = rfc3339_secs(t);
    let mut out = String::new();
    let mut chars = layout.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let range = match chars.next() {
            Some('Y') => 0..4,
            Some('m') => 5..7,
            Some('d') => 8..10,
            Some('H') => 11..13,
            Some('M') => 14..16,
            Some('S') => 17..19,
            other => panic!("utc_layout does not know %{other:?}"),
        };
        out.push_str(&text[range]);
    }
    out
}

/// For the fixture tests of stored and wire records: `template` (compact JSON, in field
/// order, with `{T}` where an instant goes) read and written again byte for byte, with every
/// instant as chrono's serde wrote it — no fraction, and 3, 6 and 9 digits.
#[cfg(test)]
pub(crate) fn assert_chrono_forms_round_trip<T>(template: &str)
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    for at in [
        "2026-12-05T10:00:00Z",
        "2026-12-05T10:00:00.120Z",
        "2026-12-05T10:00:00.123456Z",
        "2026-12-05T10:00:00.123456789Z",
    ] {
        let json = template.replace("{T}", at);
        let v: T = serde_json::from_str(&json).unwrap_or_else(|e| panic!("{json}: {e}"));
        assert_eq!(serde_json::to_string(&v).unwrap(), json);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: i64, nanos: u32) -> SystemTime {
        affinidi_time::from_unix_seconds(secs).unwrap() + Duration::from_nanos(u64::from(nanos))
    }

    #[test]
    fn writes_as_chrono_did() {
        let t = at(1_797_138_000, 500_000_000);
        assert_eq!(rfc3339_secs(t), "2026-12-13T05:00:00Z");
        assert_eq!(rfc3339(t), "2026-12-13T05:00:00.500Z");
        assert_eq!(rfc3339_offset(t), "2026-12-13T05:00:00.500+00:00");
        assert_eq!(
            rfc3339_offset(at(1_797_138_000, 0)),
            "2026-12-13T05:00:00+00:00"
        );
        assert_eq!(
            rfc3339(at(1_797_138_000, 1_000)),
            "2026-12-13T05:00:00.000001Z"
        );
        assert_eq!(
            rfc3339(at(1_797_138_000, 1)),
            "2026-12-13T05:00:00.000000001Z"
        );
        assert_eq!(
            rfc3339_secs(add(latest(), Duration::MAX)),
            "9999-12-31T23:59:59Z"
        );
        assert_eq!(display(t), "2026-12-13 05:00:00.500 UTC");
        assert_eq!(display(at(1_797_138_000, 0)), "2026-12-13 05:00:00 UTC");
        assert_eq!(parse("2026-12-13T07:00:00.5+02:00"), Some(t));
        assert_eq!(parse("2026-12-13"), None);
    }

    #[test]
    fn reads_seconds_as_chrono_did() {
        let t = at(-2, 500_000_000);
        assert_eq!(unix_secs(t), -2 - 1 + 1); // floor(-1.5) = -2
        assert_eq!(unix_millis(t), -1_500);
        assert_eq!(unix_millis(at(5, 999_999_999)), 5_999);
        assert_eq!(from_unix_secs(1_797_138_000), Some(at(1_797_138_000, 0)));
        assert_eq!(from_unix_secs(i64::MAX), None);
        assert_eq!(from_unix_secs(i64::MIN), None);
        assert_eq!(unix_rfc3339_secs(1_797_138_000), "2026-12-13T05:00:00Z");
        assert_eq!(unix_rfc3339_secs(i64::MAX), "1970-01-01T00:00:00Z");
        assert!(now_secs() > 1_700_000_000);
    }

    #[test]
    fn arithmetic_saturates_and_never_goes_negative() {
        assert_eq!(add(now(), Duration::MAX), latest());
        assert_eq!(sub(now(), Duration::MAX), earliest());
        assert_eq!(add_secs(at(10, 0), -4), at(6, 0));
        assert_eq!(add_secs(at(10, 0), i64::MAX), latest());
        assert_eq!(add_secs(at(10, 0), i64::MIN), earliest());
        assert_eq!(since(at(1, 0), at(2, 0)), Duration::ZERO);
        assert_eq!(since(at(2, 0), at(1, 0)), Duration::from_secs(1));
        assert_eq!(secs_between(at(1, 0), at(3, 500_000_000)), -2);
        assert_eq!(secs_between(at(3, 500_000_000), at(1, 0)), 2);
        assert_eq!(secs(-1), None);
        assert_eq!(secs(5), Some(Duration::from_secs(5)));
    }

    #[test]
    fn writes_the_forms_the_trust_task_handlers_wrote() {
        let t = at(1_797_138_000, 500_000_000);
        assert_eq!(rfc3339_secs(t), "2026-12-13T05:00:00Z");
        assert_eq!(rfc3339(t), "2026-12-13T05:00:00.500Z");
        assert_eq!(rfc3339_offset(t), "2026-12-13T05:00:00.500+00:00");
        assert_eq!(
            rfc3339_secs(latest() + Duration::from_secs(1)),
            "9999-12-31T23:59:59Z"
        );
        assert_eq!(days(u64::MAX), Duration::from_secs(u64::MAX));
        assert_eq!(days(2), Duration::from_secs(172_800));
        assert!(now_secs_u64() > 1_700_000_000);
    }

    #[test]
    fn a_retry_after_too_large_to_represent_is_an_hour_from_now() {
        let now = at(1_797_138_000, 0);
        let hour = Duration::from_hours(1);
        assert_eq!(
            retry_at(now, Duration::from_secs(30)),
            now + Duration::from_secs(30)
        );
        assert_eq!(retry_at(now, Duration::MAX), now + hour);
        assert_eq!(retry_at(now, Duration::from_secs(u64::MAX)), now + hour);
        // Past year 9999, though `SystemTime` could hold it.
        assert_eq!(retry_at(now, days(3_000_000)), now + hour);
        assert_eq!(
            retry_at(latest() - Duration::from_secs(5), Duration::from_secs(10)),
            latest()
        );
    }

    #[test]
    fn writes_the_debug_form_chrono_wrote() {
        assert_eq!(
            debug_opt(Some(at(1_797_138_000, 250_000_000))),
            "Some(2026-12-13T05:00:00.250Z)"
        );
        assert_eq!(debug_opt(None), "None");
        assert_eq!(
            display(at(1_797_138_000, 250_000_000)),
            "2026-12-13 05:00:00.250 UTC"
        );
        assert_eq!(
            utc_layout(at(1_797_138_000, 0), "%Y%m%d|%Y-%m-%dT%H:%M:%S|%H:%M"),
            "20261213|2026-12-13T05:00:00|05:00"
        );
    }
}
