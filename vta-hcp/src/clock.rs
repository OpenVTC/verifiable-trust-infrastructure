//! Instants as [`SystemTime`], written as this crate wrote them with chrono.
//!
//! Every stored, wire and audited instant keeps its text: a serde field is an
//! RFC 3339 string through `affinidi_time::serde_rfc3339` (`Z`, the fraction
//! digits chrono's serde chose), and a wire instant is whole seconds with `Z`
//! ([`secs`], chrono's `to_rfc3339_opts(SecondsFormat::Secs, true)`).
//! Arithmetic saturates at the instants RFC 3339 can write, so a remote
//! duration or a far instant never panics; a comparison against a saturated
//! instant still reads as later, so expiry stays fail-closed.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// `9999-12-31T23:59:59.999999999Z`: the latest instant RFC 3339 can write.
const LATEST_SECS: u64 = 253_402_300_799;
/// `0000-01-01T00:00:00Z`: the earliest.
const EARLIEST_SECS_BEFORE_EPOCH: u64 = 62_167_219_200;

/// The latest instant RFC 3339 can write.
pub(crate) fn latest() -> SystemTime {
    UNIX_EPOCH + Duration::new(LATEST_SECS, 999_999_999)
}

/// The earliest instant RFC 3339 can write.
pub(crate) fn earliest() -> SystemTime {
    UNIX_EPOCH - Duration::from_secs(EARLIEST_SECS_BEFORE_EPOCH)
}

/// The clock.
#[must_use]
pub fn now() -> SystemTime {
    affinidi_time::now()
}

/// `t + d`, saturating at [`latest`].
#[must_use]
pub fn add(t: SystemTime, d: Duration) -> SystemTime {
    t.checked_add(d).map_or_else(latest, |t| t.min(latest()))
}

/// How long after `earlier` `later` is; zero when it is not after.
#[must_use]
pub fn since(later: SystemTime, earlier: SystemTime) -> Duration {
    later.duration_since(earlier).unwrap_or(Duration::ZERO)
}

/// `t` with its fraction of a second dropped (chrono's `with_nanosecond(0)`:
/// toward the earlier second, before the epoch too).
#[must_use]
pub fn whole_seconds(t: SystemTime) -> SystemTime {
    affinidi_time::from_unix_seconds(affinidi_time::unix_seconds(t)).unwrap_or(t)
}

fn clamp(t: SystemTime) -> SystemTime {
    t.clamp(earliest(), latest())
}

/// RFC 3339 in whole seconds with `Z`, as chrono's
/// `to_rfc3339_opts(SecondsFormat::Secs, true)` wrote it (the fraction
/// truncated). An instant RFC 3339 cannot write is written at the nearest one
/// it can.
#[must_use]
pub fn secs(t: SystemTime) -> String {
    affinidi_time::format_rfc3339_secs(clamp(t)).unwrap_or_default()
}

/// RFC 3339 with `Z` and the fraction digits chrono's serde chose (none, 3,
/// 6 or 9).
#[must_use]
pub fn rfc3339(t: SystemTime) -> String {
    affinidi_time::format_rfc3339(clamp(t)).unwrap_or_default()
}

/// RFC 3339 as chrono's `to_rfc3339()` wrote it: the fraction digits of
/// [`rfc3339`], and `+00:00` for `Z`.
#[must_use]
pub fn rfc3339_offset(t: SystemTime) -> String {
    let text = rfc3339(t);
    match text.strip_suffix('Z') {
        Some(head) => format!("{head}+00:00"),
        None => text,
    }
}

/// An RFC 3339 date-time, any offset, as an instant; `None` when it is not
/// one (chrono's `DateTime::parse_from_rfc3339`).
#[must_use]
pub fn parse(text: &str) -> Option<SystemTime> {
    affinidi_time::parse_rfc3339(text).ok()
}

fn signed_nanos(t: SystemTime) -> i128 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(after) => i128::try_from(after.as_nanos()).unwrap_or(i128::MAX),
        Err(before) => -i128::try_from(before.duration().as_nanos()).unwrap_or(i128::MAX),
    }
}

/// Microseconds since the epoch, floored (chrono's `timestamp_micros()`).
#[must_use]
pub fn unix_micros(t: SystemTime) -> i64 {
    let micros = signed_nanos(t).div_euclid(1_000);
    i64::try_from(micros).unwrap_or(if micros < 0 { i64::MIN } else { i64::MAX })
}

/// Nanoseconds since the epoch, or `None` past what an `i64` holds (chrono's
/// `timestamp_nanos_opt()`).
#[must_use]
pub fn unix_nanos(t: SystemTime) -> Option<i64> {
    i64::try_from(signed_nanos(t)).ok()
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
        assert_eq!(secs(t), "2026-12-13T05:00:00Z");
        assert_eq!(rfc3339(t), "2026-12-13T05:00:00.500Z");
        assert_eq!(rfc3339_offset(t), "2026-12-13T05:00:00.500+00:00");
        assert_eq!(
            rfc3339_offset(at(1_797_138_000, 0)),
            "2026-12-13T05:00:00+00:00"
        );
        assert_eq!(
            secs(latest() + Duration::from_secs(1)),
            "9999-12-31T23:59:59Z"
        );
    }

    #[test]
    fn floors_before_the_epoch_as_chrono_did() {
        let t = at(-2, 500_000_000);
        assert_eq!(whole_seconds(t), at(-2, 0));
        assert_eq!(affinidi_time::unix_seconds(t), -2);
        assert_eq!(unix_micros(t), -1_500_000);
        assert_eq!(unix_nanos(t), Some(-1_500_000_000));
        assert_eq!(whole_seconds(at(5, 999_999_999)), at(5, 0));
    }

    #[test]
    fn arithmetic_saturates_and_never_goes_negative() {
        assert_eq!(add(now(), Duration::MAX), latest());
        assert_eq!(since(at(1, 0), at(2, 0)), Duration::ZERO);
        assert_eq!(since(at(2, 0), at(1, 0)), Duration::from_secs(1));
    }
}
