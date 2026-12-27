//! Short duration parsing for CLI flags like `--admin-expires 7d`, plus
//! user-facing display helpers.
//!
//! Internally we always store and transmit times as **UTC unix-epoch
//! seconds**. Anything shown to the operator is converted to their local
//! timezone for readability.
//!
//! Duration parsing accepts `N[s|m|h|d|w]` — seconds, minutes, hours,
//! days, weeks — or a plain integer which is interpreted as seconds.
//! Whitespace is trimmed.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::time_fmt::{Layout, format_local};

/// Parse a duration string into seconds.
///
/// Recognised suffixes: `s` (seconds), `m` (minutes), `h` (hours),
/// `d` (days), `w` (weeks). An unsuffixed value is seconds.
///
/// Examples: `"30s" → 30`, `"5m" → 300`, `"24h" → 86400`, `"7d" → 604800`,
/// `"2w" → 1209600`, `"3600" → 3600`.
pub fn parse_duration_secs(s: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty duration value".into());
    }
    let (num_str, mult) = match s.as_bytes().last().copied() {
        Some(b's') => (&s[..s.len() - 1], 1u64),
        Some(b'm') => (&s[..s.len() - 1], 60),
        Some(b'h') => (&s[..s.len() - 1], 3600),
        Some(b'd') => (&s[..s.len() - 1], 86_400),
        Some(b'w') => (&s[..s.len() - 1], 604_800),
        Some(c) if c.is_ascii_digit() => (s, 1),
        _ => return Err(format!("invalid duration '{s}' (use N[s|m|h|d|w])").into()),
    };
    let n: u64 = num_str
        .parse()
        .map_err(|_| format!("invalid duration number in '{s}'"))?;
    if n == 0 {
        return Err("duration must be positive".into());
    }
    Ok(n.saturating_mul(mult))
}

/// A clap `value_parser` for a flag measured in seconds (#2589): `N[s|m|h|d|w]`,
/// or a bare integer, which stays seconds — so every existing `--ttl 900`
/// still means what it did, and `--ttl 15m` now works too. `0` is accepted
/// (some flags give it a meaning, e.g. an immediate drain).
///
/// ```
/// # use vta_cli_common::duration::secs_arg;
/// assert_eq!(secs_arg("900"), Ok(900));
/// assert_eq!(secs_arg("15m"), Ok(900));
/// assert_eq!(secs_arg("0"), Ok(0));
/// assert!(secs_arg("15x").is_err());
/// ```
pub fn secs_arg(s: &str) -> Result<u64, String> {
    if s.trim() == "0" {
        return Ok(0);
    }
    parse_duration_secs(s).map_err(|e| e.to_string())
}

/// [`secs_arg`] for a `u32` flag.
pub fn secs_arg_u32(s: &str) -> Result<u32, String> {
    let n = secs_arg(s)?;
    u32::try_from(n).map_err(|_| format!("{s} is too long ({n} seconds)"))
}

/// [`secs_arg`] for an `i64` flag.
pub fn secs_arg_i64(s: &str) -> Result<i64, String> {
    let n = secs_arg(s)?;
    i64::try_from(n).map_err(|_| format!("{s} is too long ({n} seconds)"))
}

/// Parse a duration and return the absolute unix-epoch expiry time
/// (`now + duration`).
pub fn duration_to_expires_at(s: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let secs = parse_duration_secs(s)?;
    let now = now_unix();
    Ok(now.saturating_add(secs))
}

/// Resolve an entry's `--expires` and `--claim-by` durations (with the flag
/// names this command spells them as, `(expires, claim_by, legacy_handoff)`)
/// to absolute unix-epoch `(expires_at, claim_by)`.
///
/// `legacy_handoff` is the deprecated `--handoff` / `--admin-handoff`: the
/// one-time hand-off is withdrawn (VTI-ACL-054 – 058), and what it did — a
/// short bootstrap window ending at `--expires`, then a long-term admin that
/// outlives it — is now a claim deadline (`claimBy`, VTI-CLT-014) at that
/// instant and no expiry, which the rotation keeps. It is read that way, with
/// a warning on stderr.
///
/// A claim deadline must fall before the expiry (VTI-CLT-014); the VTA refuses
/// it otherwise, and so does this, before anything is sent.
pub fn claim_window(
    expires: Option<&str>,
    claim_by: Option<&str>,
    legacy_handoff: bool,
    flags: (&str, &str, &str),
) -> Result<(Option<u64>, Option<u64>), String> {
    let (expires_flag, claim_flag, handoff_flag) = flags;
    let parse = |flag: &str, raw: Option<&str>| -> Result<Option<u64>, String> {
        raw.map(|s| duration_to_expires_at(s).map_err(|e| format!("{flag}: {e}")))
            .transpose()
    };
    let expires_at = parse(expires_flag, expires)?;
    let claim_at = parse(claim_flag, claim_by)?;
    if legacy_handoff {
        if claim_at.is_some() {
            return Err(format!(
                "{handoff_flag} and {claim_flag} cannot be combined"
            ));
        }
        let Some(deadline) = expires_at else {
            return Err(format!("{handoff_flag} requires {expires_flag}"));
        };
        eprintln!(
            "warning: {handoff_flag} is deprecated: the one-time hand-off is withdrawn \
             (VTI-ACL-054 – 058). Read as {claim_flag} {} with no expiry — the subject \
             rotates the entry with acl/swap-key before then. Use {claim_flag}.",
            expires.unwrap_or_default()
        );
        return Ok((None, Some(deadline)));
    }
    if let (Some(c), Some(e)) = (claim_at, expires_at)
        && c >= e
    {
        return Err(format!(
            "{claim_flag} must fall before {expires_flag} (VTI-CLT-014): the claim deadline \
             is the bootstrap window, the expiry the entry's whole life"
        ));
    }
    Ok((expires_at, claim_at))
}

/// Current unix-epoch seconds (UTC, monotonic with the system wall clock).
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Format a unix-epoch seconds value as a readable local-timezone string
/// with an ISO-style offset, suitable for operator-facing output.
///
/// Example: `2026-04-20 15:32:17 +08:00`. A value past the year 9999 shows
/// as the number it is.
pub fn format_local_time(unix_secs: u64) -> String {
    match i64::try_from(unix_secs)
        .ok()
        .and_then(affinidi_time::from_unix_seconds)
        .filter(|t| affinidi_time::format_rfc3339_secs(*t).is_ok())
    {
        Some(instant) => format_local_datetime(instant),
        None => unix_secs.to_string(),
    }
}

/// Format an instant as a readable local-timezone string with an ISO-style
/// offset: the system time zone's offset for that instant
/// (`time_fmt::format_local`).
///
/// Example: `2026-04-20 15:32:17 +08:00`.
pub fn format_local_datetime(instant: SystemTime) -> String {
    format_local(instant, Layout::Full)
}

/// Format a relative-time string showing how long until `unix_secs` from
/// `now_unix()`. Handles both future (`in 1h 0m`) and past (`expired 5m
/// ago`) cases. Picks the largest sensible unit pair and rounds toward
/// the nearest integer in each.
///
/// Uses full seconds internally so small intervals (a few minutes or
/// less) don't collapse to "0h" via truncating integer division.
pub fn format_remaining(unix_secs: u64) -> String {
    let now = now_unix();
    let (secs, expired) = if unix_secs >= now {
        (unix_secs - now, false)
    } else {
        (now - unix_secs, true)
    };

    let pretty = humanize_duration(secs);
    if expired {
        format!("expired {pretty} ago")
    } else {
        format!("in {pretty}")
    }
}

/// Format a duration in seconds as a compact two-part human string:
/// "1h 30m", "5d 12h", "45s", "0s". Picks the largest unit that fits
/// and adds one smaller unit when it helps readability.
pub fn humanize_duration(secs: u64) -> String {
    const MIN: u64 = 60;
    const HOUR: u64 = 60 * MIN;
    const DAY: u64 = 24 * HOUR;
    const WEEK: u64 = 7 * DAY;

    if secs >= WEEK {
        let weeks = secs / WEEK;
        let days = (secs % WEEK) / DAY;
        if days == 0 {
            format!("{weeks}w")
        } else {
            format!("{weeks}w {days}d")
        }
    } else if secs >= DAY {
        let days = secs / DAY;
        let hours = (secs % DAY) / HOUR;
        if hours == 0 {
            format!("{days}d")
        } else {
            format!("{days}d {hours}h")
        }
    } else if secs >= HOUR {
        let hours = secs / HOUR;
        let mins = (secs % HOUR) / MIN;
        if mins == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h {mins}m")
        }
    } else if secs >= MIN {
        let mins = secs / MIN;
        let s = secs % MIN;
        if s == 0 {
            format!("{mins}m")
        } else {
            format!("{mins}m {s}s")
        }
    } else {
        format!("{secs}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FLAGS: (&str, &str, &str) = ("--expires", "--claim-by", "--handoff");

    /// VTI-CLT-014: `--claim-by` beside an optional `--expires`, and the
    /// deadline must fall before the expiry.
    #[test]
    fn vti_clt_014_claim_window_resolves_claim_by_beside_expires() {
        let now = now_unix();
        let (e, c) = claim_window(None, Some("1h"), false, FLAGS).unwrap();
        assert_eq!(e, None);
        assert!(c.unwrap() >= now + 3600 && c.unwrap() <= now + 3605);
        let (e, c) = claim_window(Some("7d"), Some("1h"), false, FLAGS).unwrap();
        assert!(c.unwrap() < e.unwrap());
        let err = claim_window(Some("1h"), Some("2h"), false, FLAGS).unwrap_err();
        assert!(err.contains("VTI-CLT-014"), "{err}");
        assert_eq!(
            claim_window(None, None, false, FLAGS).unwrap(),
            (None, None)
        );
    }

    /// The deprecated `--handoff` reads as `--claim-by <--expires>` with no
    /// expiry, and still needs `--expires`.
    #[test]
    fn the_deprecated_handoff_reads_as_a_claim_deadline() {
        let (e, c) = claim_window(Some("1h"), None, true, FLAGS).unwrap();
        assert_eq!(e, None);
        assert!(c.is_some());
        assert!(claim_window(None, None, true, FLAGS).is_err());
        assert!(claim_window(Some("1h"), Some("1h"), true, FLAGS).is_err());
    }

    #[test]
    fn parses_each_unit() {
        assert_eq!(parse_duration_secs("30s").unwrap(), 30);
        assert_eq!(parse_duration_secs("5m").unwrap(), 300);
        assert_eq!(parse_duration_secs("2h").unwrap(), 7200);
        assert_eq!(parse_duration_secs("7d").unwrap(), 604_800);
        assert_eq!(parse_duration_secs("2w").unwrap(), 1_209_600);
        assert_eq!(parse_duration_secs("3600").unwrap(), 3600);
        assert_eq!(parse_duration_secs("  24h  ").unwrap(), 86_400);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_duration_secs("").is_err());
        assert!(parse_duration_secs("abc").is_err());
        assert!(parse_duration_secs("7x").is_err());
        assert!(parse_duration_secs("0h").is_err());
    }

    #[test]
    fn expiry_is_in_the_future() {
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let expiry = duration_to_expires_at("60s").unwrap();
        assert!(expiry >= before + 60);
        assert!(expiry <= before + 65);
    }

    #[test]
    fn humanize_picks_the_right_unit_pair() {
        assert_eq!(humanize_duration(0), "0s");
        assert_eq!(humanize_duration(45), "45s");
        assert_eq!(humanize_duration(60), "1m");
        assert_eq!(humanize_duration(125), "2m 5s");
        assert_eq!(humanize_duration(3600), "1h");
        assert_eq!(humanize_duration(3660), "1h 1m");
        assert_eq!(humanize_duration(86400), "1d");
        assert_eq!(humanize_duration(90000), "1d 1h");
        assert_eq!(humanize_duration(604_800), "1w");
        assert_eq!(humanize_duration(691_200), "1w 1d");
    }

    #[test]
    fn format_remaining_handles_future_and_past() {
        let now = now_unix();
        assert!(format_remaining(now + 3600).starts_with("in "));
        assert!(format_remaining(now - 3600).starts_with("expired "));
        assert!(format_remaining(now - 3600).ends_with("ago"));
    }

    #[test]
    fn format_local_time_is_nonempty() {
        let s = format_local_time(1776600737);
        assert!(s.len() > 10, "unexpectedly short: {s}");
        // Should contain a colon from HH:MM:SS
        assert!(s.contains(':'));
    }

    /// The layout is chrono's `%Y-%m-%d %H:%M:%S %:z`, to whole seconds (in
    /// UTC: unit tests see UTC as the local zone).
    #[test]
    fn format_local_time_writes_chronos_layout() {
        assert_eq!(
            format_local_time(1_776_670_337),
            "2026-04-20 07:32:17 +00:00"
        );
        assert_eq!(
            format_local_datetime(
                UNIX_EPOCH + std::time::Duration::new(1_776_670_337, 999_999_999)
            ),
            "2026-04-20 07:32:17 +00:00"
        );
        // Past what chrono held (and what RFC 3339 writes): the number itself.
        assert_eq!(format_local_time(u64::MAX), u64::MAX.to_string());
    }
}
