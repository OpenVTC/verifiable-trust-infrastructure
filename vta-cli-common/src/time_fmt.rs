//! Instants as the CLIs show them, and as an operator types them.
//!
//! Instants are [`SystemTime`] and spans [`std::time::Duration`]; the RFC 3339
//! forms written to the wire come from `vta_sdk::tt_time`. This module holds
//! what only the CLIs need: the operator's local-time layouts, and the relaxed
//! RFC 3339 a flag such as `--from` or `--until` accepts.
//!
//! # Local time
//!
//! The `time` crate refuses to read the local UTC offset once a process has a
//! second thread (the C library call is not thread-safe), so a CLI's `main`
//! calls [`init_local_offset`] before it starts its async runtime. A process
//! that never does shows UTC (`+00:00`), which is also what a test sees.
//!
//! The offset is the one in force when the process started. An instant on the
//! other side of a daylight-saving change is shown at that offset, not at its
//! own: the `+hh:mm` the full form prints still names the instant exactly.

use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use time::{
    OffsetDateTime, UtcOffset, format_description::BorrowedFormatItem, macros::format_description,
};

static LOCAL_OFFSET: OnceLock<UtcOffset> = OnceLock::new();

/// Read the local UTC offset while the process has one thread: call it first
/// thing in `main`, before the tokio runtime exists. Without it every local
/// display is in UTC.
pub fn init_local_offset() {
    if let Ok(offset) = UtcOffset::current_local_offset() {
        let _ = LOCAL_OFFSET.set(offset);
    }
}

/// The offset [`init_local_offset`] read, or UTC.
pub fn local_offset() -> UtcOffset {
    LOCAL_OFFSET.get().copied().unwrap_or(UtcOffset::UTC)
}

/// A layout for an instant shown to the operator. Each names the strftime
/// pattern the CLIs printed before, which it reproduces exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// `%Y-%m-%d %H:%M:%S %:z`: `2026-04-20 15:32:17 +08:00`.
    Full,
    /// `%Y-%m-%d %H:%M`: `2026-04-20 15:32`.
    Minute,
    /// `%Y-%m-%d`: `2026-04-20`.
    Date,
    /// `%H:%M`: `15:32`.
    Clock,
    /// `%Y%m%d-%H%M%S`: `20260420-153217`, for a file name.
    Compact,
}

const FULL: &[BorrowedFormatItem<'_>] = format_description!(
    "[year]-[month]-[day] [hour]:[minute]:[second] [offset_hour sign:mandatory]:[offset_minute]"
);
const MINUTE: &[BorrowedFormatItem<'_>] =
    format_description!("[year]-[month]-[day] [hour]:[minute]");
const DATE: &[BorrowedFormatItem<'_>] = format_description!("[year]-[month]-[day]");
const CLOCK: &[BorrowedFormatItem<'_>] = format_description!("[hour]:[minute]");
const COMPACT: &[BorrowedFormatItem<'_>] =
    format_description!("[year][month][day]-[hour][minute][second]");

/// `instant` at `offset` in `layout`. An instant outside the years
/// 0000–9999 (a server's nonsense, never this clock's) shows its `Debug` form
/// rather than failing or panicking.
pub fn format_at(instant: SystemTime, offset: UtcOffset, layout: Layout) -> String {
    let items = match layout {
        Layout::Full => FULL,
        Layout::Minute => MINUTE,
        Layout::Date => DATE,
        Layout::Clock => CLOCK,
        Layout::Compact => COMPACT,
    };
    offset_date_time(instant)
        .and_then(|t| t.checked_to_offset(offset))
        .filter(|t| (0..=9999).contains(&t.year()))
        .and_then(|t| t.format(items).ok())
        .unwrap_or_else(|| format!("{instant:?}"))
}

/// `instant` in the operator's local time ([`local_offset`]), in `layout`:
/// what chrono's `with_timezone(&Local).format(..)` printed.
pub fn format_local(instant: SystemTime, layout: Layout) -> String {
    format_at(instant, local_offset(), layout)
}

/// `instant` in UTC, in `layout`: what chrono's `DateTime<Utc>::format(..)`
/// printed.
pub fn format_utc(instant: SystemTime, layout: Layout) -> String {
    format_at(instant, UtcOffset::UTC, layout)
}

/// `instant` as chrono's `DateTime<Utc>::to_rfc3339()` printed it
/// (`2026-04-20T07:32:17.250+00:00`: `+00:00`, as many fractional digits as it
/// needs), for a line the operator reads. An instant RFC 3339 cannot write
/// shows its `Debug` form.
pub fn display_rfc3339_offset(instant: SystemTime) -> String {
    vta_sdk::tt_time::rfc3339_offset(instant).unwrap_or_else(|_| format!("{instant:?}"))
}

/// `instant` as chrono's `to_rfc3339_opts(SecondsFormat::Secs, true)` printed
/// it (`2026-04-20T07:32:17Z`), for a line the operator reads. An instant
/// RFC 3339 cannot write shows its `Debug` form.
pub fn display_rfc3339_secs(instant: SystemTime) -> String {
    vta_sdk::tt_time::rfc3339_secs(instant).unwrap_or_else(|_| format!("{instant:?}"))
}

/// `instant` as chrono's `Display` for a `DateTime<Utc>` printed it:
/// `2026-04-20 07:32:17.250 UTC`, with as many fractional digits as the
/// instant needs (none, 3, 6 or 9). An instant RFC 3339 cannot write shows its
/// `Debug` form.
pub fn display_utc_chrono(instant: SystemTime) -> String {
    match affinidi_time::format_rfc3339(instant) {
        // `YYYY-MM-DDTHH:MM:SS[.f]Z`
        Ok(text) => format!("{} {} UTC", &text[..10], &text[11..text.len() - 1]),
        Err(_) => format!("{instant:?}"),
    }
}

/// `instant` as a UTC date-time, or `None` outside what the `time` crate holds
/// (its `From<SystemTime>` panics there).
fn offset_date_time(instant: SystemTime) -> Option<OffsetDateTime> {
    let nanos: i128 = match instant.duration_since(UNIX_EPOCH) {
        Ok(after) => i128::try_from(after.as_nanos()).ok()?,
        Err(before) => -i128::try_from(before.duration().as_nanos()).ok()?,
    };
    OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()
}

/// `now` moved by `secs` seconds, later for a positive count and earlier for a
/// negative one; `None` where the platform's clock cannot hold the result.
pub fn shift(now: SystemTime, secs: i64) -> Option<SystemTime> {
    let span = Duration::from_secs(secs.unsigned_abs());
    if secs >= 0 {
        now.checked_add(span)
    } else {
        now.checked_sub(span)
    }
}

/// A clap `value_parser` for a flag that takes an instant (`--from`, `--to`,
/// `--until`, `--since`): RFC 3339, read as leniently as these flags always
/// read it.
///
/// Beyond strict RFC 3339 it accepts what chrono's `DateTime<Utc>: FromStr`
/// accepted: a space or `t` between date and time, whitespace around and
/// inside the components, one-digit fields (`2026-1-5T9:05:00Z`), a fraction
/// of any length (digits past the ninth ignored), `UTC` or a lower-case `z`
/// for the offset, and an offset without its colon (`+0530`) or with a Unicode
/// minus sign. Years outside 0000–9999 are refused: RFC 3339 cannot write
/// them, so no request could carry one.
///
/// ```
/// # use vta_cli_common::time_fmt::instant_arg;
/// let t = instant_arg("2026-11-01T00:00:00Z").unwrap();
/// assert_eq!(instant_arg("2026-11-01 05:30:00 +0530"), Ok(t));
/// assert!(instant_arg("yesterday").is_err());
/// ```
pub fn instant_arg(s: &str) -> Result<SystemTime, String> {
    let strict = relaxed_to_rfc3339(s)
        .ok_or_else(|| format!("`{s}` is not an RFC 3339 time (e.g. 2026-11-01T00:00:00Z)"))?;
    affinidi_time::parse_rfc3339(&strict).map_err(|e| format!("`{s}`: {e}"))
}

/// Rewrite chrono's relaxed RFC 3339 (`parse_rfc3339_relaxed`) as strict
/// RFC 3339, leaving range checks to the strict parser.
fn relaxed_to_rfc3339(s: &str) -> Option<String> {
    let mut c = Cursor(s);
    let year = c.year()?;
    let month = c.literal_then('-')?.number(2)?;
    let day = c.literal_then('-')?.number(2)?;
    // Exactly one separator, straight after the day.
    match c.0.as_bytes().first()? {
        b'T' | b't' | b' ' => c.0 = &c.0[1..],
        _ => return None,
    }
    let hour = c.number(2)?;
    let minute = c.literal_then(':')?.number(2)?;
    let second = c.literal_then(':')?.number(2)?;
    let mut fraction = String::new();
    if let Some(rest) = c.0.strip_prefix('.') {
        let digits = rest.len()
            - rest
                .trim_start_matches(|ch: char| ch.is_ascii_digit())
                .len();
        if digits == 0 {
            return None;
        }
        fraction = format!(".{}", &rest[..digits.min(9)]);
        c.0 = &rest[digits..];
    }
    c.0 = c.0.trim_start();
    let offset = c.offset()?;
    if !c.0.trim_start().is_empty() {
        return None;
    }
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{fraction}{offset}"
    ))
}

struct Cursor<'a>(&'a str);

impl Cursor<'_> {
    /// Leading whitespace, then 1..=`width` ASCII digits.
    fn number(&mut self, width: usize) -> Option<u32> {
        self.0 = self.0.trim_start();
        let digits = self
            .0
            .bytes()
            .take(width)
            .take_while(u8::is_ascii_digit)
            .count();
        if digits == 0 {
            return None;
        }
        let value = self.0[..digits].parse().ok()?;
        self.0 = &self.0[digits..];
        Some(value)
    }

    /// A year: 1–4 digits, or a sign and any number of them, which must still
    /// land in 0000–9999.
    fn year(&mut self) -> Option<u32> {
        self.0 = self.0.trim_start();
        if let Some(rest) = self.0.strip_prefix('+') {
            self.0 = rest;
            return self.number(usize::MAX).filter(|y| *y <= 9999);
        }
        if let Some(rest) = self.0.strip_prefix('-') {
            self.0 = rest;
            return self.number(usize::MAX).filter(|y| *y == 0);
        }
        self.number(4)
    }

    /// Leading whitespace, then `ch`.
    fn literal_then(&mut self, ch: char) -> Option<&mut Self> {
        self.0 = self.0.trim_start().strip_prefix(ch)?;
        Some(self)
    }

    /// `Z`/`z`, `UTC` in any case, or a sign, two hour digits, any run of
    /// colons and whitespace, and two minute digits.
    fn offset(&mut self) -> Option<String> {
        let s = self.0;
        if s.len() >= 3 && s.as_bytes()[..3].eq_ignore_ascii_case(b"UTC") {
            self.0 = &s[3..];
            return Some("Z".into());
        }
        if let Some(rest) = s.strip_prefix(['Z', 'z']) {
            self.0 = rest;
            return Some("Z".into());
        }
        let (sign, rest) = if let Some(rest) = s.strip_prefix('+') {
            ('+', rest)
        } else {
            ('-', s.strip_prefix(['-', '\u{2212}'])?)
        };
        fn two(t: &str) -> Option<&str> {
            let b = t.as_bytes();
            (b.len() >= 2 && b[0].is_ascii_digit() && b[1].is_ascii_digit()).then(|| &t[..2])
        }
        let hours = two(rest)?;
        let rest = rest[2..].trim_start_matches(|ch: char| ch == ':' || ch.is_whitespace());
        let minutes = two(rest)?;
        self.0 = &rest[2..];
        Some(format!("{sign}{hours}:{minutes}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::offset;

    // 2026-04-20T07:32:17.250Z
    fn at() -> SystemTime {
        UNIX_EPOCH + Duration::new(1_776_670_337, 250_000_000)
    }

    /// Every layout prints what its chrono pattern printed.
    #[test]
    fn layouts_print_what_chrono_printed() {
        let t = at();
        assert_eq!(
            format_at(t, offset!(+8), Layout::Full),
            "2026-04-20 15:32:17 +08:00"
        );
        assert_eq!(
            format_at(t, offset!(-5:30), Layout::Full),
            "2026-04-20 02:02:17 -05:30"
        );
        assert_eq!(format_utc(t, Layout::Full), "2026-04-20 07:32:17 +00:00");
        assert_eq!(
            format_at(t, offset!(+8), Layout::Minute),
            "2026-04-20 15:32"
        );
        // The local calendar day, not the UTC one.
        assert_eq!(format_at(t, offset!(+18), Layout::Date), "2026-04-21");
        assert_eq!(format_utc(t, Layout::Date), "2026-04-20");
        assert_eq!(format_utc(t, Layout::Clock), "07:32");
        assert_eq!(format_utc(t, Layout::Compact), "20260420-073217");
        // Years are four digits, zero-padded, as `%Y` wrote them.
        assert_eq!(
            format_utc(
                UNIX_EPOCH - Duration::from_secs(62_135_596_800),
                Layout::Date
            ),
            "0001-01-01"
        );
    }

    #[test]
    fn rfc3339_displays_print_what_chrono_printed() {
        assert_eq!(
            display_rfc3339_offset(at()),
            "2026-04-20T07:32:17.250+00:00"
        );
        assert_eq!(
            display_rfc3339_offset(UNIX_EPOCH + Duration::from_secs(1_776_670_337)),
            "2026-04-20T07:32:17+00:00"
        );
        assert_eq!(display_rfc3339_secs(at()), "2026-04-20T07:32:17Z");
        assert_eq!(display_utc_chrono(at()), "2026-04-20 07:32:17.250 UTC");
        assert_eq!(
            display_utc_chrono(UNIX_EPOCH + Duration::new(1_776_670_337, 1_000)),
            "2026-04-20 07:32:17.000001 UTC"
        );
        assert_eq!(
            display_utc_chrono(UNIX_EPOCH + Duration::from_secs(1_776_670_337)),
            "2026-04-20 07:32:17 UTC"
        );
    }

    #[test]
    fn without_init_local_is_utc() {
        // Tests run threaded, so the offset is never read here.
        assert_eq!(
            format_local(at(), Layout::Full),
            format_utc(at(), Layout::Full)
        );
    }

    #[test]
    fn an_instant_rfc_3339_cannot_write_never_panics() {
        let far = UNIX_EPOCH + Duration::from_secs(400_000_000_000);
        assert!(format_utc(far, Layout::Full).starts_with("SystemTime"));
        let before = UNIX_EPOCH - Duration::from_secs(400_000_000_000);
        assert!(format_utc(before, Layout::Date).starts_with("SystemTime"));
    }

    #[test]
    fn shift_goes_both_ways_without_panicking() {
        let t = at();
        assert_eq!(shift(t, 60), Some(t + Duration::from_secs(60)));
        assert_eq!(shift(t, -60), Some(t - Duration::from_secs(60)));
        assert_eq!(shift(t, 0), Some(t));
        let _ = shift(t, i64::MAX);
        let _ = shift(t, i64::MIN);
    }

    /// Every form chrono's `DateTime<Utc>: FromStr` took for these flags still
    /// reads, as the same instant.
    #[test]
    fn instant_arg_reads_every_relaxed_form() {
        let want = affinidi_time::parse_rfc3339("2026-11-01T00:00:00Z").unwrap();
        for text in [
            "2026-11-01T00:00:00Z",
            "2026-11-01t00:00:00z",
            "2026-11-01 00:00:00Z",
            "2026-11-01T00:00:00 Z",
            "2026-11-01T00:00:00UTC",
            "2026-11-01T00:00:00 utc",
            "2026-11-01T00:00:00+00:00",
            "2026-11-01T00:00:00+0000",
            "2026-11-01T00:00:00 +00 : 00",
            "2026-11-01T00:00:00-00:00",
            "2026-11-01T00:00:00\u{2212}00:00",
            "2026-11-01T05:30:00+05:30",
            "2026-10-31T19:00:00-0500",
            "2026-11-1T0:0:0Z",
            " 2026 - 11 - 01T 00 : 00 : 00Z ",
            "2026-11-01  00:00:00Z",
            "+2026-11-01T00:00:00Z",
            "2026-11-01T00:00:00.000Z",
        ] {
            assert_eq!(instant_arg(text), Ok(want), "{text:?}");
        }
        assert_eq!(
            instant_arg("2026-11-01T00:00:00.1234567891234Z").unwrap(),
            want + Duration::from_nanos(123_456_789)
        );
    }

    #[test]
    fn instant_arg_refuses_what_chrono_refused() {
        for text in [
            "",
            "yesterday",
            "2026-11-01",
            "2026-11-01T00:00:00",
            "2026-11-01T00:00Z",
            "2026-11-01X00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "2026-11-01T24:00:00Z",
            "2026-11-01T00:00:00.Z",
            "2026-11-01T00:00:00+24:00",
            "2026-11-01T00:00:00+05:60",
            "2026-11-01T00:00:00+5:30",
            "2026-11-01T00:00:00+05",
            "2026-11-01T00:00:00Z junk",
            "12026-11-01T00:00:00Z",
        ] {
            assert!(instant_arg(text).is_err(), "{text:?}");
        }
    }
}
