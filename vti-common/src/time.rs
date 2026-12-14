//! Instants in log fields and messages.

use std::time::SystemTime;

/// `instant` as RFC 3339 for a log line or a message, or its `Debug` form for
/// one RFC 3339 cannot write.
pub(crate) fn text(instant: SystemTime) -> String {
    affinidi_time::format_rfc3339(instant).unwrap_or_else(|_| format!("{instant:?}"))
}

/// `instant` as chrono's `DateTime<Utc>::to_rfc3339()` wrote it — `+00:00`, as
/// many fractional digits as it needs — for the audit chain's digests,
/// signatures and storage keys, which were made over that form and must not
/// change. An instant RFC 3339 cannot write (a year past 9999, which no clock
/// here reaches) gets a deterministic stand-in rather than a panic.
pub(crate) fn offset_text(instant: SystemTime) -> String {
    vta_sdk::tt_time::rfc3339_offset(instant).unwrap_or_else(|_| format!("{instant:?}"))
}
