//! What a host is told, and what it may keep across restarts.
//!
//! - [`HcpObserver`] hears what happened to a grant — held, granted, refused,
//!   renewed, relinquished, revoked — and the directives the person gave with
//!   what a grant disclosed, so a host can apply them in code or record them
//!   for another process (an events file, a permit file). No event carries a
//!   token: the types have nowhere to put one.
//! - [`NoticeLog`] records which revocation notices were handled, so one the
//!   mediator re-delivers after a restart is acknowledged but not handled
//!   again. [`MemNoticeLog`], the default, forgets on restart; a host with an
//!   events file implements it over that file.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;

use crate::error::EndReason;

/// Something that happened to a grant handle, or arrived from the VTA.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum HcpEvent {
    /// The VTA holds the request while the person decides.
    Held {
        /// The handle.
        handle: String,
        /// The request's thread.
        thread_id: String,
        /// How long before it may be resubmitted.
        retry_after: Duration,
    },
    /// The person approved: the grant is held (its token kept in the client).
    Granted {
        /// The handle.
        handle: String,
        /// The request's thread.
        thread_id: String,
        /// The grant's id.
        grant_id: Option<String>,
        /// The person elected persistence: the token is renewed when it runs out.
        persistent: bool,
        /// When the token runs out (RFC 3339), as the VTA said.
        token_expires_at: String,
    },
    /// A handle ended: refused or declined, renewal refused, or relinquished.
    /// A revocation is [`HcpEvent::Revoked`].
    Ended {
        /// The handle.
        handle: String,
        /// The grant's id, when one was issued.
        grant_id: Option<String>,
        /// Why.
        reason: EndReason,
    },
    /// The person's VTA fetched a one-scan offer and the request was handed
    /// over: the person decides on their own device now, and the grant is
    /// pushed when they approve.
    HandedOver {
        /// The handle.
        handle: String,
        /// The request's thread.
        thread_id: String,
    },
    /// A persistent grant's token was renewed.
    Renewed {
        /// The handle.
        handle: String,
        /// The grant's id.
        grant_id: String,
        /// When the new token runs out (RFC 3339).
        token_expires_at: String,
    },
    /// A verified revocation notice ended a grant. Reported once per notice,
    /// after its acknowledgement was sent (or failed to send), so a host that
    /// stops on it never cuts the acknowledgement off.
    Revoked {
        /// The notice's id.
        notice_id: String,
        /// The grant revoked.
        grant_id: String,
        /// The handles that held it (none when this client held no such grant).
        handles: Vec<String>,
    },
    /// A document claiming to be a revocation notice was not acted on.
    NoticeIgnored {
        /// Why, one word: `issuer`, `signer`, `proof`, `malformed`.
        reason: &'static str,
    },
    /// A grant was held but could not be kept across a restart (a plaintext
    /// store with no seal key, or a store that refused it): it works until the
    /// client stops, and then the person connects again.
    NotKept {
        /// The handle.
        handle: String,
        /// Why, with nothing secret in it.
        reason: String,
    },
    /// The directives the person set, delivered with what a grant disclosed
    /// (`hcp/entries/query`, `hcp/entries/get`, `hcp/grants/read-own`). Scrubbed
    /// of the token; a host applies them in code (HCP 6.4, 10.5).
    Directives {
        /// The handle the answer came under.
        handle: String,
        /// The grant's id.
        grant_id: Option<String>,
        /// The directives, as the VTA sent them.
        directives: Vec<Value>,
    },
}

/// Hears [`HcpEvent`]s. Called inline, after the client's state is updated and
/// with no lock held: keep it quick, and hand anything slow to a task.
pub trait HcpObserver: Send + Sync {
    /// One event.
    fn on_event(&self, event: &HcpEvent);
}

/// Any `Fn(&HcpEvent)` is an observer.
impl<F> HcpObserver for F
where
    F: Fn(&HcpEvent) + Send + Sync,
{
    fn on_event(&self, event: &HcpEvent) {
        self(event)
    }
}

/// Which revocation notices were handled.
///
/// A notice is handled once per `noticeId` and acknowledged on every attempt:
/// the VTA repeats it until an acknowledgement reaches it, so a repeat is
/// normal. Called with the client's state lock held: keep it quick.
pub trait NoticeLog: Send + Sync {
    /// Whether the notice `notice_id` was handled already.
    fn seen(&self, notice_id: &str) -> bool;
    /// Record that the notice `notice_id`, revoking `grant_id`, is handled.
    fn record(&self, notice_id: &str, grant_id: &str);
}

/// The default [`NoticeLog`]: the last [`MemNoticeLog::CAPACITY`] notice ids,
/// in memory.
#[derive(Debug, Default)]
pub struct MemNoticeLog {
    seen: Mutex<VecDeque<String>>,
}

impl MemNoticeLog {
    /// How many notice ids are remembered.
    pub const CAPACITY: usize = 256;
}

impl NoticeLog for MemNoticeLog {
    fn seen(&self, notice_id: &str) -> bool {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|n| n == notice_id)
    }

    fn record(&self, notice_id: &str, _grant_id: &str) {
        let mut seen = self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if seen.iter().any(|n| n == notice_id) {
            return;
        }
        if seen.len() >= Self::CAPACITY {
            seen.pop_front();
        }
        seen.push_back(notice_id.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_memory_log_is_bounded() {
        let log = MemNoticeLog::default();
        for i in 0..MemNoticeLog::CAPACITY + 1 {
            log.record(&format!("n{i}"), "g");
        }
        assert!(!log.seen("n0"), "the oldest is forgotten");
        assert!(log.seen("n1"));
        assert!(log.seen(&format!("n{}", MemNoticeLog::CAPACITY)));
    }
}
