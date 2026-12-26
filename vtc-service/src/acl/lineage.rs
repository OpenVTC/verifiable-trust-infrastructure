//! What an entry, an appointment or a group grant records about the entry that
//! wrote it, and whether it is suspended because that entry departed
//! (**VTI-ACL-074 – 079**, **VTI-VTC-055**; [`super::departure`]).
//!
//! Every entry carries a stable [`Lineage::entry_id`], minted when it is first
//! stored and kept through every rewrite and through a key rotation (the entry
//! moves to a new subject with it). What an entry writes names it by that id —
//! an entry's [`Lineage::writer_entry`], a grant's `delegator_entry` — beside the
//! writer's subject (`delegated_by`), which is only where it is looked for first.
//! So a subject removed and enrolled again is a new writer, and nothing it wrote
//! before is taken for its own.
//!
//! The writer recorded is the administrator the entry was first written under
//! with administrative authority, as `delegated_by` named it then. It is stable
//! (VTI-ACL-074: "An amendment by another writer MUST NOT change that record"):
//! the store carries it over on every write (`storage::stamp`), and only a
//! transfer or a re-establishment changes it. `delegated_by` goes on following
//! the latest administrator to write the entry, for the re-judging of each
//! write against that administrator's authority (`granting::check_write`).
use serde::{Deserialize, Serialize};

pub use vti_common::acl::{REVIEW_PERIOD_SECS, SuspensionCause, withdraw_after};

/// Why, since when and until when a dependant is suspended (VTI-ACL-075 – 078).
/// On an entry, an appointment or a group grant it confers nothing.
///
/// Distinct from the cooling-off [`super::Suspension`], which an open reduction
/// holds and which is never stored on the row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DepartureSuspension {
    /// The subject the departed entry had when it departed.
    pub departed: String,
    /// The departed entry's id, where it had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub departed_entry: Option<String>,
    /// Why it was suspended rather than transferred.
    pub cause: SuspensionCause,
    /// Unix seconds: the departure.
    pub suspended_at: u64,
    /// Unix seconds: withdrawn after this unless re-established.
    pub withdraw_after: u64,
}

impl DepartureSuspension {
    /// Whether it is due for withdrawal at `now`.
    pub fn due(&self, now: u64) -> bool {
        now >= self.withdraw_after
    }

    /// The refusal every act of a suspended dependant gets.
    pub fn message(&self, subject: &str) -> String {
        format!(
            "{subject} is suspended: the entry it stood on ({}) departed ({}), and until an \
             administrator who could write it re-establishes it (acl/suspended/re-establish/0.1) \
             it confers nothing; it is withdrawn at {} (VTI-ACL-075, VTI-ACL-077, VTI-ACL-078)",
            self.departed,
            self.cause.as_str(),
            vta_sdk::protocols::auth::epoch_to_rfc3339(self.withdraw_after),
        )
    }
}

/// An entry's identity, writer and departure state (module docs).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Lineage {
    /// The entry's stable identifier. Absent only on a row written before it
    /// was recorded, until boot assigns one ([`super::departure::assign_entry_ids`]).
    #[serde(rename = "entryId", default, skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<String>,
    /// The id of the entry this one was written under — its delegator's — and
    /// whose departure makes it a dependant. Absent for an entry no stored
    /// entry wrote: the first administrator, a member admitted by a join, an
    /// offline write.
    #[serde(
        rename = "writerEntry",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub writer_entry: Option<String>,
    /// The row's own write counter, at least 1 once written: what
    /// `acl/suspended/re-establish/0.1`'s `expectedVersion` compares. Absent
    /// (0) on a row written before it was counted.
    #[serde(rename = "version", default, skip_serializing_if = "is_zero")]
    pub version: u64,
    /// Set while the entry is a suspended dependant of a departed writer.
    #[serde(
        rename = "dependantSuspension",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub suspension: Option<DepartureSuspension>,
    /// Resolved at read, never stored: the recorded writer is no longer stored,
    /// or is past its expiry, and its departure has not yet been carried out
    /// (VTI-ACL-075's check-time backstop, [`super::departure::resolve_writers`]).
    #[serde(skip)]
    pub writer_departed: bool,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

impl Lineage {
    /// Whether the entry may confer anything on this account: not a suspended
    /// dependant, and not standing on a writer that has departed.
    pub fn confers(&self) -> bool {
        self.suspension.is_none() && !self.writer_departed
    }

    /// The version a rendering states: the row's own, at least 1.
    pub fn wire_version(&self) -> u64 {
        self.version.max(1)
    }
}

/// A fresh entry identifier: `acl_` and 22 characters of randomness.
pub fn new_entry_id() -> String {
    let mut bytes = [0u8; 16];
    rand::fill(&mut bytes);
    use base64::Engine as _;
    format!(
        "acl_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A row written before lineage was recorded reads as an entry with no id,
    /// no writer, version 0 and no suspension — and confers as it did.
    #[test]
    fn an_absent_lineage_reads_as_default() {
        let l: Lineage = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(l, Lineage::default());
        assert!(l.confers());
        assert_eq!(l.wire_version(), 1);
        assert_eq!(serde_json::to_value(&l).unwrap(), serde_json::json!({}));
    }

    #[test]
    fn a_suspension_round_trips_and_confers_nothing() {
        let l = Lineage {
            entry_id: Some("acl_x".into()),
            writer_entry: Some("acl_w".into()),
            version: 3,
            suspension: Some(DepartureSuspension {
                departed: "did:key:zW".into(),
                departed_entry: Some("acl_w".into()),
                cause: SuspensionCause::Expired,
                suspended_at: 10,
                withdraw_after: 20,
            }),
            writer_departed: false,
        };
        let v = serde_json::to_value(&l).unwrap();
        assert_eq!(v["dependantSuspension"]["cause"], "expired");
        assert_eq!(serde_json::from_value::<Lineage>(v).unwrap(), l);
        assert!(!l.confers());
        assert!(!l.suspension.as_ref().unwrap().due(19));
        assert!(l.suspension.as_ref().unwrap().due(20));
    }
}
