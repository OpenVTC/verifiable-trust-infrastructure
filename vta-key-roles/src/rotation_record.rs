//! A planned rotation's durable record (key-roles plan, step 10f): what the
//! VTA keeps of a `keys/rotate` once its schedules and plan are spent.
//!
//! The schedules (`role_schedule:` rows, [`KeySchedule`]) govern a rotation
//! while it runs and mostly go as it ends, and the plan is deleted at
//! activation, so before this record nothing the VTA kept tied a predecessor
//! to its successor once a rotation had ended: `keys/list` read it from the
//! history alone, as an addition and a separate retirement. The record is
//! written beside the schedules, in the activation batch of the phase-1 entry,
//! and closed in the activation batch of the entry that ends the rotation —
//! both after the entry is durable where it is published (R2.1) — with the
//! end's exact time, version and cause. It is history: it governs no key's
//! use (the schedules and key records do), and it is kept in the VTA's own
//! backup.
//!
//! Only what the wire states is read from it by `keys/list`
//! ([`crate::listing::planned_rotations_recorded`]): the pairing, the exact
//! `startedAt` and `endedAt`, `endedInVersionId` and the state.
//! [`EndCause`] has no field on the pinned `KeyChangeRecord`
//! (`vta/dids/keys/list/1.2`) beyond the state it decides, so it stays
//! internal.

use serde::{Deserialize, Serialize};

use crate::listing::ChangeState;
use crate::rotate::{KeySchedule, ScheduleSide};

/// Why a planned rotation ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum EndCause {
    /// Every predecessor retired by request (`vta/dids/keys/retire`).
    PredecessorsRetired,
    /// Every predecessor retired by the VTA at `overlapUntil`, on the
    /// initiator's authority (`autoRetire`).
    PredecessorsAutoRetired,
    /// A predecessor revoked for compromise (`vta/dids/keys/revoke`).
    PredecessorRevoked,
    /// A successor retired instead of its predecessor before the overlap
    /// ended: an abort (CONVENTIONS §10.2).
    SuccessorRetired,
    /// A successor revoked for compromise before the overlap ended.
    SuccessorRevoked,
}

/// Where and when a planned rotation ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub struct RotationEnd {
    /// Unix seconds: the ending entry's `versionTime` (its publication).
    pub at: i64,
    /// The version that ended it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_version_id: Option<String>,
    /// The plan (`previewId`) whose entry ended it.
    pub by: String,
    /// Why.
    pub cause: EndCause,
}

impl RotationEnd {
    /// An end at `at`, in `in_version_id`, by the plan `by`, for `cause`.
    pub fn new(at: i64, in_version_id: Option<String>, by: String, cause: EndCause) -> Self {
        Self {
            at,
            in_version_id,
            by,
            cause,
        }
    }

    /// The `KeyChangeState` it ends the rotation in, by the schema's own
    /// definitions (as [`crate::listing::planned_rotations`] reads them from
    /// the history): a successor out of the role, or a predecessor revoked,
    /// before `overlapUntil` is `aborted`; anything else `completed`.
    pub fn state(&self, overlap_until: i64) -> ChangeState {
        match self.cause {
            EndCause::SuccessorRetired | EndCause::SuccessorRevoked => ChangeState::Aborted,
            EndCause::PredecessorRevoked if self.at < overlap_until => ChangeState::Aborted,
            _ => ChangeState::Completed,
        }
    }

    /// When it ended, as `endedAt` states it: an abort at its entry; a
    /// completion at its entry or at `overlapUntil`, whichever is first —
    /// past `overlapUntil` the overlap has ended, which completes the change
    /// ("any overlap it began has ended").
    pub fn ended_at(&self, overlap_until: i64) -> i64 {
        match self.state(overlap_until) {
            ChangeState::Aborted => self.at,
            _ => self.at.min(overlap_until),
        }
    }
}

/// One planned rotation, from the activation of its phase-1 entry to its end
/// (CONVENTIONS §10.2). Stored in the `keys` keyspace under
/// `rotation_record:<did>|<rotationId>`. Public data and times only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub struct KeyRotationRecord {
    /// The identity.
    pub did: String,
    /// The role, by name.
    pub role: String,
    /// The rotation (the plan's `previewId`, the response's `rotationId`).
    pub rotation_id: String,
    /// The verification methods leaving the role.
    pub predecessors: Vec<String>,
    /// The verification methods entering it.
    pub successors: Vec<String>,
    /// The version that published the successors.
    pub started_in_version_id: String,
    /// Unix seconds: that version's `versionTime`; absent where the entry's
    /// time could not be read, never guessed (#3323 review, L1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<i64>,
    /// Unix seconds: the phase-1 entry's cache horizon.
    pub cache_horizon_at: i64,
    /// Unix seconds: the switch.
    pub switch_at: i64,
    /// Unix seconds: the end of the overlap.
    pub overlap_until: i64,
    /// Whether the VTA retires the predecessors itself at `overlap_until`.
    pub auto_retire: bool,
    /// The administrator whose request started it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiated_by: Option<String>,
    /// Predecessors revoked for compromise at or after `overlap_until`, by a
    /// change that did not end the rotation (another predecessor was still
    /// in force): the change that ends it records the revocation as the cause
    /// (#3323 review, L3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_predecessors: Vec<String>,
    /// Where and when it ended; absent while it runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<RotationEnd>,
}

impl KeyRotationRecord {
    /// The record of the rotation `rows` — the schedule rows one activation
    /// wrote for it — started at `started_at`. The rows must all be of one
    /// identity, role and rotation, as one activation writes them; `None`
    /// otherwise, or with no rows. `started_at` is `None` where the phase-1
    /// entry's `versionTime` could not be read.
    pub fn from_rows(rows: &[KeySchedule], started_at: Option<i64>) -> Option<Self> {
        let mut sorted: Vec<&KeySchedule> = rows.iter().collect();
        sorted.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        let first = *sorted.first()?;
        if sorted.iter().any(|r| {
            r.did != first.did || r.role != first.role || r.rotation_id != first.rotation_id
        }) {
            return None;
        }
        let (mut predecessors, mut successors) = (Vec::new(), Vec::new());
        for row in &sorted {
            let (p, s) = match row.side {
                ScheduleSide::Predecessor => (&row.key_id, &row.counterpart),
                ScheduleSide::Successor => (&row.counterpart, &row.key_id),
            };
            if !predecessors.contains(p) {
                predecessors.push(p.clone());
            }
            if !successors.contains(s) {
                successors.push(s.clone());
            }
        }
        Some(Self {
            did: first.did.clone(),
            role: first.role.clone(),
            rotation_id: first.rotation_id.clone(),
            predecessors,
            successors,
            started_in_version_id: first.started_in_version_id.clone(),
            started_at,
            cache_horizon_at: first.cache_horizon_at,
            switch_at: first.switch_at,
            overlap_until: first.overlap_until,
            auto_retire: first.auto_retire,
            initiated_by: first.initiated_by.clone(),
            revoked_predecessors: Vec::new(),
            ended: None,
        })
    }

    /// What ends this rotation when a published change at `at` takes the
    /// keys `removed` out of the identity, `revoked` the ones of them it
    /// revokes for compromise; `out_of_force(key)` says whether a key of the
    /// rotation that the change does not name is already out of use. `None`:
    /// it ended already, or this change ends nothing of it.
    ///
    /// By `KeyChangeState`'s definitions, as the history reading applies them
    /// (#3290 review, S1):
    /// - a successor out of the role before `overlapUntil` aborts it; one out
    ///   at or after `overlapUntil` was the key in use for the whole overlap
    ///   and ends nothing of this rotation;
    /// - a predecessor revoked before `overlapUntil` aborts it;
    /// - otherwise it ends once every predecessor is out: retired, by request
    ///   or (`auto`) by the VTA at `overlapUntil`, or revoked after it.
    pub fn ending(
        &self,
        removed: &[String],
        revoked: &[String],
        out_of_force: impl Fn(&str) -> bool,
        at: i64,
        auto: bool,
    ) -> Option<EndCause> {
        if self.ended.is_some() {
            return None;
        }
        let before_overlap_end = at < self.overlap_until;
        let predecessors_out: Vec<&String> = self
            .predecessors
            .iter()
            .filter(|p| removed.contains(p))
            .collect();
        let revoked_now = predecessors_out.iter().any(|p| revoked.contains(p));
        // A revoked predecessor is the cause even where the same change
        // retires a staged successor with it (`keys/revoke`, VTI-KEY-182).
        if revoked_now && before_overlap_end {
            return Some(EndCause::PredecessorRevoked);
        }
        // One revoked by an earlier change past the overlap is too.
        let any_revoked = revoked_now || !self.revoked_predecessors.is_empty();
        let successors_out: Vec<&String> = self
            .successors
            .iter()
            .filter(|s| removed.contains(s))
            .collect();
        if before_overlap_end && !successors_out.is_empty() {
            return Some(if successors_out.iter().any(|s| revoked.contains(s)) {
                EndCause::SuccessorRevoked
            } else {
                EndCause::SuccessorRetired
            });
        }
        if predecessors_out.is_empty() {
            return None;
        }
        let all_out = self
            .predecessors
            .iter()
            .all(|p| removed.contains(p) || out_of_force(p));
        if !all_out {
            return None;
        }
        Some(if any_revoked {
            EndCause::PredecessorRevoked
        } else if auto {
            EndCause::PredecessorsAutoRetired
        } else {
            EndCause::PredecessorsRetired
        })
    }

    /// Note the predecessors a change that ends nothing of the rotation
    /// revokes (`revoked`), so the change that later ends it records the
    /// revocation as its cause. Whether anything was noted, for the caller to
    /// write the record back.
    pub fn note_revocations(&mut self, revoked: &[String]) -> bool {
        if self.ended.is_some() {
            return false;
        }
        let mut noted = false;
        for p in &self.predecessors {
            if revoked.contains(p) && !self.revoked_predecessors.contains(p) {
                self.revoked_predecessors.push(p.clone());
                noted = true;
            }
        }
        noted
    }

    /// Close it with `end`.
    pub fn close(&mut self, end: RotationEnd) {
        self.ended = Some(end);
    }
}

#[cfg(test)]
#[path = "rotation_record_tests.rs"]
mod tests;
