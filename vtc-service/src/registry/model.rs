//! Trust-registry persistence model.
//!
//! Two row shapes:
//!
//! - [`RegistryRecord`] (one per member) — mirrors spec §5.7.
//!   Captures what the registry knows about each member +
//!   when the local view was last synced.
//! - [`SyncJob`] (one per outstanding mutation) — pending /
//!   in-flight / failed reconciliation jobs. Drained by
//!   `MembershipSyncer` (M3.4).
//!
//! Plus [`exponential_backoff_seconds`] — the canonical
//! retry-schedule helper. Lives here so it can be unit-tested
//! independently of the syncer task.

use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vti_rooms::clock;

/// Wire-form status for [`RegistryRecord::status`]. Mirrors the
/// `status ∈ { Active, Departed }` enumeration in spec §5.7.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum RegistryStatus {
    Active,
    Departed,
}

/// Local mirror of a registry record. Updated when a
/// [`SyncJob`] completes successfully so the daemon can detect
/// drift at boot (e.g. registry contains a record we don't
/// know about, or vice versa).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RegistryRecord {
    pub member_did: String,
    pub status: RegistryStatus,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub active_from: SystemTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub active_to: Option<SystemTime>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub last_synced_at: SystemTime,
    /// Where to read the member's external card, while one is published
    /// (`vtc/directory/card/publish`, *The registry pointer*). Carries no
    /// profile value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory_card: Option<DirectoryCardPointer>,
}

/// `context.directoryCard` on a recognition record: the entry and the digest of
/// the card a reader asks the community for with `vtc/directory/card/public`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryCardPointer {
    pub entry_id: String,
    pub card_digest: String,
}

impl DirectoryCardPointer {
    /// The pointer's `purpose`, stated in the published entry (VTI-REG-004
    /// item 1).
    pub const PURPOSE: &'static str =
        "A member's own directory card, published at their request so that anyone may find it.";

    /// The task a reader sends `entryId` and `cardDigest` to.
    pub const READ_WITH: &'static str = "https://trusttasks.org/spec/vtc/directory/card/public/0.1";

    pub fn wire(&self) -> serde_json::Value {
        serde_json::json!({
            "purpose": Self::PURPOSE,
            "entryId": self.entry_id,
            "cardDigest": self.card_digest,
            "readWith": Self::READ_WITH,
        })
    }
}

impl RegistryRecord {
    /// Convenience constructor for an Active record being
    /// freshly published.
    pub fn fresh_active(member_did: impl Into<String>) -> Self {
        let now = clock::now();
        Self {
            member_did: member_did.into(),
            status: RegistryStatus::Active,
            active_from: now,
            active_to: None,
            last_synced_at: now,
            directory_card: None,
        }
    }

    /// Convenience constructor for a Departed record (post-
    /// removal). Caller decides whether to populate
    /// `active_to` based on the disposition (Tombstone leaves
    /// it `None`; Historical fills it).
    pub fn departed(
        member_did: impl Into<String>,
        active_from: SystemTime,
        active_to: Option<SystemTime>,
    ) -> Self {
        Self {
            member_did: member_did.into(),
            status: RegistryStatus::Departed,
            active_from,
            active_to,
            last_synced_at: clock::now(),
            directory_card: None,
        }
    }

    /// The registry record a successfully-dispatched [`SyncJob`] should
    /// publish + mirror, or `None` for [`SyncJobKind::DeleteMember`]
    /// (which *removes* the record rather than writing one).
    ///
    /// Centralises the `fresh_active` / `departed` construction — and the
    /// `disposition == "historical"` → `active_to` branch — that the
    /// dispatcher (`run_call`) and the local-mirror update
    /// (`update_mirror`) both needed (P2.7), so the two can't drift on
    /// the disposition rule.
    pub fn for_job(job: &SyncJob) -> Option<RegistryRecord> {
        match job.kind {
            SyncJobKind::PublishMember | SyncJobKind::UpdateMember => {
                Some(Self::fresh_active(&job.member_did))
            }
            SyncJobKind::MarkDeparted => {
                let now = clock::now();
                // Historical fills the active window's end; Tombstone
                // leaves `active_to` open (`None`).
                let active_to = (job.disposition.as_deref() == Some("historical")).then_some(now);
                Some(Self::departed(&job.member_did, now, active_to))
            }
            SyncJobKind::DeleteMember => None,
        }
    }
}

// ---------------------------------------------------------------------------
// SyncJob
// ---------------------------------------------------------------------------

/// Kind of mutation a [`SyncJob`] dispatches against the
/// registry. The reconciler maps `MemberAdded` → `PublishMember`,
/// `MemberRemoved` → `DeleteMember` (or `MarkDeparted`,
/// depending on disposition resolution), `RoleChanged` →
/// `UpdateMember`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum SyncJobKind {
    /// First-time publish — `MemberAdded` audit event.
    PublishMember,
    /// Role / metadata change — `RoleChanged` /
    /// `MemberUpdated`. Re-publishes the record verbatim.
    UpdateMember,
    /// Removal — `MemberRemoved` with disposition `Purge`.
    DeleteMember,
    /// Removal — `MemberRemoved` with disposition `Tombstone`
    /// or `Historical`. Re-publishes the record with
    /// `status: Departed`.
    MarkDeparted,
}

impl SyncJobKind {
    /// Wire-form name (camelCase). Stable; used by audit
    /// envelopes + telemetry.
    pub fn as_str(self) -> &'static str {
        match self {
            SyncJobKind::PublishMember => "publishMember",
            SyncJobKind::UpdateMember => "updateMember",
            SyncJobKind::DeleteMember => "deleteMember",
            SyncJobKind::MarkDeparted => "markDeparted",
        }
    }
}

/// Lifecycle state of a [`SyncJob`]. Boot-time recovery flips
/// any `InFlight` rows back to `Pending` (the daemon may have
/// crashed between dispatch and storage update).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum SyncJobState {
    Pending,
    InFlight,
    Complete,
    Failed,
}

/// Default cap on retry attempts before a job flips to
/// `Failed`. ~18 hours of retries at the exponential schedule
/// in [`exponential_backoff_seconds`]. After that, the row
/// surfaces in `/v1/health/diagnostics` for operator
/// intervention.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 16;

/// Hard cap on the per-retry sleep. Spec §8.3 implies
/// reconciliation should never lag by more than an hour
/// untouched.
pub const MAX_BACKOFF_SECONDS: i64 = 3600;

/// One outstanding reconciliation job.
///
/// `member_did` is stored in plaintext because the registry
/// HTTP / DIDComm call needs the unhashed DID. The hashed
/// form lives only on the audit envelope's actor field (per
/// §11.1). Rows are deleted on `Complete`; `Failed` rows age
/// out after the retention window via the daemon's retention
/// sweeper ([`super::storage::sweep_failed_sync_jobs`], spawned
/// from `server::run`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SyncJob {
    pub id: Uuid,
    pub kind: SyncJobKind,
    pub member_did: String,
    /// Pre-resolved disposition for the `DeleteMember` /
    /// `MarkDeparted` path. `None` on publish / update jobs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<String>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    pub attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub last_attempted_at: Option<SystemTime>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub next_attempt_at: SystemTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub state: SyncJobState,
    /// `true` when this job's `next_attempt_at` was set by an
    /// RTBF batch trigger rather than a normal retry. Lets the
    /// RTBF timer (M3.7) identify its own jobs without
    /// re-scanning every disposition.
    #[serde(default)]
    pub rtbf_batched: bool,
}

impl SyncJob {
    /// Construct a fresh job, eligible for immediate dispatch.
    pub fn fresh(kind: SyncJobKind, member_did: impl Into<String>) -> Self {
        let now = clock::now();
        Self {
            id: Uuid::new_v4(),
            kind,
            member_did: member_did.into(),
            disposition: None,
            created_at: now,
            attempts: 0,
            last_attempted_at: None,
            next_attempt_at: now,
            last_error: None,
            state: SyncJobState::Pending,
            rtbf_batched: false,
        }
    }

    /// `true` when the job is ready to dispatch (state is
    /// `Pending` and `next_attempt_at <= now`).
    pub fn is_dispatchable(&self, now: SystemTime) -> bool {
        matches!(self.state, SyncJobState::Pending) && self.next_attempt_at <= now
    }

    /// Record a failed attempt. Bumps `attempts`, sets
    /// `next_attempt_at` per the backoff schedule, retains the
    /// error message. Flips to `Failed` when `attempts >
    /// DEFAULT_MAX_ATTEMPTS`.
    pub fn record_failure(&mut self, error: impl Into<String>) {
        self.attempts += 1;
        self.last_attempted_at = Some(clock::now());
        self.last_error = Some(error.into());
        if self.attempts > DEFAULT_MAX_ATTEMPTS {
            self.state = SyncJobState::Failed;
            return;
        }
        let backoff = exponential_backoff_seconds(self.attempts);
        self.next_attempt_at =
            clock::add(clock::now(), Duration::from_secs(backoff.unsigned_abs()));
        self.state = SyncJobState::Pending;
    }

    /// Record a successful dispatch. Caller is responsible for
    /// deleting the row from `sync_queue:` after marking
    /// complete — the audit envelope + the row deletion both
    /// happen inside the syncer.
    pub fn record_success(&mut self) {
        self.last_attempted_at = Some(clock::now());
        self.last_error = None;
        self.state = SyncJobState::Complete;
    }
}

/// Exponential backoff with jitter, capped at
/// [`MAX_BACKOFF_SECONDS`]. Schedule:
///
/// `next_attempt = now + min(2^attempts + jitter, 3600)`
///
/// `attempts = 1` → ~2-4 seconds. `attempts = 10` → ~17 min.
/// `attempts = 12+` → 1 hour (cap). The jitter is `0..=attempts`
/// seconds so collocated daemons don't synchronise their
/// retry storms.
pub fn exponential_backoff_seconds(attempts: u32) -> i64 {
    use rand::RngExt;
    let base = 2_i64.saturating_pow(attempts.min(20));
    let jitter = rand::rng().random_range(0..=attempts as i64);
    (base + jitter).min(MAX_BACKOFF_SECONDS)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mirror rows and queue rows chrono wrote read back and write out byte
    /// for byte (RFC 3339, `Z`, as many fraction digits as the instant had).
    #[test]
    fn stored_records_written_by_chrono_round_trip() {
        let record = r#"{"memberDid":"did:key:zMember","status":"departed","activeFrom":"2026-01-01T00:00:00Z","activeTo":"2026-08-01T12:30:00.123456789Z","lastSyncedAt":"2026-08-01T12:30:01.250Z"}"#;
        let parsed: RegistryRecord = serde_json::from_str(record).unwrap();
        assert_eq!(serde_json::to_string(&parsed).unwrap(), record);

        let job = r#"{"id":"6f1c2b9e-1d2a-4c55-9a7e-3a1f0e5b7c11","kind":"publishMember","memberDid":"did:key:zMember","createdAt":"2026-01-01T00:00:00.000001Z","attempts":3,"lastAttemptedAt":"2026-01-01T00:01:00Z","nextAttemptAt":"2026-01-01T00:02:00.500Z","lastError":"timeout","state":"pending","rtbfBatched":false}"#;
        let parsed: SyncJob = serde_json::from_str(job).unwrap();
        assert_eq!(serde_json::to_string(&parsed).unwrap(), job);
    }

    #[test]
    fn backoff_is_monotonic_until_cap() {
        // Run many trials so jitter doesn't dominate the
        // monotonicity check.
        for _ in 0..20 {
            let prev = exponential_backoff_seconds(1);
            let later = exponential_backoff_seconds(8);
            assert!(later >= prev, "expected backoff to grow with attempts");
        }
    }

    #[test]
    fn backoff_caps_at_one_hour() {
        for attempts in [12u32, 15, 20, 64] {
            let b = exponential_backoff_seconds(attempts);
            assert!(
                b <= MAX_BACKOFF_SECONDS,
                "backoff for attempts={attempts} exceeds cap: {b}"
            );
        }
    }

    #[test]
    fn fresh_job_is_immediately_dispatchable() {
        let job = SyncJob::fresh(SyncJobKind::PublishMember, "did:key:zX");
        assert!(job.is_dispatchable(clock::add(clock::now(), Duration::from_secs(1))));
        assert_eq!(job.attempts, 0);
        assert_eq!(job.state, SyncJobState::Pending);
    }

    #[test]
    fn failure_bumps_attempts_and_schedules_retry() {
        let mut job = SyncJob::fresh(SyncJobKind::PublishMember, "did:key:zX");
        let before = job.next_attempt_at;
        // First failure.
        job.record_failure("transient");
        assert_eq!(job.attempts, 1);
        assert_eq!(job.state, SyncJobState::Pending);
        assert!(job.next_attempt_at > before);
        assert_eq!(job.last_error.as_deref(), Some("transient"));
    }

    #[test]
    fn failure_flips_to_failed_after_max_attempts() {
        let mut job = SyncJob::fresh(SyncJobKind::PublishMember, "did:key:zX");
        for _ in 0..=DEFAULT_MAX_ATTEMPTS {
            job.record_failure("nope");
        }
        assert_eq!(job.state, SyncJobState::Failed);
        assert!(job.attempts > DEFAULT_MAX_ATTEMPTS);
    }

    #[test]
    fn success_marks_complete_and_clears_error() {
        let mut job = SyncJob::fresh(SyncJobKind::PublishMember, "did:key:zX");
        job.record_failure("first try");
        assert!(job.last_error.is_some());
        job.record_success();
        assert_eq!(job.state, SyncJobState::Complete);
        assert!(job.last_error.is_none());
    }

    #[test]
    fn job_wire_round_trips() {
        let job = SyncJob::fresh(SyncJobKind::MarkDeparted, "did:key:zMember");
        let json = serde_json::to_string(&job).unwrap();
        let back: SyncJob = serde_json::from_str(&json).unwrap();
        assert_eq!(back, job);
        // Field names are camelCase wire form.
        assert!(json.contains("\"memberDid\""));
        assert!(json.contains("\"kind\":\"markDeparted\""));
        assert!(json.contains("\"state\":\"pending\""));
    }

    #[test]
    fn registry_record_wire_round_trips() {
        let rec = RegistryRecord::fresh_active("did:key:zMember");
        let json = serde_json::to_string(&rec).unwrap();
        let back: RegistryRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(back, rec);
        assert!(json.contains("\"status\":\"active\""));
    }

    #[test]
    fn departed_omits_active_to_when_none() {
        let from = clock::now();
        let rec = RegistryRecord::departed("did:key:zMember", from, None);
        let v = serde_json::to_value(&rec).unwrap();
        assert!(
            v.get("activeTo").is_none(),
            "activeTo should be omitted, got {v}"
        );
    }

    // ── RegistryRecord::for_job (P2.7) ──

    #[test]
    fn for_job_publish_and_update_yield_fresh_active() {
        for kind in [SyncJobKind::PublishMember, SyncJobKind::UpdateMember] {
            let job = SyncJob::fresh(kind, "did:key:zA");
            let rec = RegistryRecord::for_job(&job).expect("publish/update yields a record");
            assert_eq!(rec.status, RegistryStatus::Active);
            assert_eq!(rec.member_did, "did:key:zA");
            assert!(rec.active_to.is_none(), "{kind:?} active_to must be open");
        }
    }

    #[test]
    fn for_job_mark_departed_historical_fills_active_to() {
        let mut job = SyncJob::fresh(SyncJobKind::MarkDeparted, "did:key:zA");
        job.disposition = Some("historical".into());
        let rec = RegistryRecord::for_job(&job).expect("departed yields a record");
        assert_eq!(rec.status, RegistryStatus::Departed);
        assert!(rec.active_to.is_some(), "historical fills active_to");
    }

    #[test]
    fn for_job_mark_departed_tombstone_leaves_active_to_open() {
        let mut job = SyncJob::fresh(SyncJobKind::MarkDeparted, "did:key:zA");
        job.disposition = Some("tombstone".into());
        let rec = RegistryRecord::for_job(&job).unwrap();
        assert_eq!(rec.status, RegistryStatus::Departed);
        assert!(rec.active_to.is_none(), "tombstone leaves active_to None");
    }

    #[test]
    fn for_job_delete_member_yields_none() {
        // DeleteMember removes the registry record, so there is nothing to
        // publish / mirror — the syncer takes the delete path instead.
        let job = SyncJob::fresh(SyncJobKind::DeleteMember, "did:key:zA");
        assert!(RegistryRecord::for_job(&job).is_none());
    }
}
