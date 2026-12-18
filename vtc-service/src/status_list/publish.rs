//! Publishing the status lists: signed when they change, served as stored
//! (decision D7).
//!
//! A status list is an attestation artefact (VTI-KEY-080 item 4). At key
//! assurance level 2 its signature is a `vta/dids/attest` round trip to the
//! community's VTA, so signing it on every public `GET` — what this service
//! did until now — would hand every anonymous caller a VTA request to spend.
//! Instead:
//!
//! - **Signed on change.** Every write of a list row goes through
//!   [`super::store_state`], which wakes the publisher ([`changed`]). The
//!   publisher signs the list as it then stands and stores the signed
//!   credential beside the row (`status_list_signed:<purpose>`, same keyspace,
//!   so backed up with it), together with the **digest of the list it signed**
//!   ([`list_digest`]).
//! - **Served as stored.** `GET /v1/status-lists/{purpose}` serves the stored
//!   copy's bytes. Only when that copy no longer describes the list (its digest
//!   differs) does the request ask for a signature — once, shared by every
//!   request arriving meanwhile, and not again until the backoff below allows.
//!   An unchanged list is never re-signed, at any level.
//! - **Remote first (R2.1).** The list change is committed first and is itself
//!   the durable record that a publication is owed: the stored copy's digest
//!   says which list it signed, so a copy older than the list is recognised as
//!   stale after a crash, a restore or a failed signature, and the publisher
//!   signs again. A copy is written only while the row it signed is still the
//!   row stored (checked under the list's write lock), so the stored pair never
//!   claims to describe a list it did not sign.
//! - **When signing fails** (the VTA unreachable or refusing, decision D2) the
//!   last signed copy keeps being served — a verifier gets the community's
//!   last statement of status rather than nothing — the failure is logged as a
//!   `security_alert` (a revocation is not yet published), [`Publication`]
//!   reports the list as not current until a signature lands (R6.2: it goes
//!   true again), and the publisher retries with capped exponential backoff.
//!   Nothing ever signs the list locally in place of the VTA.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use affinidi_status_list::StatusPurpose;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::storage::{StatusListState, get_state};
use crate::server::AppState;

/// The purposes this community publishes.
pub const PURPOSES: [StatusPurpose; 2] = [StatusPurpose::Revocation, StatusPurpose::Suspension];

/// First retry delay after a failed signature.
pub const BACKOFF_BASE: Duration = Duration::from_secs(5);

/// The longest the publisher waits between attempts while signing fails.
pub const BACKOFF_CAP: Duration = Duration::from_secs(300);

/// How often the publisher looks for a stale copy without being woken — a
/// restore writes rows without passing through [`super::store_state`].
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// How long a request waits for a signature another request is making.
const WAIT_FOR_SIGNATURE: Duration = Duration::from_secs(35);

/// Woken on every list write.
static CHANGED: Notify = Notify::const_new();

/// A list row was written: wake the publisher.
pub fn changed() {
    CHANGED.notify_one();
}

/// The signed credential as published, and the digest of the list it signed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignedCopy {
    /// [`list_digest`] of the row this credential was built from.
    pub digest: String,
    /// The credential's JSON text, served byte for byte.
    pub credential: String,
    /// When it was signed.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub signed_at: SystemTime,
}

fn copy_key(purpose: &StatusPurpose) -> String {
    format!("status_list_signed:{purpose}")
}

/// What a published list says: its purpose, its URL, its size and its bits.
/// The `assigned` mask is not published, so it is not part of the digest: an
/// allocation alone re-signs nothing.
pub fn list_digest(row: &StatusListState) -> String {
    let mut h = Sha256::new();
    h.update(b"vtc-status-list-copy/v1\0");
    h.update(row.purpose.to_string().as_bytes());
    h.update([0]);
    h.update(row.list_credential_id.as_bytes());
    h.update([0]);
    h.update((row.capacity as u64).to_be_bytes());
    h.update(&row.bits);
    hex::encode(h.finalize())
}

/// The stored signed copy for `purpose`, if any.
pub async fn stored_copy(
    ks: &KeyspaceHandle,
    purpose: &StatusPurpose,
) -> Result<Option<SignedCopy>, AppError> {
    match ks.get_raw(copy_key(purpose)).await? {
        Some(bytes) => Ok(Some(serde_json::from_slice(&bytes).map_err(|e| {
            AppError::Internal(format!("signed status-list copy decode: {e}"))
        })?)),
        None => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// Health
// ---------------------------------------------------------------------------

/// Where publication of each list stands. Cheap to clone; clones share state.
/// Never held across an await.
#[derive(Clone, Default)]
pub struct Publication {
    inner: Arc<PubInner>,
}

#[derive(Default)]
struct PubInner {
    by_purpose: Mutex<HashMap<String, PurposeState>>,
    in_flight: Mutex<HashSet<String>>,
    done: Notify,
}

#[derive(Debug, Clone, Default)]
struct PurposeState {
    consecutive_failures: u32,
    next_attempt: Option<Instant>,
    failing_since: Option<SystemTime>,
    last_error: Option<String>,
    last_signed_at: Option<SystemTime>,
}

/// One list's publication, as diagnostics report it.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PublicationStatus {
    /// `revocation` or `suspension`.
    pub purpose: String,
    /// `false` while the served copy is older than the list and the last
    /// attempt to sign it failed. Goes `true` again once a signature lands.
    pub current: bool,
    /// Attempts failed in a row.
    pub consecutive_failures: u32,
    /// Since when signing has been failing.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default, with = "affinidi_time::serde_rfc3339_option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub failing_since: Option<SystemTime>,
    /// The last failure, as logged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// When this process last stored a signed copy.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default, with = "affinidi_time::serde_rfc3339_option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_signed_at: Option<SystemTime>,
}

impl Publication {
    /// Is every list's served copy current, or still being retried after
    /// nothing failed? `false` while any list's last signature attempt failed.
    pub fn is_current(&self) -> bool {
        self.inner
            .by_purpose
            .lock()
            .expect("publication lock")
            .values()
            .all(|s| s.consecutive_failures == 0)
    }

    /// Each list's state, for diagnostics.
    pub fn report(&self) -> Vec<PublicationStatus> {
        let map = self.inner.by_purpose.lock().expect("publication lock");
        PURPOSES
            .iter()
            .map(|p| {
                let s = map.get(&p.to_string()).cloned().unwrap_or_default();
                PublicationStatus {
                    purpose: p.to_string(),
                    current: s.consecutive_failures == 0,
                    consecutive_failures: s.consecutive_failures,
                    failing_since: s.failing_since,
                    last_error: s.last_error,
                    last_signed_at: s.last_signed_at,
                }
            })
            .collect()
    }

    fn may_attempt(&self, purpose: &str, now: Instant) -> bool {
        self.inner
            .by_purpose
            .lock()
            .expect("publication lock")
            .get(purpose)
            .and_then(|s| s.next_attempt)
            .is_none_or(|at| now >= at)
    }

    /// When the next attempt after a failure is due, the soonest over every
    /// list; `None` when nothing is failing.
    fn next_due(&self) -> Option<Instant> {
        self.inner
            .by_purpose
            .lock()
            .expect("publication lock")
            .values()
            .filter_map(|s| s.next_attempt)
            .min()
    }

    fn record_success(&self, purpose: &str, stored: bool) {
        let mut map = self.inner.by_purpose.lock().expect("publication lock");
        let s = map.entry(purpose.to_string()).or_default();
        if s.consecutive_failures > 0 {
            tracing::info!(
                event = "status_list_publication_recovered",
                purpose,
                after_failures = s.consecutive_failures,
                "the status list is signed and published again"
            );
        }
        s.consecutive_failures = 0;
        s.next_attempt = None;
        s.failing_since = None;
        s.last_error = None;
        if stored {
            s.last_signed_at = Some(SystemTime::now());
        }
    }

    fn record_failure(&self, purpose: &str, error: &str) -> Duration {
        let mut map = self.inner.by_purpose.lock().expect("publication lock");
        let s = map.entry(purpose.to_string()).or_default();
        s.consecutive_failures = s.consecutive_failures.saturating_add(1);
        let delay = backoff(s.consecutive_failures);
        s.next_attempt = Some(Instant::now() + delay);
        s.failing_since.get_or_insert_with(SystemTime::now);
        s.last_error = Some(error.to_string());
        delay
    }

    /// Mark `purpose` in flight; `None` when it already is.
    fn claim(&self, purpose: &str) -> Option<InFlight<'_>> {
        let mut set = self.inner.in_flight.lock().expect("in-flight lock");
        set.insert(purpose.to_string()).then(|| InFlight {
            publication: self,
            purpose: purpose.to_string(),
        })
    }

    fn is_in_flight(&self, purpose: &str) -> bool {
        self.inner
            .in_flight
            .lock()
            .expect("in-flight lock")
            .contains(purpose)
    }

    /// Wait for a signature in flight for `purpose` to finish, up to a bound.
    async fn wait_for(&self, purpose: &str) {
        let notified = self.inner.done.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_in_flight(purpose) {
            let _ = tokio::time::timeout(WAIT_FOR_SIGNATURE, notified).await;
        }
    }
}

/// Clears the in-flight mark and wakes waiters, however the attempt ends.
struct InFlight<'a> {
    publication: &'a Publication,
    purpose: String,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.publication
            .inner
            .in_flight
            .lock()
            .expect("in-flight lock")
            .remove(&self.purpose);
        self.publication.inner.done.notify_waiters();
    }
}

/// `BACKOFF_BASE · 2^(n-1)`, capped at [`BACKOFF_CAP`].
pub fn backoff(failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(16);
    BACKOFF_BASE.saturating_mul(1u32 << shift).min(BACKOFF_CAP)
}

// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

/// What one look at a list found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The list is not provisioned.
    NoList,
    /// The stored copy describes the list: nothing signed.
    Current,
    /// A new copy was signed and stored.
    Signed,
    /// Signed, but the list changed meanwhile: not stored; the change woke the
    /// publisher to sign again.
    Superseded,
    /// Stale, but a failed attempt's backoff has not elapsed.
    Deferred,
    /// Another request is signing it now.
    InFlight,
    /// Signing failed; the last copy stands.
    Failed,
}

/// Sign `purpose`'s list if the stored copy no longer describes it.
///
/// One attempt; never a retry loop around the VTA (the caller owns the
/// schedule: the publisher, or a request that serves the last copy).
pub async fn publish_if_stale(
    state: &AppState,
    purpose: StatusPurpose,
) -> Result<Outcome, AppError> {
    let key = purpose.to_string();
    let Some(row) = get_state(&state.status_lists_ks, purpose.clone()).await? else {
        return Ok(Outcome::NoList);
    };
    let digest = list_digest(&row);
    if stored_copy(&state.status_lists_ks, &purpose)
        .await?
        .is_some_and(|c| c.digest == digest)
    {
        return Ok(Outcome::Current);
    }
    let publication = &state.status_list_publication;
    if !publication.may_attempt(&key, Instant::now()) {
        return Ok(Outcome::Deferred);
    }
    let Some(_in_flight) = publication.claim(&key) else {
        return Ok(Outcome::InFlight);
    };

    let signed = async {
        let issuer = crate::credentials::Issuer::of(state).await?;
        let credential = super::credential::build_status_list_credential(&issuer, &row).await?;
        serde_json::to_string(&credential)
            .map_err(|e| AppError::Internal(format!("status-list credential serialise: {e}")))
    }
    .await;

    let credential = match signed {
        Ok(c) => c,
        Err(e) => {
            let delay = publication.record_failure(&key, &e.to_string());
            tracing::warn!(
                security_alert = true,
                event = "status_list_publication_failed",
                purpose = %purpose,
                retry_in_secs = delay.as_secs(),
                error = %e,
                "the status list changed and could not be signed: serving the last signed \
                 copy, so a revocation or suspension since then is not yet published"
            );
            return Ok(Outcome::Failed);
        }
    };

    // Store only while the row signed is the row stored: under the list's
    // write lock, so no change lands between the check and the write.
    let stored = {
        let _guard = super::storage::lock().await;
        let now_row = get_state(&state.status_lists_ks, purpose.clone()).await?;
        if now_row.as_ref().map(list_digest).as_deref() == Some(digest.as_str()) {
            state
                .status_lists_ks
                .insert(
                    copy_key(&purpose),
                    &SignedCopy {
                        digest,
                        credential,
                        signed_at: SystemTime::now(),
                    },
                )
                .await?;
            true
        } else {
            false
        }
    };
    publication.record_success(&key, stored);
    Ok(if stored {
        Outcome::Signed
    } else {
        Outcome::Superseded
    })
}

/// The copy to serve for `purpose`: signed now if the stored one is stale and
/// a signature may be attempted, else the last signed one. `None` when the
/// list has never been signed.
pub async fn serve(state: &AppState, purpose: StatusPurpose) -> Result<Option<String>, AppError> {
    if publish_if_stale(state, purpose.clone()).await? == Outcome::InFlight {
        state
            .status_list_publication
            .wait_for(&purpose.to_string())
            .await;
    }
    Ok(stored_copy(&state.status_lists_ks, &purpose)
        .await?
        .map(|c| c.credential))
}

/// Run the publisher until shutdown: wakes on every list write, after a
/// failed attempt's backoff, and every [`SWEEP_INTERVAL`] regardless.
pub fn spawn_publisher(state: AppState, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    tokio::spawn(async move {
        loop {
            for purpose in PURPOSES {
                if let Err(e) = publish_if_stale(&state, purpose.clone()).await {
                    tracing::warn!(purpose = %purpose, error = %e, "status-list publisher could not read the list");
                }
            }
            let wait = state
                .status_list_publication
                .next_due()
                .map(|at| at.saturating_duration_since(Instant::now()))
                .unwrap_or(SWEEP_INTERVAL)
                .min(SWEEP_INTERVAL);
            tokio::select! {
                _ = CHANGED.notified() => {}
                _ = tokio::time::sleep(wait) => {}
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return;
                    }
                }
            }
        }
    });
}

#[cfg(test)]
#[path = "publish_tests.rs"]
mod tests;
