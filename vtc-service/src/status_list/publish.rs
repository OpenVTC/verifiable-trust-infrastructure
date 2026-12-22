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
//!   so backed up with it), together with the **digest of what it signed and
//!   who signed it** ([`copy_digest`]): the list ([`list_digest`]) and the
//!   issuer's binding ([`crate::credentials::Issuer::binding`] — its DID, its
//!   level and its attestation keys). A rotation of the community's key, a raise
//!   of its level, or a copy signed by a key that is no longer its attestation
//!   key no longer matches, and is signed again (S2).
//! - **Served as stored, at once.** `GET /v1/status-lists/{purpose}` serves
//!   the stored copy's bytes after checking them against the digest stored
//!   with them ([`serve`], L5). A request never signs and never waits for a
//!   signature (L4): the publisher alone signs, so an anonymous caller costs a
//!   keyspace read. An unchanged list is never re-signed, at any level.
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
//!   reports the list as not current (R6.2: derived from the digests at each
//!   look, so it goes true again once a signature lands), and the publisher
//!   retries with capped exponential backoff. Nothing ever signs the list
//!   locally in place of the VTA.
//! - **A stale list is not served forever** (L2). Once a list's bits have
//!   changed and stayed unpublished for [`UNPUBLISHED_BOUND`], the route answers
//!   `503` instead of the last copy. The Bitstring Status List v1.0
//!   `credentialSubject.ttl` (§2.2) is only "the time to live in milliseconds
//!   before a refresh SHOULD be attempted": a verifier refreshing would fetch
//!   the same stale copy and read a revoked credential as valid. A list that
//!   cannot be dereferenced is a `STATUS_RETRIEVAL_ERROR` to a verifier (§3.2
//!   *Validate Algorithm* step 4, §3.5 *Processing Errors*): the credential's
//!   status is unknown, never "not revoked".
//!   Nothing is added to the credential: no field this specification does not
//!   define. **The bound survives a restart** (L-B): when the list first fell
//!   behind its copy is stored beside it (`status_list_unpublished:<purpose>`),
//!   written by the change itself ([`super::store_state`]) or by the first look
//!   that finds it behind (a restore), and removed only once a copy of the list
//!   as it stands is stored — so a process restarting more often than the bound
//!   still answers `503` once it has passed.
//! - **A `GET` is cheap and cacheable** (L-C). The copy's check against its
//!   digest decodes and hashes the whole list, so its verdict is kept per
//!   purpose, keyed by the copy's digest and the hash of the bytes stored with
//!   it, and repeated only when the stored copy changes. The response carries a
//!   strong `ETag` over the credential's bytes, and `If-None-Match` answers
//!   `304`, as the VTA's `did.jsonl` route does.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use affinidi_status_list::{BitstringStatusList, StatusPurpose};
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
/// restore writes rows without passing through [`super::store_state`], and a
/// rotation or raise changes the issuer's binding without writing any row.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// How long a list whose bits changed may go unpublished before the route stops
/// serving the last signed copy and answers `503` (L2): three attempts at the
/// backoff cap. Counted from when the list first fell behind its copy, as
/// stored (`status_list_unpublished:<purpose>`), so a restart does not start
/// the count again (L-B).
pub const UNPUBLISHED_BOUND: Duration = Duration::from_secs(15 * 60);

/// Woken on every list write.
static CHANGED: Notify = Notify::const_new();

/// A list row was written: wake the publisher.
pub fn changed() {
    CHANGED.notify_one();
}

/// The signed credential as published, and what it was signed over.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignedCopy {
    /// [`copy_digest`] of the list and the issuer's binding this credential
    /// was signed under: the copy is current only while it equals the digest
    /// of the list and binding as they stand.
    pub digest: String,
    /// [`list_digest`] of the row this credential was built from: what the
    /// credential's `encodedList` must decode to before it is served (L5).
    #[serde(default)]
    pub list_digest: String,
    /// The issuer's binding it was signed under
    /// ([`crate::credentials::Issuer::binding`]).
    #[serde(default)]
    pub binding: Vec<String>,
    /// The credential's JSON text, served byte for byte.
    pub credential: String,
    /// When it was signed.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub signed_at: SystemTime,
}

fn copy_key(purpose: &StatusPurpose) -> String {
    format!("status_list_signed:{purpose}")
}

fn unpublished_key(purpose: &StatusPurpose) -> String {
    format!("status_list_unpublished:{purpose}")
}

/// Since when a list's bits have been ahead of its signed copy (L-B).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Unpublished {
    #[serde(with = "affinidi_time::serde_rfc3339")]
    since: SystemTime,
}

/// When `purpose`'s list first fell behind its copy, as stored.
async fn unpublished_since(
    ks: &KeyspaceHandle,
    purpose: &StatusPurpose,
) -> Result<Option<SystemTime>, AppError> {
    match ks.get_raw(unpublished_key(purpose)).await? {
        Some(bytes) => Ok(Some(
            serde_json::from_slice::<Unpublished>(&bytes)
                .map_err(|e| AppError::Internal(format!("status-list unpublished decode: {e}")))?
                .since,
        )),
        None => Ok(None),
    }
}

/// When `purpose`'s list first fell behind its copy: the stored time, or now,
/// stored, when none is. Inserted only if absent, so a time already recorded is
/// never moved later (which would stretch the bound). The caller has seen the
/// list behind its copy under the status-list lock: [`note_written`], from
/// [`super::store_state`], or [`note_behind_checked`].
async fn note_behind(ks: &KeyspaceHandle, purpose: &StatusPurpose) -> Result<SystemTime, AppError> {
    if let Some(since) = unpublished_since(ks, purpose).await? {
        return Ok(since);
    }
    let since = SystemTime::now();
    if ks
        .insert_if_absent(unpublished_key(purpose), &Unpublished { since })
        .await?
    {
        return Ok(since);
    }
    // Recorded meanwhile: that time stands.
    Ok(unpublished_since(ks, purpose).await?.unwrap_or(since))
}

/// When `purpose`'s list first fell behind its copy, for a reader that saw it
/// behind without the status-list lock: an anonymous `GET` ([`serve_copy`]) or
/// the publisher's first look ([`publish_if_stale`]) (L3). A stored time is
/// answered at once. With none stored, the list and its copy are read again
/// under the lock (local reads and one write, never held across a remote call,
/// S3) and the time is recorded only if the list is still behind: a copy
/// stored, and its time removed, after the reader's first look must not leave a
/// spurious time behind. `None` when the list is no longer behind.
async fn note_behind_checked(
    ks: &KeyspaceHandle,
    purpose: &StatusPurpose,
) -> Result<Option<SystemTime>, AppError> {
    if let Some(since) = unpublished_since(ks, purpose).await? {
        return Ok(Some(since));
    }
    let _guard = super::storage::lock().await;
    let Some(row) = get_state(ks, purpose.clone()).await? else {
        return Ok(None);
    };
    let behind = stored_copy(ks, purpose)
        .await?
        .is_none_or(|c| c.list_digest != list_digest(&row));
    if !behind {
        return Ok(None);
    }
    Ok(Some(note_behind(ks, purpose).await?))
}

/// Record, for a list row just written, that its bits are ahead of the signed
/// copy, if they are and nothing says so yet: the change itself is when the
/// bound starts (L-B), so a crash before the publisher looks loses nothing. An
/// allocation alone ([`list_digest`] unchanged) records nothing. Called by
/// [`super::store_state`], under the status-list lock.
pub(crate) async fn note_written(
    ks: &KeyspaceHandle,
    row: &StatusListState,
) -> Result<(), AppError> {
    let behind = stored_copy(ks, &row.purpose)
        .await?
        .is_none_or(|c| c.list_digest != list_digest(row));
    if behind {
        note_behind(ks, &row.purpose).await?;
    }
    Ok(())
}

/// Remove `purpose`'s unpublished time if its copy describes the list as it
/// stands — a change reverted before it was signed, or a row stored after a
/// crash between the copy and the removal. Re-checked under the status-list
/// lock (held over local reads and one write only), so a change that lands
/// meanwhile keeps its time.
async fn clear_if_published(ks: &KeyspaceHandle, purpose: &StatusPurpose) -> Result<(), AppError> {
    if ks.get_raw(unpublished_key(purpose)).await?.is_none() {
        return Ok(());
    }
    let _guard = super::storage::lock().await;
    let Some(row) = get_state(ks, purpose.clone()).await? else {
        return Ok(());
    };
    let published = stored_copy(ks, purpose)
        .await?
        .is_some_and(|c| c.list_digest == list_digest(&row));
    if published {
        ks.remove(unpublished_key(purpose)).await?;
    }
    Ok(())
}

/// Backdate when `purpose` was first seen unpublished. For tests.
#[cfg(test)]
pub(crate) async fn backdate_unpublished(
    ks: &KeyspaceHandle,
    purpose: &StatusPurpose,
    since: SystemTime,
) {
    ks.insert(unpublished_key(purpose), &Unpublished { since })
        .await
        .unwrap();
}

/// What a published list says: its purpose, its URL, its size and its bits.
/// The `assigned` mask is not published, so it is not part of the digest: an
/// allocation alone re-signs nothing.
pub fn list_digest(row: &StatusListState) -> String {
    list_digest_of(
        &row.purpose.to_string(),
        &row.list_credential_id,
        row.capacity,
        &row.bits,
    )
}

fn list_digest_of(purpose: &str, list_id: &str, capacity: usize, bits: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"vtc-status-list-copy/v1\0");
    h.update(purpose.as_bytes());
    h.update([0]);
    h.update(list_id.as_bytes());
    h.update([0]);
    h.update((capacity as u64).to_be_bytes());
    h.update(bits);
    hex::encode(h.finalize())
}

/// The digest a copy is current under: the list's [`list_digest`] and the
/// issuer's binding — its DID, level and attestation keys — so a rotation or a
/// raise makes every stored copy stale (S2).
pub fn copy_digest(list_digest: &str, binding: &[String]) -> String {
    let mut h = Sha256::new();
    h.update(b"vtc-status-list-copy/v2\0");
    h.update(list_digest.as_bytes());
    for line in binding {
        h.update([0]);
        h.update((line.len() as u64).to_be_bytes());
        h.update(line.as_bytes());
    }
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
    /// The stored copy each purpose's last [`check_copy`] passed, so a `GET`
    /// repeats the check only when the copy changes (L-C).
    checked: Mutex<HashMap<String, CheckedCopy>>,
}

/// A stored copy [`check_copy`] passed: its digest, the hash of the row's
/// bytes as stored (digest, list digest, binding and credential together), and
/// the list capacity it was checked at.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CheckedCopy {
    digest: String,
    stored: [u8; 32],
    capacity: usize,
}

#[derive(Debug, Clone, Default)]
struct PurposeState {
    /// Whether the stored copy's digest equalled the digest of the list and
    /// binding at the last look. `false` until a look has found so (L3).
    current: bool,
    consecutive_failures: u32,
    next_attempt: Option<Instant>,
    failing_since: Option<SystemTime>,
    last_error: Option<String>,
    last_signed_at: Option<SystemTime>,
}

/// One list's publication, as diagnostics report it.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PublicationStatus {
    /// `revocation` or `suspension`.
    pub purpose: String,
    /// `true` only when the publisher's last look found the stored copy's
    /// digest equal to the digest of the list as it stands and the issuer
    /// that now signs it; `false` before any look, while the list is unsigned,
    /// and after a rotation or raise until it is signed again. Goes `true`
    /// again once a signature lands (R6.2).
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
    /// Is every list's stored copy current, as the last look found it?
    /// `false` before the publisher has looked at a list.
    pub fn is_current(&self) -> bool {
        let map = self.inner.by_purpose.lock().expect("publication lock");
        PURPOSES
            .iter()
            .all(|p| map.get(&p.to_string()).is_some_and(|s| s.current))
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
                    current: s.current,
                    consecutive_failures: s.consecutive_failures,
                    failing_since: s.failing_since,
                    last_error: s.last_error,
                    last_signed_at: s.last_signed_at,
                }
            })
            .collect()
    }

    /// The community's VTA answers again (`crate::vta_link::health`): bring
    /// every waiting list's next attempt forward to now and wake the
    /// publisher. Only the wait changes: `consecutiveFailures`,
    /// `failingSince` and the last error stay, so a link that flaps keeps
    /// backing off from where it was, and the report stays until a
    /// signature lands. Never panics: it runs from the link's recovery hook,
    /// inside another task's exchange.
    pub fn wake(&self) {
        {
            let mut map = self
                .inner
                .by_purpose
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = Instant::now();
            for s in map.values_mut() {
                if s.next_attempt.is_some_and(|at| at > now) {
                    s.next_attempt = Some(now);
                }
            }
        }
        changed();
    }

    fn with<T>(&self, purpose: &str, f: impl FnOnce(&mut PurposeState) -> T) -> T {
        let mut map = self.inner.by_purpose.lock().expect("publication lock");
        f(map.entry(purpose.to_string()).or_default())
    }

    fn set_current(&self, purpose: &str, current: bool) {
        self.with(purpose, |s| s.current = current);
    }

    /// Whether `copy` is the one `purpose`'s last check passed.
    fn already_checked(&self, purpose: &str, copy: &CheckedCopy) -> bool {
        self.inner
            .checked
            .lock()
            .expect("checked-copy lock")
            .get(purpose)
            == Some(copy)
    }

    fn remember_checked(&self, purpose: &str, copy: CheckedCopy) {
        self.inner
            .checked
            .lock()
            .expect("checked-copy lock")
            .insert(purpose.to_string(), copy);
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

    /// A signature landed (or nothing needed signing): failures end. Whether
    /// the copy is *current* is set from the digests, never here.
    fn record_success(&self, purpose: &str, stored: bool) {
        self.with(purpose, |s| {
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
        });
    }

    fn record_failure(&self, purpose: &str, error: &str) -> Duration {
        self.with(purpose, |s| {
            s.current = false;
            s.consecutive_failures = s.consecutive_failures.saturating_add(1);
            let delay = backoff(s.consecutive_failures);
            s.next_attempt = Some(Instant::now() + delay);
            s.failing_since.get_or_insert_with(SystemTime::now);
            s.last_error = Some(error.to_string());
            delay
        })
    }

    /// Mark `purpose` in flight; `None` when it already is.
    fn claim(&self, purpose: &str) -> Option<InFlight<'_>> {
        let mut set = self.inner.in_flight.lock().expect("in-flight lock");
        set.insert(purpose.to_string()).then(|| InFlight {
            publication: self,
            purpose: purpose.to_string(),
        })
    }
}

/// Clears the in-flight mark, however the attempt ends.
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
#[non_exhaustive]
pub enum Outcome {
    /// The list is not provisioned.
    NoList,
    /// The stored copy describes the list, signed by the issuer as it now
    /// stands: nothing signed.
    Current,
    /// A new copy was signed and stored.
    Signed,
    /// Signed, but the list changed meanwhile: not stored; the change woke the
    /// publisher to sign again.
    Superseded,
    /// Stale, but a failed attempt's backoff has not elapsed.
    Deferred,
    /// Another attempt is signing it now.
    InFlight,
    /// Signing failed, or who signs could not be read; the last copy stands.
    Failed,
}

/// Sign `purpose`'s list if the stored copy no longer describes it, or was
/// signed under another binding of the issuer (S2).
///
/// One attempt; never a retry loop around the VTA (the publisher owns the
/// schedule).
pub async fn publish_if_stale(
    state: &AppState,
    purpose: StatusPurpose,
) -> Result<Outcome, AppError> {
    let key = purpose.to_string();
    let publication = &state.status_list_publication;
    let Some(row) = get_state(&state.status_lists_ks, purpose.clone()).await? else {
        publication.set_current(&key, true);
        return Ok(Outcome::NoList);
    };
    let list = list_digest(&row);
    let copy = stored_copy(&state.status_lists_ks, &purpose).await?;
    if copy.as_ref().is_none_or(|c| c.list_digest != list) {
        note_behind_checked(&state.status_lists_ks, &purpose).await?;
    } else {
        clear_if_published(&state.status_lists_ks, &purpose).await?;
    }

    if !publication.may_attempt(&key, Instant::now()) {
        publication.set_current(&key, false);
        return Ok(Outcome::Deferred);
    }
    // Who signs it now: a rotation or a raise since the copy was signed makes
    // it stale even though the list did not change (S2).
    let issuer = match crate::credentials::Issuer::of(state).await {
        Ok(issuer) => issuer,
        Err(e) => return Ok(failed(publication, &purpose, &e.to_string())),
    };
    let binding = issuer.binding();
    let digest = copy_digest(&list, &binding);
    if copy.as_ref().is_some_and(|c| c.digest == digest) {
        publication.set_current(&key, true);
        publication.record_success(&key, false);
        return Ok(Outcome::Current);
    }
    publication.set_current(&key, false);
    let Some(_in_flight) = publication.claim(&key) else {
        return Ok(Outcome::InFlight);
    };

    let signed = async {
        let credential = super::credential::build_status_list_credential(&issuer, &row).await?;
        serde_json::to_string(&credential)
            .map_err(|e| AppError::Internal(format!("status-list credential serialise: {e}")))
    }
    .await;
    let credential = match signed {
        Ok(c) => c,
        Err(e) => return Ok(failed(publication, &purpose, &e.to_string())),
    };

    // Store only while the row signed is the row stored: under the list's
    // write lock, so no change lands between the check and the write. Held
    // only over local reads and one write, never a remote call (S3).
    let stored = {
        let _guard = super::storage::lock().await;
        let now_row = get_state(&state.status_lists_ks, purpose.clone()).await?;
        if now_row.as_ref().map(list_digest).as_deref() == Some(list.as_str()) {
            state
                .status_lists_ks
                .insert(
                    copy_key(&purpose),
                    &SignedCopy {
                        digest,
                        list_digest: list,
                        binding,
                        credential,
                        signed_at: SystemTime::now(),
                    },
                )
                .await?;
            // The list as it stands is signed: nothing is unpublished. Under
            // the same lock, so no change lands between the two.
            state
                .status_lists_ks
                .remove(unpublished_key(&purpose))
                .await?;
            true
        } else {
            false
        }
    };
    publication.record_success(&key, stored);
    publication.set_current(&key, stored);
    Ok(if stored {
        Outcome::Signed
    } else {
        Outcome::Superseded
    })
}

/// Record a failed attempt, alert, and answer [`Outcome::Failed`].
fn failed(publication: &Publication, purpose: &StatusPurpose, error: &str) -> Outcome {
    let delay = publication.record_failure(&purpose.to_string(), error);
    tracing::warn!(
        security_alert = true,
        event = "status_list_publication_failed",
        purpose = %purpose,
        retry_in_secs = delay.as_secs(),
        error = %error,
        "the status list could not be signed: serving the last signed copy, so a \
         revocation or suspension since then is not yet published"
    );
    Outcome::Failed
}

/// A stored copy ready to serve: the credential's bytes and their entity tag.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Served {
    /// The signed credential's JSON text, byte for byte as stored.
    pub credential: String,
    /// A strong entity tag over those bytes, `"sha256-<hex>"`: any change to
    /// the credential changes it (L-C).
    pub etag: String,
}

#[cfg(test)]
impl Served {
    pub(crate) fn for_test(credential: &str, etag: &str) -> Self {
        Self {
            credential: credential.into(),
            etag: etag.into(),
        }
    }
}

/// The copy to serve for `purpose`, at once: the last signed one, checked
/// against the digest stored with it. Never signs and never waits (L4); the
/// publisher signs.
///
/// `None` when the list has never been signed. A `503` error when the copy
/// does not match its digest (L5), or when the list's bits changed and have
/// stayed unpublished for longer than [`UNPUBLISHED_BOUND`] (L2).
pub async fn serve(state: &AppState, purpose: StatusPurpose) -> Result<Option<String>, AppError> {
    Ok(serve_copy(state, purpose).await?.map(|s| s.credential))
}

/// [`serve`], with the credential's entity tag for the route's `ETag` (L-C).
///
/// The check against the digest ([`check_copy`]: a decode of the whole list and
/// a hash) runs once per stored copy, not per request: its verdict is kept,
/// keyed by the copy's digest and the hash of the row's bytes as stored, so a
/// copy rewritten in any part — digest, list digest, binding or credential — is
/// checked again before it is served.
pub async fn serve_copy(
    state: &AppState,
    purpose: StatusPurpose,
) -> Result<Option<Served>, AppError> {
    let ks = &state.status_lists_ks;
    let Some(raw) = ks.get_raw(copy_key(&purpose)).await? else {
        // Nothing signed yet: make sure the publisher looks (it signs, the
        // request does not; its backoff bounds what a request can cause).
        changed();
        return Ok(None);
    };
    let copy: SignedCopy = serde_json::from_slice(&raw)
        .map_err(|e| AppError::Internal(format!("signed status-list copy decode: {e}")))?;
    let Some(row) = get_state(ks, purpose.clone()).await? else {
        return Ok(None);
    };
    let key = purpose.to_string();
    let checked = CheckedCopy {
        digest: copy.digest.clone(),
        stored: Sha256::digest(&raw).into(),
        capacity: row.capacity,
    };
    if !state
        .status_list_publication
        .already_checked(&key, &checked)
    {
        check_copy(&copy, &purpose, row.capacity)?;
        state
            .status_list_publication
            .remember_checked(&key, checked);
    }
    if copy.list_digest != list_digest(&row) {
        changed();
        let since = note_behind_checked(ks, &purpose).await?;
        if since.is_some_and(|t| t.elapsed().unwrap_or_default() > UNPUBLISHED_BOUND) {
            tracing::warn!(
                security_alert = true,
                event = "status_list_withheld",
                purpose = %purpose,
                "the status list changed and has not been published within the bound: \
                 answering 503 rather than a copy that may hide a revocation"
            );
            return Err(AppError::ServiceError {
                status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
                message: format!(
                    "the status list for {purpose} has changed and has not been signed for \
                     over {} minutes",
                    UNPUBLISHED_BOUND.as_secs() / 60
                ),
            });
        }
    }
    let etag = format!(
        "\"sha256-{}\"",
        hex::encode(Sha256::digest(copy.credential.as_bytes()))
    );
    Ok(Some(Served {
        credential: copy.credential,
        etag,
    }))
}

/// Check that the stored credential is the list its copy says it signed: its
/// `encodedList` decodes to bits whose [`list_digest`] (with the credential's
/// own purpose and id) is the copy's, and its issuer is the binding's (L5).
fn check_copy(copy: &SignedCopy, purpose: &StatusPurpose, capacity: usize) -> Result<(), AppError> {
    let refuse = |why: &str| {
        tracing::warn!(
            security_alert = true,
            event = "status_list_copy_mismatch",
            purpose = %purpose,
            why,
            "the stored status-list copy does not match the digest stored with it: not serving it"
        );
        AppError::ServiceError {
            status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
            message: format!("the stored status list for {purpose} does not verify"),
        }
    };
    let vc: serde_json::Value =
        serde_json::from_str(&copy.credential).map_err(|_| refuse("not JSON"))?;
    let subject = match vc.get("credentialSubject") {
        Some(serde_json::Value::Array(a)) => a.first(),
        other => other,
    }
    .ok_or_else(|| refuse("no credentialSubject"))?;
    let encoded = subject
        .get("encodedList")
        .and_then(|v| v.as_str())
        .ok_or_else(|| refuse("no encodedList"))?;
    let stated = subject.get("statusPurpose").and_then(|v| v.as_str());
    if stated != Some(purpose.to_string().as_str()) {
        return Err(refuse("another statusPurpose"));
    }
    let id = vc
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| refuse("no id"))?;
    let list = BitstringStatusList::decode(encoded, capacity, purpose.clone())
        .map_err(|_| refuse("encodedList does not decode"))?;
    let mut bits = vec![0u8; capacity.div_ceil(8)];
    for i in 0..capacity {
        if list.get(i).unwrap_or(false) {
            bits[i / 8] |= 0x80 >> (i % 8);
        }
    }
    if list_digest_of(&purpose.to_string(), id, capacity, &bits) != copy.list_digest {
        return Err(refuse("encodedList is not the list the digest names"));
    }
    if let Some(bound) = copy.binding.first().and_then(|l| l.strip_prefix("issuer ")) {
        let issuer = match vc.get("issuer") {
            Some(serde_json::Value::String(s)) => Some(s.as_str()),
            Some(serde_json::Value::Object(o)) => o.get("id").and_then(|v| v.as_str()),
            _ => None,
        };
        if issuer != Some(bound) {
            return Err(refuse("issuer is not the one it was signed as"));
        }
    }
    Ok(())
}

/// Run the publisher until shutdown: wakes on every list write, after a
/// failed attempt's backoff, and every [`SWEEP_INTERVAL`] regardless. The
/// publisher is the one retry owner of a status list's signature.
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
