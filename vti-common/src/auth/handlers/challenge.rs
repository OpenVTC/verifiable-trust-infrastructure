//! Canonical `POST /auth/challenge` handler.
//!
//! Flow:
//! 1. Validate DID method (backend hook, default no-op).
//! 2. Resolve whether the subject has an effective ACL entry —
//!    which decides what this handler *does*, never what it
//!    *says*.
//! 3. For every subject, take the per-DID cap lock and read the
//!    subject's pending challenges. An enrolled subject with room
//!    under the cap gets a stored challenge: 32 random bytes (OS
//!    RNG, hex-encoded) and a `ChallengeSent` session. Any other
//!    subject — enrolled but at the cap, or with no effective
//!    entry — gets a **stateless** challenge of the same form
//!    ([`super::stateless`]): nothing refused, nothing evicted,
//!    nothing stored (VTI-SES-005, VTI-SES-007).
//! 4. Optional TEE attestation over the challenge (backend hook).
//! 5. Return the canonical `ChallengeResponse` either way.
//!
//! # Why an unenrolled subject is answered, not refused
//!
//! A challenge endpoint that refuses an unknown subject and
//! answers a known one is an enumeration oracle: anyone who can
//! guess or harvest identifiers learns which of them this node
//! holds authority for, which is the first step in targeting the
//! people behind them. The information is disclosed by the
//! *shape* of the answer, so no amount of care in the error
//! message removes it.
//!
//! So both subjects get a challenge of the same form. An
//! unenrolled subject's is stateless: `/auth/authenticate`
//! redeems it only for a response signed by the subject's key,
//! and then only if an effective entry exists by then — refusing
//! in the same terms it refuses every other pre-authentication
//! failure ([`crate::error::AppError`]'s `From<AuthError>` impl).
//!
//! What this deliberately does not spend: a stateless challenge
//! writes nothing, so the endpoint cannot be used to fill the
//! session store — with identifiers nobody enrolled, or with
//! challenges for one somebody did.
//!
//! # Why the cap neither refuses nor evicts
//!
//! Anyone can ask for a challenge for any subject. Refusing at the
//! cap told a prober the subject is enrolled; evicting the oldest
//! challenge let a prober cancel a login in progress. Beyond the
//! cap the subject is issued a stateless challenge instead, which
//! its own client redeems like any other.
//!
//! The paths spend the same work, so timing does not separate them
//! either (VTI-B143): all take the per-DID cap lock, read the
//! subject's pending challenges, mint and attest under it, and
//! where the stored path writes its session the stateless one
//! claims the session id it just minted (`take_session`) — on the
//! keyspace store a pass through the same write lock, finding
//! nothing. Store failures surface the same way on every path.
//!
//! The per-request log line an unenrolled subject leaves is bounded
//! by a process-wide windowed budget (VTI-B142); the request rate is
//! bounded by the per-address limits every transport applies.
//!
//! Implements VTI-SES-006 and VTI-SES-007 of the VTI
//! specification (<https://trustoverip.github.io/dtgwg-vti-spec/>).

use std::collections::HashMap;
use std::sync::{Arc, PoisonError, Weak};

use uuid::Uuid;
use vta_sdk::protocols::auth::{ChallengeResponse, epoch_to_rfc3339};

use crate::auth::AuthError;
use crate::auth::backend::{AuthAuditEvent, AuthBackend, ChallengeInput, SessionStore};
use crate::auth::session::{Session, SessionState, now_epoch};

/// Process a `/auth/challenge` request.
pub async fn handle_challenge<B: AuthBackend>(
    backend: &B,
    input: ChallengeInput,
) -> Result<ChallengeResponse, B::Error> {
    // ---- Gates: DID method, ACL ----

    backend.validate_did(&input.did).await?;

    // Decides what happens below, and nothing about the response. An
    // unenrolled subject is answered exactly as an enrolled one is; see the
    // module docs.
    let enrolled = backend.has_effective_entry(&input.did).await;

    // Both subjects take the per-DID cap lock and read the subject's pending
    // challenges; neither the lock wait nor the read depends on enrolment, so
    // neither tells a prober which it was (VTI-B143). The lock makes counting
    // and storing one step per subject, so two concurrent requests cannot both
    // see room for one more (VTI-SES-005). Minting and attestation happen
    // under it too, on every path, so no path is shorter than another.
    let limit = backend.max_pending_challenges_per_did();
    let cap = cap_lock(&input.did);
    let _cap = tokio::time::timeout(CAP_LOCK_WAIT, cap.lock())
        .await
        .map_err(|_| {
            AuthError::Internal(format!(
                "the per-DID challenge cap stayed busy for {CAP_LOCK_WAIT:?}"
            ))
        })?;

    // Stored only for an enrolled subject with room under its cap. Beyond the
    // cap — and for a subject with no effective entry — the challenge is
    // issued statelessly: nothing refused, nothing evicted, nothing stored
    // until a response that verifies redeems it (VTI-SES-005, VTI-SES-007).
    let stateful = if enrolled {
        limit == 0 || has_room_for_challenge(backend, &input.did, limit).await?
    } else {
        if limit > 0 {
            read_pending_challenges(backend, &input.did).await?;
        }
        false
    };

    // ---- Mint challenge + optional TEE attestation ----

    let created_at = now_epoch();
    let (session_id, challenge) = if stateful {
        let mut bytes = [0u8; 32];
        rand::fill(&mut bytes);
        (Uuid::new_v4().to_string(), hex::encode(bytes))
    } else {
        let issued = super::stateless::issue(
            &input.did,
            created_at,
            input.session_pubkey_b58btc.as_deref(),
        );
        (issued.session_id, issued.challenge)
    };
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(&challenge, &mut bytes)
        .map_err(|e| AuthError::Internal(format!("challenge is not 32 hex bytes: {e}")))?;

    let attestation = backend.attest_challenge(&bytes).await?;

    // ---- Persist session ----

    let session = Session {
        session_id: session_id.clone(),
        did: input.did,
        challenge: challenge.clone(),
        state: SessionState::ChallengeSent,
        created_at,
        last_seen: created_at,
        refresh_token: None,
        refresh_expires_at: None,
        tee_attested: attestation.attested,
        amr: Vec::new(),
        acr: String::new(),
        acr_expires_at: None,
        token_id: None,
        session_pubkey_b58btc: input.session_pubkey_b58btc,
        not_after: None,
    };

    if stateful {
        backend
            .sessions()
            .store_session(&session)
            .await
            .map_err(|e| AuthError::Internal(format!("store_session failed: {e:?}")))?;
    } else {
        // Equivalent work, nothing persisted (VTI-B143). A claim of the
        // session id just minted: on the keyspace store that is a pass through
        // the same write lock `store_session` takes, and it finds nothing,
        // because no row is ever stored under a stateless id. Store errors
        // surface exactly as they do on the stored path, so an outage is not
        // an oracle either.
        backend
            .sessions()
            .take_session(&session_id)
            .await
            .map_err(|e| AuthError::Internal(format!("take_session failed: {e:?}")))?;
    }

    if enrolled {
        if !stateful {
            tracing::debug!(
                did = %vta_sdk::untrusted_text::sanitize_display_bounded(&session.did, 128),
                limit,
                "per-DID challenge cap reached — issued a stateless challenge (VTI-SES-005)"
            );
        }
        backend.audit(AuthAuditEvent::ChallengeIssued {
            did: &session.did,
            session_id: &session_id,
        });
    } else {
        warn_unenrolled(&session.did);
    }

    Ok(ChallengeResponse {
        challenge,
        session_id,
        expires_at: epoch_to_rfc3339(created_at.saturating_add(backend.challenge_ttl())),
        tee_attestation: attestation.report,
    })
}

/// The enrolled path's pending-challenge read, with the result discarded: an
/// unenrolled subject pays for the same read (VTI-B143).
async fn read_pending_challenges<B: AuthBackend>(backend: &B, did: &str) -> Result<(), B::Error> {
    let sessions = backend.sessions();
    let listed = sessions
        .pending_challenges(did)
        .await
        .map_err(|e| AuthError::Internal(format!("pending_challenges failed: {e:?}")))?;
    if listed.is_none() {
        sessions
            .count_pending_challenges(did)
            .await
            .map_err(|e| AuthError::Internal(format!("count_pending_challenges failed: {e:?}")))?;
    }
    Ok(())
}

/// Window over which [`UNENROLLED_WARNINGS`] counts, in seconds.
const UNENROLLED_WARN_WINDOW_SECS: u64 = 60;

/// Unenrolled-subject warnings logged one by one per window; the rest of the
/// window's are counted and reported in one line when it closes (VTI-B142).
const UNENROLLED_WARN_BUDGET: u32 = 32;

/// Process-wide budget for the one thing an unenrolled challenge leaves
/// behind: its log line (VTI-B142).
///
/// It bounds the log, not the answer. Refusing an unenrolled subject past a cap
/// would answer it differently from an enrolled one, which is the enumeration
/// oracle the module docs close (VTI-B143); the per-address budgets on every
/// transport (REST `Limiter::Auth`, DIDComm/TSP
/// `operation_rate_limit_unauthenticated_per_sec`) bound the request rate, and
/// an unenrolled challenge persists nothing to grow.
static UNENROLLED_WARNINGS: std::sync::Mutex<WarnBudget> = std::sync::Mutex::new(WarnBudget {
    window_start: 0,
    logged: 0,
    suppressed: 0,
});

/// A fixed-window log budget: `budget` admitted per window, the rest counted.
#[derive(Debug)]
struct WarnBudget {
    window_start: u64,
    logged: u32,
    suppressed: u64,
}

/// What [`WarnBudget::admit`] decided for one event.
#[derive(Debug, PartialEq, Eq)]
struct WarnDecision {
    /// Log this event on its own line.
    log: bool,
    /// Events the window that just closed suppressed, to report once.
    closed_window_suppressed: u64,
}

impl WarnBudget {
    fn admit(&mut self, now: u64, window: u64, budget: u32) -> WarnDecision {
        let mut closed_window_suppressed = 0;
        if now.saturating_sub(self.window_start) >= window || now < self.window_start {
            closed_window_suppressed = self.suppressed;
            self.window_start = now;
            self.logged = 0;
            self.suppressed = 0;
        }
        let log = self.logged < budget;
        if log {
            self.logged += 1;
        } else {
            self.suppressed = self.suppressed.saturating_add(1);
        }
        WarnDecision {
            log,
            closed_window_suppressed,
        }
    }
}

/// Log a challenge for a subject with no effective ACL entry, within
/// [`UNENROLLED_WARNINGS`]' budget.
///
/// Not an audit event: nothing was granted, and an operator paging through
/// `ChallengeIssued` rows should not find entries for subjects that hold no
/// authority. It is a warning because a run of these is what identifier
/// probing looks like — which the windowed summary still shows, at one line
/// per window rather than one per request.
fn warn_unenrolled(did: &str) {
    let decision = UNENROLLED_WARNINGS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .admit(
            now_epoch(),
            UNENROLLED_WARN_WINDOW_SECS,
            UNENROLLED_WARN_BUDGET,
        );
    if decision.closed_window_suppressed > 0 {
        tracing::warn!(
            suppressed = decision.closed_window_suppressed,
            window_secs = UNENROLLED_WARN_WINDOW_SECS,
            "further auth challenges for subjects with no effective ACL entry were answered \
             in the last window and not logged individually"
        );
    }
    if decision.log {
        // The DID is unauthenticated caller input: escaped and bounded so it
        // cannot forge a log line or inflate the record (VTI-B144).
        tracing::warn!(
            did = %vta_sdk::untrusted_text::sanitize_display_bounded(did, 128),
            "auth challenge requested for a subject with no effective ACL entry — \
             answered with a stateless challenge, nothing persisted"
        );
    }
}

/// Locks serialising the per-DID cap, one per subject while it is in use.
///
/// One per DID, not striped, so a slow store call for one subject never holds
/// up another's challenge. The map keeps only weak references: a subject's
/// lock is dropped with its last holder, and the dead entries are cleared
/// whenever a new one is made, so the map stays the size of the challenges in
/// flight.
///
/// In-process, so the cap is exact for a session store one process owns, as
/// VTA and VTC stores are (embedded fjall, or the enclave's vsock store). A
/// store shared by several processes would need the cap held by the store
/// itself.
static CAP_LOCKS: std::sync::LazyLock<
    std::sync::Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>,
> = std::sync::LazyLock::new(Default::default);

/// Longest a challenge request waits for the subject's cap lock. The lock is
/// held across store calls (list, attest, store) — local, but in an enclave a
/// vsock round trip each — so a waiter gives up rather than queueing behind a
/// wedged store indefinitely (R1.3).
const CAP_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

fn cap_lock(did: &str) -> Arc<tokio::sync::Mutex<()>> {
    let mut locks = CAP_LOCKS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(lock) = locks.get(did).and_then(Weak::upgrade) {
        return lock;
    }
    locks.retain(|_, lock| lock.strong_count() > 0);
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(did.to_owned(), Arc::downgrade(&lock));
    lock
}

/// Whether `did` has room under the per-DID cap (VTI-SES-005) for one more
/// stored challenge. Its expired challenges are no longer outstanding
/// (VTI-SES-003): they do not count, and are discarded here. A live challenge
/// is never evicted — a subject at the cap is issued a stateless challenge
/// instead (see [`super::stateless`]), so a stranger naming the subject's DID
/// cannot cancel a login in progress, and nothing about the cap is refused.
async fn has_room_for_challenge<B: AuthBackend>(
    backend: &B,
    did: &str,
    limit: usize,
) -> Result<bool, B::Error> {
    let sessions = backend.sessions();
    let Some(pending) = sessions
        .pending_challenges(did)
        .await
        .map_err(|e| AuthError::Internal(format!("pending_challenges failed: {e:?}")))?
    else {
        let pending = sessions
            .count_pending_challenges(did)
            .await
            .map_err(|e| AuthError::Internal(format!("count_pending_challenges failed: {e:?}")))?;
        return Ok(pending < limit);
    };

    let now = now_epoch();
    let ttl = backend.challenge_ttl();
    let (expired, live): (Vec<_>, Vec<_>) = pending
        .into_iter()
        .partition(|s| now.saturating_sub(s.created_at) > ttl);
    for s in &expired {
        sessions
            .delete_session(&s.session_id)
            .await
            .map_err(|e| AuthError::Internal(format!("delete_session failed: {e:?}")))?;
    }
    Ok(live.len() < limit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::backend::{RoleResolution, SessionStore};
    use crate::auth::handlers::store::KeyspaceSessionStore;
    use crate::error::AppError;
    use async_trait::async_trait;
    use std::sync::{Arc, Mutex};

    /// Records what was written so a test can assert that nothing was.
    #[derive(Default)]
    struct RecordingStore {
        stored: Mutex<Vec<Session>>,
        /// Pending-challenge reads, in either form.
        pending_reads: std::sync::atomic::AtomicUsize,
        /// Session ids claimed with `take_session`.
        claimed: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl SessionStore for RecordingStore {
        type Error = AppError;
        async fn store_session(&self, s: &Session) -> Result<(), AppError> {
            self.stored.lock().unwrap().push(s.clone());
            Ok(())
        }
        async fn get_session(&self, _: &str) -> Result<Option<Session>, AppError> {
            Ok(None)
        }
        async fn delete_session(&self, _: &str) -> Result<(), AppError> {
            Ok(())
        }
        async fn store_refresh_index(&self, _: &str, _: &str) -> Result<(), AppError> {
            unreachable!()
        }
        async fn take_session_id_by_refresh(&self, _: &str) -> Result<Option<String>, AppError> {
            unreachable!()
        }
        async fn count_pending_challenges(&self, _: &str) -> Result<usize, AppError> {
            self.pending_reads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self.stored.lock().unwrap().len())
        }
        async fn take_session(&self, id: &str) -> Result<Option<Session>, AppError> {
            self.claimed.lock().unwrap().push(id.to_owned());
            Ok(None)
        }
    }

    /// `Acl::Present` enrols the subject; `Absent` has no entry for it;
    /// `Broken` fails the way a store outage does.
    #[derive(Clone, Copy)]
    enum Acl {
        Present,
        Absent,
        Broken,
    }

    struct MockBackend<S = RecordingStore> {
        store: S,
        acl: Acl,
        audited: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl<S: SessionStore<Error = AppError> + Send + Sync + 'static> AuthBackend for MockBackend<S> {
        type Store = S;
        type Error = AppError;
        type Role = String;

        fn sessions(&self) -> &S {
            &self.store
        }

        #[allow(clippy::too_many_arguments)]
        async fn mint_access_token(
            &self,
            _subject: &str,
            _session_id: &str,
            _role: &String,
            _contexts: &[String],
            _amr: &[String],
            _acr: &str,
            _tee_attested: bool,
            _ttl_secs: u64,
            _jti: &str,
        ) -> Result<String, AppError> {
            unreachable!("challenge never mints a token")
        }

        async fn check_acl(&self, _did: &str) -> Result<RoleResolution<String>, AppError> {
            match self.acl {
                Acl::Present => Ok(RoleResolution {
                    role: "reader".to_string(),
                    contexts: vec![],
                }),
                Acl::Absent => Err(AuthError::Forbidden.into()),
                Acl::Broken => Err(AppError::Internal("acl keyspace unavailable".into())),
            }
        }

        fn challenge_ttl(&self) -> u64 {
            60
        }
        fn access_token_ttl(&self) -> u64 {
            900
        }
        fn refresh_token_ttl(&self) -> u64 {
            86_400
        }

        fn audit(&self, event: AuthAuditEvent<'_>) {
            if let AuthAuditEvent::ChallengeIssued { did, .. } = event {
                self.audited.lock().unwrap().push(did.to_string());
            }
        }
    }

    fn backend(acl: Acl) -> MockBackend {
        MockBackend {
            store: RecordingStore::default(),
            acl,
            audited: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn input(did: &str) -> ChallengeInput {
        ChallengeInput {
            did: did.to_string(),
            session_pubkey_b58btc: None,
        }
    }

    #[tokio::test]
    async fn an_enrolled_subject_gets_a_persisted_session() {
        let b = backend(Acl::Present);
        let resp = handle_challenge(&b, input("did:key:zEnrolled"))
            .await
            .unwrap();

        assert_eq!(b.store.stored.lock().unwrap().len(), 1);
        assert_eq!(b.audited.lock().unwrap().as_slice(), ["did:key:zEnrolled"]);
        assert_eq!(resp.challenge.len(), 64, "32 bytes, hex-encoded");
    }

    /// VTI-SES-007. The response must not distinguish a subject this node
    /// holds authority for from one it has never heard of.
    #[tokio::test]
    async fn an_unenrolled_subject_gets_a_challenge_and_nothing_is_persisted() {
        let b = backend(Acl::Absent);
        let resp = handle_challenge(&b, input("did:key:zStranger"))
            .await
            .expect("an unenrolled subject is answered, not refused");

        assert!(
            b.store.stored.lock().unwrap().is_empty(),
            "a subject with no entry must not be able to fill the session store"
        );
        assert!(
            b.audited.lock().unwrap().is_empty(),
            "nothing was granted, so nothing belongs in the challenge-issued trail"
        );
        assert_eq!(resp.challenge.len(), 64);
    }

    /// The property is about the *shape* of the answer, so assert on the
    /// shape rather than on either branch's internals.
    #[tokio::test]
    async fn the_two_answers_are_indistinguishable() {
        let enrolled = handle_challenge(&backend(Acl::Present), input("did:key:zEnrolled"))
            .await
            .unwrap();
        let stranger = handle_challenge(&backend(Acl::Absent), input("did:key:zStranger"))
            .await
            .unwrap();

        assert_eq!(enrolled.challenge.len(), stranger.challenge.len());
        assert_eq!(
            enrolled.session_id.len(),
            stranger.session_id.len(),
            "both are UUIDs"
        );
        assert_eq!(
            enrolled.tee_attestation.is_some(),
            stranger.tee_attestation.is_some(),
            "attestation is performed for both, or the answer says which is which"
        );
        assert!(!enrolled.expires_at.is_empty() && !stranger.expires_at.is_empty());
        assert_ne!(
            enrolled.challenge, stranger.challenge,
            "each challenge is freshly minted"
        );
    }

    /// A store outage must not become an oracle either: it reads as absent,
    /// and the real error surfaces at authenticate, where the caller has
    /// already proven control of the DID.
    #[tokio::test]
    async fn a_broken_acl_store_does_not_disclose_itself() {
        let b = backend(Acl::Broken);
        let resp = handle_challenge(&b, input("did:key:zEnrolled"))
            .await
            .unwrap();

        assert_eq!(resp.challenge.len(), 64);
        assert!(b.store.stored.lock().unwrap().is_empty());
    }

    /// VTI-B143: an unenrolled subject does the enrolled path's store work —
    /// the same pending read, and a store pass in place of the session write
    /// (an empty claim of the id it was handed) — and still persists nothing.
    #[tokio::test]
    async fn vti_b143_an_unenrolled_subject_does_equivalent_store_work() {
        use std::sync::atomic::Ordering::SeqCst;
        let enrolled = backend(Acl::Present);
        handle_challenge(&enrolled, input("did:key:zEnrolled"))
            .await
            .unwrap();
        let stranger = backend(Acl::Absent);
        let resp = handle_challenge(&stranger, input("did:key:zStranger"))
            .await
            .unwrap();

        assert_eq!(
            enrolled.store.pending_reads.load(SeqCst),
            stranger.store.pending_reads.load(SeqCst),
            "the same pending-challenge read on both paths"
        );
        assert_eq!(stranger.store.pending_reads.load(SeqCst), 1);
        assert_eq!(
            *stranger.store.claimed.lock().unwrap(),
            vec![resp.session_id],
            "the store pass in place of the write claims the minted id"
        );
        assert!(stranger.store.stored.lock().unwrap().is_empty());
        assert!(enrolled.store.claimed.lock().unwrap().is_empty());
    }

    /// VTI-B143: a claim on the keyspace store finds nothing for the fresh id,
    /// so the decoy pass leaves the store as it found it.
    #[tokio::test]
    async fn vti_b143_the_decoy_pass_leaves_the_keyspace_store_empty() {
        let (b, _dir) = keyspace_backend(Acl::Absent);
        let resp = handle_challenge(&b, input("did:key:zStranger"))
            .await
            .unwrap();
        assert!(
            b.store
                .get_session(&resp.session_id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(outstanding(&b, "did:key:zStranger").await.is_empty());
    }

    /// VTI-B142: the unenrolled-subject log is bounded per window, and the
    /// window that closes reports what it held back exactly once.
    #[test]
    fn vti_b142_unenrolled_warnings_are_budgeted_per_window() {
        let mut budget = WarnBudget {
            window_start: 0,
            logged: 0,
            suppressed: 0,
        };
        let admitted = (0..10).filter(|_| budget.admit(1_000, 60, 3).log).count();
        assert_eq!(admitted, 3, "only the budget is logged one by one");
        assert_eq!(budget.suppressed, 7);

        // Still inside the window: nothing to report yet, still suppressed.
        assert_eq!(
            budget.admit(1_059, 60, 3),
            WarnDecision {
                log: false,
                closed_window_suppressed: 0
            }
        );
        // The next window opens: the closed one's count is reported once, and
        // the budget is fresh.
        assert_eq!(
            budget.admit(1_060, 60, 3),
            WarnDecision {
                log: true,
                closed_window_suppressed: 8
            }
        );
        assert_eq!(budget.admit(1_061, 60, 3).closed_window_suppressed, 0);
        // A clock that steps back opens a window rather than wedging the budget.
        assert!(budget.admit(10, 60, 3).log);
    }

    // ── Per-DID cap (VTI-SES-003, VTI-SES-005, VTI-SES-007) ─────────

    fn keyspace_backend(acl: Acl) -> (MockBackend<KeyspaceSessionStore>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = crate::store::Store::open(&crate::config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .expect("open store");
        let sessions = KeyspaceSessionStore::new(store.keyspace("sessions").expect("keyspace"));
        let b = MockBackend {
            store: sessions,
            acl,
            audited: Arc::new(Mutex::new(Vec::new())),
        };
        (b, dir)
    }

    fn challenge_row(session_id: &str, did: &str, created_at: u64) -> Session {
        Session {
            session_id: session_id.into(),
            did: did.into(),
            challenge: "00".into(),
            state: SessionState::ChallengeSent,
            created_at,
            last_seen: created_at,
            refresh_token: None,
            refresh_expires_at: None,
            tee_attested: false,
            amr: vec![],
            acr: String::new(),
            acr_expires_at: None,
            token_id: None,
            session_pubkey_b58btc: None,
            not_after: None,
        }
    }

    async fn outstanding(b: &MockBackend<KeyspaceSessionStore>, did: &str) -> Vec<String> {
        b.store
            .pending_challenges(did)
            .await
            .unwrap()
            .expect("the keyspace store lists challenges")
            .into_iter()
            .map(|s| s.session_id)
            .collect()
    }

    /// VTI-SES-005: at the cap a challenge is neither refused nor evicts one
    /// already issued. It is issued statelessly — stored nowhere, redeemable
    /// by its subject — and every stored challenge is still outstanding.
    #[tokio::test]
    async fn vti_ses_005_at_the_cap_a_challenge_is_stateless_not_refused_or_evicting() {
        let (b, _dir) = keyspace_backend(Acl::Present);
        let did = "did:key:zRetrying";
        let limit = b.max_pending_challenges_per_did();
        let mut issued = Vec::new();
        for _ in 0..=limit {
            let resp = handle_challenge(&b, input(did))
                .await
                .expect("a challenge is never refused at the cap");
            issued.push(resp);
        }

        let mut left = outstanding(&b, did).await;
        left.sort();
        let mut first: Vec<String> = issued[..limit]
            .iter()
            .map(|r| r.session_id.clone())
            .collect();
        first.sort();
        assert_eq!(left, first, "nothing issued within the cap was evicted");

        let beyond = &issued[limit];
        assert!(
            b.store
                .get_session(&beyond.session_id)
                .await
                .unwrap()
                .is_none(),
            "the challenge beyond the cap is not stored"
        );
        assert_eq!(beyond.challenge.len(), 64, "same form as a stored one");
        assert!(
            Uuid::parse_str(&beyond.session_id).is_ok_and(|u| u.get_version_num() == 4),
            "a version-4 UUID like a stored one"
        );
        assert!(
            super::super::stateless::verify(&beyond.session_id, &beyond.challenge, did, None)
                .is_some(),
            "and redeemable by its subject"
        );
    }

    /// VTI-SES-005: a full cap of older live challenges stays intact.
    #[tokio::test]
    async fn vti_ses_005_no_outstanding_challenge_is_evicted() {
        let (b, _dir) = keyspace_backend(Acl::Present);
        let did = "did:key:zOrdered";
        let now = now_epoch();
        let limit = b.max_pending_challenges_per_did();
        for i in 0..limit {
            let at = now - (limit - i) as u64;
            b.store
                .store_session(&challenge_row(&format!("c-{i}"), did, at))
                .await
                .unwrap();
        }

        handle_challenge(&b, input(did)).await.unwrap();

        let left = outstanding(&b, did).await;
        assert_eq!(left.len(), limit, "{left:?}");
        assert!(left.contains(&"c-0".to_string()), "{left:?}");
    }

    /// An expired challenge is not outstanding (VTI-SES-003), so it neither
    /// counts against the cap nor survives the next request.
    #[tokio::test]
    async fn expired_challenges_are_discarded_and_do_not_count() {
        let (b, _dir) = keyspace_backend(Acl::Present);
        let did = "did:key:zStale";
        let stale_at = now_epoch() - b.challenge_ttl() - 1;
        for i in 0..b.max_pending_challenges_per_did() {
            b.store
                .store_session(&challenge_row(&format!("stale-{i}"), did, stale_at))
                .await
                .unwrap();
        }

        let resp = handle_challenge(&b, input(did)).await.unwrap();

        assert_eq!(outstanding(&b, did).await, [resp.session_id]);
    }

    /// VTI-SES-007: past the cap, an enrolled subject is answered exactly as
    /// an unenrolled one is — with a challenge.
    #[tokio::test]
    async fn the_cap_does_not_disclose_enrolment() {
        for acl in [Acl::Present, Acl::Absent] {
            let (b, _dir) = keyspace_backend(acl);
            for _ in 0..=b.max_pending_challenges_per_did() {
                let resp = handle_challenge(&b, input("did:key:zProbed")).await;
                assert!(resp.is_ok(), "never refused, enrolled or not");
            }
        }
    }

    /// VTI-SES-005 under concurrency: requests that arrive together, one
    /// below the cap, must not each see room for one more.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_requests_cannot_overshoot_the_cap() {
        let (b, _dir) = keyspace_backend(Acl::Present);
        let b = Arc::new(b);
        let did = "did:key:zConcurrent";
        let limit = b.max_pending_challenges_per_did();
        let now = now_epoch();
        for i in 0..limit - 1 {
            b.store
                .store_session(&challenge_row(&format!("seed-{i}"), did, now))
                .await
                .unwrap();
        }

        let requests: Vec<_> = (0..8)
            .map(|_| {
                let b = Arc::clone(&b);
                tokio::spawn(async move { handle_challenge(&*b, input(did)).await })
            })
            .collect();
        for r in requests {
            r.await.unwrap().expect("never refused at the cap");
        }

        assert_eq!(outstanding(&b, did).await.len(), limit);
    }

    /// A store that cannot list a subject's challenges counts them, and at
    /// the cap still answers — statelessly — rather than refusing
    /// (VTI-SES-005).
    #[tokio::test]
    async fn vti_ses_005_a_store_that_cannot_list_challenges_does_not_refuse_at_the_cap() {
        let b = backend(Acl::Present);
        let limit = b.max_pending_challenges_per_did();
        for _ in 0..limit {
            handle_challenge(&b, input("did:key:zLegacy"))
                .await
                .unwrap();
        }
        handle_challenge(&b, input("did:key:zLegacy"))
            .await
            .expect("not refused at the cap");
        assert_eq!(
            b.store.stored.lock().unwrap().len(),
            limit,
            "the challenge beyond the cap is not stored"
        );
    }
}
