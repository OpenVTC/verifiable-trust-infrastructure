use crate::error::AppError;
use crate::store::{Batch, KeyspaceHandle, RawKvPair, ScanOpts, ScanPager};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::debug;

/// Session lifecycle state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum SessionState {
    ChallengeSent,
    Authenticated,
}

/// A session record stored in fjall under `session:{session_id}`.
///
/// `Debug` is hand-written below to redact the `refresh_token`. The raw
/// derive would render it inline — any `tracing::debug!("{session:?}")`,
/// panic backtrace, or `dbg!()` call holding a `Session` would otherwise
/// exfiltrate a bearer-equivalent secret to logs.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub session_id: String,
    pub did: String,
    pub challenge: String,
    pub state: SessionState,
    pub created_at: u64,
    /// Wall-clock epoch seconds of the most recent authenticated request on
    /// this session. Intrinsic-sender (DIDComm/TSP) sessions carry no refresh
    /// token, so this drives their idle-TTL expiry in
    /// [`cleanup_expired_sessions`]. REST sessions set it too but are bounded
    /// by `refresh_expires_at`. `#[serde(default)]` so rows written before this
    /// field existed deserialise with `0`; the sweeper falls back to
    /// `created_at` in that case.
    #[serde(default)]
    pub last_seen: u64,
    pub refresh_token: Option<String>,
    pub refresh_expires_at: Option<u64>,
    /// Whether the **challenge issued for this session** was accompanied
    /// by a successful TEE attestation. Distinct from "this VTA was built
    /// with the TEE feature": a TEE binary running in `TeeMode::Optional`
    /// can serve unattested challenges when the provider errors out, and
    /// the resulting JWT must reflect that.
    ///
    /// `#[serde(default)]` so older session records (written before this
    /// field existed) deserialize as `false` — the conservative default.
    #[serde(default)]
    pub tee_attested: bool,
    /// AAL claims persisted across token rotation. Mirrors the JWT's
    /// `amr` / `acr` so [`/auth/refresh`] mints a new access token at
    /// the same authentication-method-references and assurance level
    /// the session was last issued at. Without this, a session that
    /// was step-upped to `aal2` would be silently dropped back to
    /// `aal1` on every 15-minute refresh.
    ///
    /// `#[serde(default)]` on both: a session row written before this
    /// field landed deserialises with empty vectors / empty string,
    /// which the refresh handler treats as "unknown AAL — fall back
    /// to `aal1`". Same behaviour as pre-migration; the holder can
    /// re-step-up if needed.
    #[serde(default)]
    pub amr: Vec<String>,
    #[serde(default)]
    pub acr: String,
    /// Epoch-seconds deadline after which a step-up elevation lapses. Set when
    /// a step-up ceremony elevates the session; `None` for a session that was
    /// never stepped up.
    ///
    /// This — not `acr` — is what "a second factor was confirmed **just now**"
    /// means. `acr` records the level the session *reached* and stays there for
    /// its whole life (a passkey sign-in is `aal2` from its first request, and
    /// refresh preserves it), so it cannot express freshness on its own.
    ///
    /// Read by both transports, in the shape each needs:
    /// - **Intrinsic-sender (DIDComm/TSP)** — [`resolve_did_session`] reads
    ///   `acr` off this row on every message, so it rewrites the row via
    ///   [`Session::downgrade_lapsed_elevation`] once the window closes.
    /// - **REST** — [`StepUpAuth`](crate::auth::extractor::StepUpAuth) reads the
    ///   deadline directly via [`Session::elevation_active`], so a stale `acr`
    ///   on the row can never satisfy the gate and there is nothing to rewrite.
    ///   `acr` is left alone, which keeps a passkey login honestly reported as
    ///   `aal2` rather than being downgraded below the level it logged in at.
    ///
    /// `#[serde(default)]` for back-compat with pre-existing rows — which
    /// deserialise as "never stepped up", the fail-closed reading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr_expires_at: Option<u64>,
    /// JWT `jti` rotation pin. Set per-token-issue so old JWTs are
    /// immediately invalidated when a new token is minted for the
    /// same session — the `AuthClaims` extractor compares the JWT's
    /// `jti` against this field and rejects mismatches.
    ///
    /// `None` for a session that issued no token (an intrinsic-sender one, or
    /// a row from before this field): the extractor then admits no token.
    /// `#[skip_serializing_if = "Option::is_none"]`
    /// keeps the field out of the serialised form when unused so
    /// existing storage rows do not gain a `token_id: null` column.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
    /// Ephemeral session pubkey for Data Integrity proof binding
    /// (`eddsa-jcs-2022`). Ed25519 multikey, base58btc with the
    /// `z` prefix (e.g. `z6MkfBwQrx…`). The corresponding
    /// `did:key:<this>` is the verificationMethod the holder uses
    /// when signing trust-task envelopes for this session.
    ///
    /// `None` for clients that did not register a session pubkey;
    /// REQUIRED-spec dispatch then rejects proofless envelopes per
    /// the trust-task framework's IS_PROOF_REQUIRED gate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_pubkey_b58btc: Option<String>,
    /// Absolute epoch-seconds end of this session, past which it cannot be
    /// renewed however recently its refresh token was rotated.
    ///
    /// Set when the session was issued under a bound its subject approved —
    /// a wallet sign-in's grant `notAfter` (`auth/oob/*`) — so that the
    /// approval, not the refresh cadence, decides how long the session
    /// lives. [`crate::auth::handlers::handle_refresh`] clamps every rotated
    /// access and refresh expiry to it and refuses a refresh once it has
    /// passed ([`crate::auth::AuthError::RefreshTokenExpired`]).
    ///
    /// `None` is the sliding behaviour every other session has: each refresh
    /// extends it by the refresh TTL. `#[serde(default)]` so a row written
    /// before this field existed loads as `None` — the behaviour it was
    /// issued under — and `skip_serializing_if` keeps unbounded rows
    /// byte-identical to what they were.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<u64>,
}

impl Session {
    /// `at`, brought forward to this session's [`not_after`](Self::not_after)
    /// if it would otherwise fall after it. Unchanged for an unbounded
    /// session.
    pub fn clamp_to_end(&self, at: u64) -> u64 {
        self.not_after.map_or(at, |end| at.min(end))
    }

    /// Whether this session's absolute end has been reached at `now`. Always
    /// `false` for an unbounded session. At the end itself the session is
    /// over: a renewal then could only mint a token that is already expired.
    pub fn past_end(&self, now: u64) -> bool {
        self.not_after.is_some_and(|end| now >= end)
    }

    /// Whether a step-up elevation is **currently live** on this session.
    ///
    /// True only when [`acr_expires_at`](Self::acr_expires_at) names a deadline
    /// that has not yet passed. An absent deadline is *not* a live elevation —
    /// it means this session was never stepped up (a passkey *login*, for
    /// instance, is `aal2` from its first request and carries no window). Gates
    /// that need "a second factor was confirmed **for this operation, just
    /// now**" must consult this rather than `acr`, which stays elevated for the
    /// whole session and therefore cannot express freshness.
    ///
    /// Fails closed: an unknown elevation time never reads as a recent one.
    pub fn elevation_active(&self, now: u64) -> bool {
        self.acr_expires_at.is_some_and(|deadline| now < deadline)
    }

    /// The factors and level this session stands at, at `now`: what a request
    /// made on it may be judged by.
    ///
    /// A step-up counts only while its window is open. Once it has lapsed the
    /// session stands at `aal1` with the factor it signed in with (a step-up
    /// appends its own), whatever level it signed in at: the row does not
    /// record that, and another step-up restores it.
    pub fn aal_at(&self, now: u64) -> (Vec<String>, String) {
        if self.acr_expires_at.is_some() && !self.elevation_active(now) {
            let signed_in_with = self.amr.iter().take(1).cloned().collect();
            return (signed_in_with, "aal1".to_string());
        }
        (self.amr.clone(), self.acr.clone())
    }

    /// Drop a **lapsed** step-up elevation back to the un-elevated baseline,
    /// reporting whether anything changed.
    ///
    /// Used by the intrinsic-sender resolver ([`resolve_did_session`]), where
    /// `acr` is read straight off this row on every message and so must be
    /// rewritten once the window closes. REST callers do not need this: their
    /// gate ([`StepUpAuth`](crate::auth::extractor::StepUpAuth)) reads the
    /// deadline itself, so a stale `acr` on the row can never satisfy it.
    ///
    /// The baseline is the single `did` factor at `aal1` — the level every
    /// intrinsic-sender session starts at in [`resolve_did_session`].
    pub fn downgrade_lapsed_elevation(&mut self, now: u64) -> bool {
        match self.acr_expires_at {
            Some(deadline) if now >= deadline => {
                self.acr = "aal1".to_string();
                self.acr_expires_at = None;
                self.amr = vec!["did".to_string()];
                true
            }
            _ => false,
        }
    }

    /// Drop a step-up elevation this session reached **without** a passkey
    /// factor, reporting whether anything changed.
    ///
    /// Called when a passkey verification method is registered for this
    /// session's subject: from that moment `auth/step-up/approve-response`'s
    /// handler requires a passkey assertion for the subject and no longer
    /// accepts the did-signed gate, so a live elevation obtained via
    /// did-signed no longer reflects an assurance level the subject can still
    /// re-prove on demand. A live elevation is `acr_expires_at.is_some()` (see
    /// its doc); one already carrying `"passkey"` in `amr` is left alone — it
    /// was obtained the way the subject must now always use.
    ///
    /// Same un-elevated baseline as [`Self::downgrade_lapsed_elevation`].
    pub fn clear_non_passkey_elevation(&mut self) -> bool {
        if self.acr_expires_at.is_none() || self.amr.iter().any(|m| m == "passkey") {
            return false;
        }
        self.acr = "aal1".to_string();
        self.acr_expires_at = None;
        self.amr = vec!["did".to_string()];
        true
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("session_id", &self.session_id)
            .field("did", &self.did)
            .field("challenge", &"<redacted>")
            .field("state", &self.state)
            .field("created_at", &self.created_at)
            .field("last_seen", &self.last_seen)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("refresh_expires_at", &self.refresh_expires_at)
            .field("tee_attested", &self.tee_attested)
            .field("amr", &self.amr)
            .field("acr", &self.acr)
            .field("acr_expires_at", &self.acr_expires_at)
            .field("token_id", &self.token_id.as_ref().map(|_| "<redacted>"))
            .field("session_pubkey_b58btc", &self.session_pubkey_b58btc)
            .field("not_after", &self.not_after)
            .finish()
    }
}

fn session_key(session_id: &str) -> String {
    format!("session:{session_id}")
}

/// Key the refresh-token reverse-index by SHA-256 of the token rather
/// than the token itself. An attacker with raw read access to the
/// sessions keyspace (storage dump, vsock proxy compromise) sees only
/// hashes, not live tokens. The lookup path hashes the presented token
/// before probing the store.
///
/// Hash length (32 bytes → 64 hex chars) is fine for collision
/// resistance; UUIDv4 refresh tokens have 122 bits of entropy, so
/// pre-image resistance is what we rely on here, not second-preimage.
fn refresh_key(token: &str) -> String {
    format!("refresh:{}", refresh_token_hash(token))
}

/// Key for the hash of the refresh token a session currently issues.
///
/// The authority on which token is live, and deliberately **not** a field
/// of the session row. Writers read-modify-write that row
/// (`resolve_did_session` on every DIDComm/TSP message, `touch_last_seen`,
/// step-up) and write back whatever `refresh_token` they read. Those now go
/// through [`update_session_with`], which refuses a stale write, but
/// [`update_session`] is still a blind overwrite — and a rotation that lands
/// between a blind writer's read and its write is silently reverted in the
/// row. Only issuing a token writes this key ([`start_session`],
/// [`rotate_session`], [`store_refresh_index`]), so nothing can put an older
/// token back.
///
/// The prefix must not start with `refresh:` or `session:`, which are
/// swept as index entries and session rows respectively.
fn current_refresh_key(session_id: &str) -> String {
    format!("refresh-current:{session_id}")
}

/// SHA-256 (lowercase hex) of a refresh token.
///
/// The one-way handle used wherever a refresh token has to be
/// *recognised* without being *stored*: the reverse-index key
/// ([`refresh_key`]), the tombstone key ([`rotated_key`]), and
/// [`RefreshTombstone::successor_hash`].
pub fn refresh_token_hash(token: &str) -> String {
    hex_lower(&Sha256::digest(token.as_bytes()))
}

/// Key for the tombstone of a refresh token this node rotated out.
///
/// Deliberately a *separate* prefix from [`refresh_key`] rather than a
/// flag on the same row: the live index is claimed-and-deleted
/// atomically ([`take_session_id_by_refresh`]), and the tombstone has
/// to survive that deletion — it is the only record that a presented
/// token was ever ours, which is the whole basis for telling a replay
/// apart from a stranger's guess.
fn rotated_key(token: &str) -> String {
    format!("rotated:{}", refresh_token_hash(token))
}

/// Prefix of the per-DID pending-challenge index: one entry per
/// `ChallengeSent` row of `did`, so its outstanding challenges are listed
/// without scanning every `session:` row.
///
/// The DID is hashed because DIDs contain `:` — unhashed, the prefix for
/// `did:web:a` would also match `did:web:a:b`'s entries. Must not start with
/// `session:` or `refresh:`, which are swept as rows and index entries.
fn pending_challenge_prefix(did: &str) -> String {
    format!(
        "pending-challenge:{}:",
        hex_lower(&Sha256::digest(did.as_bytes()))
    )
}

fn pending_challenge_key(did: &str, session_id: &str) -> String {
    format!("{}{session_id}", pending_challenge_prefix(did))
}

/// The value of a pending-challenge index entry: when the challenge was
/// issued, for ordering and for the sweep's expiry check.
///
/// `created_at` has one-second resolution, so `seq` orders challenges issued
/// in the same second — otherwise "evict the oldest" would pick among them by
/// session id, which is random.
#[derive(Debug, Serialize, Deserialize)]
struct PendingChallengeEntry {
    created_at: u64,
    seq: u64,
}

/// Issue order within this process. Across a restart only `created_at`
/// orders, which is enough: a challenge outlives a restart only by its TTL.
static PENDING_CHALLENGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Stage the index entry of a `ChallengeSent` row being written, into the
/// batch writing the row. Nothing is written for any
/// other row: authenticated sessions are rewritten on every DIDComm/TSP
/// message, and a challenge leaves the index when it is redeemed
/// ([`take_session`]) or deleted. An entry whose row has moved on some other
/// way is skipped by [`list_pending_challenges`] and removed by the sweep once
/// it is past the challenge TTL.
fn stage_pending_challenge_index(batch: &mut Batch, session: &Session) -> Result<(), AppError> {
    if session.state != SessionState::ChallengeSent {
        return Ok(());
    }
    let entry = PendingChallengeEntry {
        created_at: session.created_at,
        seq: PENDING_CHALLENGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
    };
    batch.insert(
        pending_challenge_key(&session.did, &session.session_id),
        &entry,
    )?;
    Ok(())
}

fn hex_lower(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(TABLE[(b >> 4) as usize] as char);
        out.push(TABLE[(b & 0x0f) as usize] as char);
    }
    out
}

/// Store a new session in the `sessions` keyspace.
pub async fn store_session(sessions: &KeyspaceHandle, session: &Session) -> Result<(), AppError> {
    // The row and its pending-challenge index entry are one store batch, so
    // neither can exist without the other after a crash (a row without its
    // entry would be invisible to the per-DID cap), and the write is ordered
    // against every conditional session write (see `update_session_with`).
    write_session(sessions, session).await?;
    debug!(session_id = %session.session_id, did = %session.did, "session stored");
    Ok(())
}

/// Load a session by session_id.
pub async fn get_session(
    sessions: &KeyspaceHandle,
    session_id: &str,
) -> Result<Option<Session>, AppError> {
    sessions.get(session_key(session_id)).await
}

/// Atomically take (read **and** remove) a session row.
///
/// The single-use counterpart of [`get_session`], and the same primitive
/// [`take_session_id_by_refresh`] uses: `take_raw` is a claim, so of any
/// number of concurrent callers exactly one observes `Some`. Used to consume
/// a challenge row at `/auth/` — see `handlers::authenticate`.
pub async fn take_session(
    sessions: &KeyspaceHandle,
    session_id: &str,
) -> Result<Option<Session>, AppError> {
    let Some(bytes) = sessions.take_raw(session_key(session_id)).await? else {
        return Ok(None);
    };
    let session: Session = serde_json::from_slice(&bytes)
        .map_err(|e| AppError::Internal(format!("invalid session bytes: {e}")))?;
    sessions
        .remove(pending_challenge_key(&session.did, session_id))
        .await?;
    Ok(Some(session))
}

/// Update an existing session (overwrites).
///
/// A blind write of the caller's copy: anything that happened to the row
/// since the caller read it — a sign-out deleting it, a revocation clearing
/// its elevation — is undone. A read-modify-write of a live session goes
/// through [`update_session_with`] instead.
pub async fn update_session(sessions: &KeyspaceHandle, session: &Session) -> Result<(), AppError> {
    // One batch, as in `store_session`.
    write_session(sessions, session).await
}

/// Write `session`'s row and (for a `ChallengeSent` row) its pending-challenge
/// index entry as one unconditional store batch.
async fn write_session(sessions: &KeyspaceHandle, session: &Session) -> Result<(), AppError> {
    let mut batch = Batch::new();
    stage_pending_challenge_index(&mut batch, session)?;
    batch.insert(session_key(&session.session_id), session)?;
    sessions.apply_batch(batch).await?;
    Ok(())
}

/// How many times [`update_session_with`] re-reads a session another writer
/// changed between its read and its conditional write. An attempt is lost
/// only to another write to the same row that was applied; the bound only
/// stops a pathological stream of them from holding a caller forever.
const SESSION_WRITE_ATTEMPTS: usize = 64;

/// Read-modify-write the session `session_id` as one conditional store batch.
///
/// `modify` is applied to the row **as currently stored** and returns whether
/// it changed anything; the write applies only while the row is still the one
/// read, and is retried against a fresh read otherwise. So it can neither
/// resurrect a session deleted meanwhile (a sign-out, a revocation sweep) nor
/// overwrite a concurrent change to it (an elevation cleared by an enrolment)
/// with a stale copy.
///
/// Returns `Ok(None)`, writing nothing, when there is no such session, and
/// otherwise the session as it now stands. `modify` may run more than once.
pub async fn update_session_with<F>(
    sessions: &KeyspaceHandle,
    session_id: &str,
    mut modify: F,
) -> Result<Option<Session>, AppError>
where
    F: FnMut(&mut Session) -> bool,
{
    let key = session_key(session_id);
    for _ in 0..SESSION_WRITE_ATTEMPTS {
        let Some(raw) = sessions.get_raw(key.clone()).await? else {
            return Ok(None);
        };
        let mut session: Session = serde_json::from_slice(&raw)
            .map_err(|e| AppError::Internal(format!("invalid session bytes: {e}")))?;
        if !modify(&mut session) {
            return Ok(Some(session));
        }
        let mut batch = Batch::new();
        batch
            .require_unchanged(key.clone(), raw)
            .insert(key.clone(), &session)?;
        stage_pending_challenge_index(&mut batch, &session)?;
        if sessions.apply_batch(batch).await?.is_applied() {
            return Ok(Some(session));
        }
    }
    Err(AppError::Conflict(format!(
        "session {session_id} kept changing while it was being updated"
    )))
}

/// The `ChallengeSent` rows of `did`, found through the pending-challenge
/// index rather than a scan of every session, oldest first. Expired rows are
/// included: whether one is still *outstanding* is the caller's call, against
/// its own `challenge_ttl`.
///
/// Read-only. An index entry whose row is gone or has moved on (left by a
/// crash between the two writes, or a row rewritten in another state) is
/// skipped, and the sweep removes it once it is past the challenge TTL.
pub async fn list_pending_challenges(
    sessions: &KeyspaceHandle,
    did: &str,
) -> Result<Vec<Session>, AppError> {
    let prefix = pending_challenge_prefix(did);
    let entries = sessions.prefix_iter_raw(prefix.as_bytes()).await?;
    let mut pending = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        let Some(session_id) = key
            .strip_prefix(prefix.as_bytes())
            .and_then(|id| std::str::from_utf8(id).ok())
        else {
            continue;
        };
        let seq = serde_json::from_slice::<PendingChallengeEntry>(&value)
            .map(|e| e.seq)
            .unwrap_or(0);
        if let Some(s) = get_session(sessions, session_id).await?
            && s.did == did
            && s.state == SessionState::ChallengeSent
        {
            pending.push((seq, s));
        }
    }
    pending.sort_by_key(|(seq, s)| (s.created_at, *seq));
    Ok(pending.into_iter().map(|(_, s)| s).collect())
}

/// Idle lifetime for an intrinsic-sender (DIDComm/TSP) session. Such a session
/// carries no refresh token, so it is reaped this many seconds after its last
/// authenticated request rather than at a refresh-token deadline. REST sessions
/// are bounded by `refresh_expires_at` and ignore this.
pub const INTRINSIC_SESSION_IDLE_TTL_SECS: u64 = 86_400; // 24h

/// How stale `last_seen` must be before an activity touch writes.
///
/// Without it a busy console would rewrite the session row on every
/// request for no gain: the idle timeout is measured in minutes, so
/// second-level precision buys nothing and costs a store write per call.
pub const LAST_SEEN_GRANULARITY_SECS: u64 = 60;

/// Record user activity on `session` by advancing `last_seen` to `now`.
///
/// Returns `Ok(false)` when the write was skipped as unnecessary —
/// either the row is already fresh within
/// [`LAST_SEEN_GRANULARITY_SECS`], or the clock went backwards — or
/// lost: the session is gone, or changed since it was read. The touch
/// advances `last_seen` on the row as stored, and only while it is still
/// that row, so it never writes back the caller's (possibly stale) copy:
/// that copy resurrected a session signed out meanwhile and restored an
/// elevation revoked meanwhile. Best-effort, so a lost race is not retried.
///
/// **Only genuine interaction should call this.** It is the clock an
/// idle timeout is measured against (`AuthBackend::idle_timeout`), so
/// anything that fires on a timer — a token renewal, a background poll —
/// would, by touching it, hold the session open for as long as the
/// process ran and make the timeout unreachable.
pub async fn touch_last_seen(
    sessions: &KeyspaceHandle,
    session: &Session,
    now: u64,
) -> Result<bool, AppError> {
    if now < session.last_seen.saturating_add(LAST_SEEN_GRANULARITY_SECS) {
        return Ok(false);
    }
    let key = session_key(&session.session_id);
    let Some(raw) = sessions.get_raw(key.clone()).await? else {
        return Ok(false);
    };
    let mut current: Session = serde_json::from_slice(&raw)
        .map_err(|e| AppError::Internal(format!("invalid session bytes: {e}")))?;
    if now < current.last_seen.saturating_add(LAST_SEEN_GRANULARITY_SECS) {
        return Ok(false);
    }
    current.last_seen = now;
    let mut batch = Batch::new();
    batch
        .require_unchanged(key.clone(), raw)
        .insert(key, &current)?;
    Ok(sessions.apply_batch(batch).await?.is_applied())
}

/// Resolve the canonical session for an intrinsic-sender (DIDComm/TSP) caller,
/// creating it on first sight. Keyed on the authenticated `did` so the same
/// identity resolves **one** persistent session across messages and transports.
/// That persistence is what lets a step-up elevation performed while handling
/// one message be observed by the caller's subsequent messages — the whole
/// point of a transport-agnostic session.
///
/// Semantics:
/// - **Absent** → create an `Authenticated`, `aal1` session (single `did`
///   factor), stamped `created_at = last_seen = now`, no refresh token.
/// - **Present** → bump `last_seen`; if a step-up elevation has lapsed
///   (`acr_expires_at` now in the past) downgrade `acr` back to `aal1` and drop
///   the elevated factors, so the caller must re-step-up.
///
/// Returns the session as the caller should be seen *now* (post-downgrade) and
/// persists any mutation. The returned `acr`/`amr` are what the AAL-gating
/// handlers must trust — not a hardcoded `aal1`.
pub async fn resolve_did_session(
    sessions: &KeyspaceHandle,
    did: &str,
    now: u64,
) -> Result<Session, AppError> {
    // Conditional on both paths: the update applies only to the row as stored
    // (a stale copy written back could restore an elevation revoked meanwhile),
    // and the creation only while there is still no row (two first messages
    // racing must not overwrite each other's — or a just-elevated — session).
    for _ in 0..SESSION_WRITE_ATTEMPTS {
        // `last_seen` is written at the same granularity as REST's
        // `touch_last_seen` (#2625): it only feeds the idle TTL, measured in
        // hours, and writing it per message cost a store write (a vsock round
        // trip in an enclave) serialised on this keyspace's write lock. A lapsed
        // elevation is always written, so the downgrade persists at once.
        if let Some(session) = update_session_with(sessions, did, |s| {
            let lapsed = s.downgrade_lapsed_elevation(now);
            let stale = now >= s.last_seen.saturating_add(LAST_SEEN_GRANULARITY_SECS);
            if lapsed || stale {
                s.last_seen = s.last_seen.max(now);
            }
            lapsed || stale
        })
        .await?
        {
            return Ok(session);
        }
        let session = Session {
            session_id: did.to_string(),
            did: did.to_string(),
            challenge: String::new(),
            state: SessionState::Authenticated,
            created_at: now,
            last_seen: now,
            refresh_token: None,
            refresh_expires_at: None,
            tee_attested: false,
            amr: vec!["did".to_string()],
            acr: "aal1".to_string(),
            acr_expires_at: None,
            token_id: None,
            session_pubkey_b58btc: None,
            not_after: None,
        };
        // `Authenticated`, so there is no pending-challenge index to write.
        let key = session_key(did);
        let mut batch = Batch::new();
        batch.require_absent(key.clone()).insert(key, &session)?;
        if sessions.apply_batch(batch).await?.is_applied() {
            return Ok(session);
        }
    }
    Err(AppError::Conflict(format!(
        "session {did} kept changing while it was being resolved"
    )))
}

/// Store a reverse index from refresh token to session_id, and make
/// `token` the one refresh token `session_id` currently issues.
///
/// Issuing a token *is* making it current, so the two writes live together
/// here rather than relying on every caller to remember the second.
///
/// This leaves the session row to another write, and between the two a reader
/// sees one session's row with another's token. A login writes all three with
/// [`start_session`], and a rotation with [`rotate_session`].
///
/// A token whose index entry outlives its currency — the previous login's,
/// or a parallel chain's — is refused by `/auth/refresh`
/// ([`current_refresh_hash`]), so a second live chain on one session is
/// impossible by construction rather than by cleanup.
pub async fn store_refresh_index(
    sessions: &KeyspaceHandle,
    token: &str,
    session_id: &str,
) -> Result<(), AppError> {
    let mut batch = Batch::new();
    batch
        .insert_raw(
            current_refresh_key(session_id),
            refresh_token_hash(token).into_bytes(),
        )
        .insert_raw(refresh_key(token), session_id.as_bytes().to_vec());
    sessions.apply_batch(batch).await?;
    Ok(())
}

/// Store the session a login made, which issues `refresh_token`, in place of
/// any session under the same id.
///
/// One store batch: the row, the record that the token is current and the
/// token's index entry. This is a security limit: never write them apart, since
/// a session belongs only to the token stored with it.
pub async fn start_session(
    sessions: &KeyspaceHandle,
    session: &Session,
    refresh_token: &str,
) -> Result<(), AppError> {
    let mut batch = Batch::new();
    stage_issuing_session(&mut batch, session, refresh_token)?;
    sessions.apply_batch(batch).await?;
    debug!(session_id = %session.session_id, did = %session.did, "session started");
    Ok(())
}

/// Stage `session` and the refresh token it issues.
///
/// The order matters only behind a storage proxy without atomic batches, which
/// writes one row at a time while others read. The current-token record comes
/// before the row, so a reader that sees the new session never takes an older
/// token for its current one, and before the index entry, which the sweep
/// deletes when it is not current or has no row.
pub(crate) fn stage_issuing_session(
    batch: &mut Batch,
    session: &Session,
    refresh_token: &str,
) -> Result<(), AppError> {
    let session_id = &session.session_id;
    batch
        .insert_raw(
            current_refresh_key(session_id),
            refresh_token_hash(refresh_token).into_bytes(),
        )
        .insert(session_key(session_id), session)?
        .insert_raw(refresh_key(refresh_token), session_id.as_bytes().to_vec());
    Ok(())
}

/// Replace the session `read` with `rotated`, which issues
/// `new_refresh_token`, while the stored row is still the one read and
/// `read_current` is still the recorded hash of its current token
/// ([`current_refresh_hash`]; `None` when none is recorded).
///
/// One conditional store batch: the row, the index entry of the new token and
/// the record that it is current are written together, or nothing is. Returns
/// `Ok(false)`, writing nothing, when the session has gone or changed, or
/// another token has become current, since they were read; the caller judges
/// the session again as it now stands.
pub async fn rotate_session(
    sessions: &KeyspaceHandle,
    read: &Session,
    read_current: Option<&str>,
    rotated: &Session,
    new_refresh_token: &str,
) -> Result<bool, AppError> {
    let key = session_key(&read.session_id);
    let Some(raw) = sessions.get_raw(key.clone()).await? else {
        return Ok(false);
    };
    let stored: Session = serde_json::from_slice(&raw)
        .map_err(|e| AppError::Internal(format!("invalid session bytes: {e}")))?;
    if stored != *read {
        return Ok(false);
    }
    let mut batch = Batch::new();
    batch.require_unchanged(key, raw);
    let current_key = current_refresh_key(&read.session_id);
    match read_current {
        Some(hash) => batch.require_unchanged(current_key, hash),
        None => batch.require_absent(current_key),
    };
    stage_issuing_session(&mut batch, rotated, new_refresh_token)?;
    Ok(sessions.apply_batch(batch).await?.is_applied())
}

/// Hash of the refresh token `session_id` currently issues, if recorded.
///
/// `Ok(None)` for a session whose token was issued before this record
/// existed; callers fall back to `Session::refresh_token` for those. See
/// [`current_refresh_key`] for why the row is not the authority.
pub async fn current_refresh_hash(
    sessions: &KeyspaceHandle,
    session_id: &str,
) -> Result<Option<String>, AppError> {
    match sessions.get_raw(current_refresh_key(session_id)).await? {
        Some(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|e| AppError::Internal(format!("invalid refresh hash bytes: {e}"))),
        None => Ok(None),
    }
}

/// Look up a session_id by refresh token.
pub async fn get_session_by_refresh(
    sessions: &KeyspaceHandle,
    token: &str,
) -> Result<Option<String>, AppError> {
    match sessions.get_raw(refresh_key(token)).await? {
        Some(bytes) => {
            let session_id = String::from_utf8(bytes)
                .map_err(|e| AppError::Internal(format!("invalid session_id bytes: {e}")))?;
            Ok(Some(session_id))
        }
        None => Ok(None),
    }
}

/// Delete a refresh-token reverse index entry. Used by the rotation
/// path on `/auth/refresh` so a presented refresh token works exactly
/// once — replay returns "refresh token not found", same as a stolen-
/// then-revoked token.
pub async fn delete_refresh_index(sessions: &KeyspaceHandle, token: &str) -> Result<(), AppError> {
    sessions.remove(refresh_key(token)).await
}

/// Atomically claim-and-delete the `refresh_token → session_id`
/// reverse index. The classic Redis-`GETDEL` shape — exactly one
/// concurrent caller observes `Some`, even under retries.
///
/// Used by the canonical `/auth/refresh` handler to close the
/// rotation TOCTOU: a leaked refresh token cannot be presented
/// twice. Atomic on both stores — the local store under its keyspace
/// write lock, the vsock store under the key's lock (see
/// [`crate::store::KeyspaceHandle::take_raw`]).
pub async fn take_session_id_by_refresh(
    sessions: &KeyspaceHandle,
    token: &str,
) -> Result<Option<String>, AppError> {
    match sessions.take_raw(refresh_key(token)).await? {
        Some(bytes) => {
            let session_id = String::from_utf8(bytes)
                .map_err(|e| AppError::Internal(format!("invalid session_id bytes: {e}")))?;
            Ok(Some(session_id))
        }
        None => Ok(None),
    }
}

/// Why a refresh token was retired.
///
/// Decides whether the innocent-retry concession in `/auth/refresh`
/// may apply to a replay of it. That concession exists for exactly one
/// fault — a rotation response lost in flight — and must not leak to a
/// token retired for any other reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TombstoneCause {
    /// Spent on `/auth/refresh` and replaced by its successor. A
    /// replay may be a client retrying a response it never received,
    /// so the grace window applies.
    #[default]
    Rotated,
    /// Retired by a fresh login on the same DID, not by being spent.
    ///
    /// The grace window must NOT apply. It exists for a client that
    /// never received its replacement; a client that has just logged
    /// in holds the replacement and has no reason to present the old
    /// token. Were the concession allowed here, someone replaying a
    /// token stolen *before* the re-login would be handed the new one.
    Superseded,
}

/// Record that a given refresh token *was* valid here and has since
/// been retired.
///
/// Retirement deletes the live `refresh:` index, which leaves a
/// replayed token indistinguishable from one this node never issued —
/// both are simply absent. That is safe (neither is honoured) but
/// silent: the single strongest signal of token theft, a token being
/// presented after it was retired, produces the same 401 as a typo.
/// The tombstone is what makes the difference legible.
///
/// Holds no bearer secret. The token it describes is the *key* (hashed
/// via [`rotated_key`]), and the token that replaced it is recorded as
/// a hash, so a storage dump yields nothing usable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshTombstone {
    /// Session the retired token belonged to. The revocation target
    /// when a replay turns out to be genuine reuse.
    pub session_id: String,
    /// Subject the retired token authenticated.
    ///
    /// Carried so the reuse alert can always name the account, even
    /// when the session row is already gone and cannot be consulted.
    #[serde(default)]
    pub did: String,
    /// When the retirement happened. The innocent-retry grace window
    /// is measured from here.
    pub rotated_at: u64,
    /// When this tombstone may be reaped — `rotated_at +
    /// refresh_token_ttl`. Carried on the record rather than derived
    /// at sweep time so [`cleanup_expired_sessions`] needs no extra
    /// argument and no access to per-backend TTL config.
    pub expires_at: u64,
    /// [`refresh_token_hash`] of the token issued *in place of* the
    /// tombstoned one.
    ///
    /// Distinguishes the one benign replay from every malicious one.
    /// A client whose rotation response was lost in flight retries
    /// with the old token while this successor is still the session's
    /// live token — it never saw the successor, so it cannot have
    /// moved past it. A client that *did* receive the successor has no
    /// reason to ever present the old token again, so a replay once
    /// the chain has advanced is not a retry.
    pub successor_hash: String,
    /// Why the token was retired. See [`TombstoneCause`].
    #[serde(default)]
    pub cause: TombstoneCause,
}

/// Tombstone a retired refresh token.
///
/// Takes the whole record rather than its parts: the fields are two
/// adjacent `String`s and two adjacent `u64`s, so a positional
/// signature let a caller transpose `rotated_at` and `ttl` — or
/// `session_id` and `did` — and still compile, silently corrupting the
/// reaping deadline or the alert's subject. Named-field construction
/// at the call site makes that unrepresentable.
///
/// Called *after* the replacement token's index is durable, so a crash
/// mid-retirement costs at most the ability to detect a later replay —
/// never the session itself.
pub async fn store_refresh_tombstone(
    sessions: &KeyspaceHandle,
    rotated_token: &str,
    tombstone: &RefreshTombstone,
) -> Result<(), AppError> {
    let key = rotated_key(rotated_token);
    sessions.insert(key, tombstone).await
}

/// Look up the tombstone for a refresh token, if this node rotated it
/// out and the record has not yet been reaped.
pub async fn get_refresh_tombstone(
    sessions: &KeyspaceHandle,
    token: &str,
) -> Result<Option<RefreshTombstone>, AppError> {
    sessions.get(rotated_key(token)).await
}

/// Count `ChallengeSent` sessions belonging to `did`. The
/// canonical `/auth/challenge` handler invokes this to enforce
/// `AuthBackend::max_pending_challenges_per_did` and reject
/// callers that try to exhaust the keyspace with a churn of
/// pending challenges.
///
/// Reads the per-DID pending-challenge index, so its cost is bounded by that
/// DID's own outstanding challenges (at most the cap) and not by the size of
/// the keyspace. `/auth/challenge` needs no authentication, so a count that
/// scanned every `session:` row let any stranger make each request cost as
/// much as the whole session table. Every `ChallengeSent` row is written with
/// its index entry in one batch ([`write_session`]), so the index is complete;
/// an entry whose row is gone or has moved on is not counted, exactly as
/// [`list_pending_challenges`] does not list it.
pub async fn count_pending_challenges(
    sessions: &KeyspaceHandle,
    did: &str,
) -> Result<usize, AppError> {
    Ok(list_pending_challenges(sessions, did).await?.len())
}

/// Returns the current UNIX epoch timestamp in seconds.
pub fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Delete a single session and its refresh index.
///
/// One store batch: the row and its index entries go together, and — because
/// a batch is serialised with every other batch on the keyspace — a concurrent
/// [`update_session_with`] / [`touch_last_seen`] either lands before the delete
/// (and is deleted with it) or finds the row gone; it can never write the
/// session back after it was signed out. A plain remove gave no such ordering:
/// it could land between a conditional write's check and its commit.
pub async fn delete_session(sessions: &KeyspaceHandle, session_id: &str) -> Result<(), AppError> {
    let session: Option<Session> = sessions.get(session_key(session_id)).await?;
    if let Some(session) = session {
        let mut batch = Batch::new();
        stage_session_removal(&mut batch, &session);
        sessions.apply_batch(batch).await?;
        debug!(session_id, "session deleted");
    }
    Ok(())
}

/// Stage the removal of `session`'s row and every index entry that names it.
fn stage_session_removal(batch: &mut Batch, session: &Session) {
    if let Some(ref token) = session.refresh_token {
        batch.remove(refresh_key(token));
    }
    batch
        .remove(current_refresh_key(&session.session_id))
        .remove(pending_challenge_key(&session.did, &session.session_id))
        .remove(session_key(&session.session_id));
}

/// List all active sessions.
pub async fn list_sessions(sessions: &KeyspaceHandle) -> Result<Vec<Session>, AppError> {
    let raw = sessions.prefix_iter_raw("session:").await?;
    let mut result = Vec::with_capacity(raw.len());
    for (_key, value) in raw {
        if let Ok(session) = serde_json::from_slice::<Session>(&value) {
            result.push(session);
        }
    }
    Ok(result)
}

/// Rows one sweep page reads (#2626).
const SWEEP_PAGE: usize = 512;

/// The next non-empty page, or `None` once the walk is over.
async fn next_page(pages: &mut ScanPager) -> Result<Option<Vec<RawKvPair>>, AppError> {
    let page = pages.next_page().await?;
    Ok((!page.is_empty()).then_some(page))
}

/// Remove expired sessions from the store.
///
/// - `ChallengeSent` sessions expire after `challenge_ttl` seconds from `created_at`.
/// - `Authenticated` **REST** sessions (UUID `session_id`) expire when
///   `refresh_expires_at` has passed — unchanged.
/// - `Authenticated` **intrinsic-sender** sessions (DIDComm/TSP), identified by
///   `session_id == did`, expire after [`INTRINSIC_SESSION_IDLE_TTL_SECS`] of
///   idle since `last_seen` (falling back to `created_at` for rows written
///   before the `last_seen` field existed). Without this branch such a session
///   — which has `refresh_expires_at == None` — would hit the REST rule and be
///   swept on the very next pass.
pub async fn cleanup_expired_sessions(
    sessions: &KeyspaceHandle,
    challenge_ttl: u64,
) -> Result<(), AppError> {
    let now = now_epoch();
    let mut removed = 0u64;
    let mut live_sessions: std::collections::HashSet<String> = std::collections::HashSet::new();

    // Every pass below reads its rows a bounded page at a time, never one
    // read of the whole prefix: over vsock that is one response frame, and a
    // keyspace past 16 MiB would fail the sweep on every tick (#2626).
    let mut pages = sessions.scan_pager(ScanOpts::new("session:", SWEEP_PAGE));
    while let Some(page) = next_page(&mut pages).await? {
        for (key, value) in page {
            let session: Session = match serde_json::from_slice(&value) {
                Ok(s) => s,
                Err(_) => continue,
            };

            let expired = match session.state {
                SessionState::ChallengeSent => {
                    now.saturating_sub(session.created_at) > challenge_ttl
                }
                SessionState::Authenticated => {
                    if session.refresh_token.is_some() {
                        // REST/JWT session (has a refresh token) — bounded by its
                        // refresh-token deadline. Now that REST sessions are also
                        // DID-keyed, the presence of a refresh token, not the key
                        // shape, is what marks a JWT session.
                        session
                            .refresh_expires_at
                            .is_none_or(|expires| now > expires)
                    } else if session.session_id == session.did {
                        // Intrinsic-sender (DIDComm/TSP) canonical session — keyed on
                        // the DID, no refresh token, reaped on idle. Fall back to
                        // created_at for pre-migration rows whose last_seen is 0.
                        let last = session.last_seen.max(session.created_at);
                        now.saturating_sub(last) > INTRINSIC_SESSION_IDLE_TTL_SECS
                    } else {
                        // Transient authenticated rows with neither a refresh token
                        // nor a DID key (e.g. VTC cross-community recognise sessions)
                        // — unchanged: expire on the next pass.
                        session
                            .refresh_expires_at
                            .is_none_or(|expires| now > expires)
                    }
                }
            };

            if expired {
                // Only while the row is still the expired one read: a session
                // touched (or resolved, or stepped up) since the scan is live
                // again and stays, where an unconditional removal signed it out.
                let mut batch = Batch::new();
                batch.require_unchanged(key, value);
                stage_session_removal(&mut batch, &session);
                if sessions.apply_batch(batch).await?.is_applied() {
                    removed += 1;
                } else {
                    live_sessions.insert(session.session_id);
                }
            } else {
                live_sessions.insert(session.session_id);
            }
        }
    }

    // GC orphan `refresh:{hash}` reverse-index entries — entries whose
    // token is no longer the one its session currently issues.
    //
    // Hygiene, not the security boundary. `/auth/refresh` already refuses
    // a claimed token that is not current (`current_refresh_hash`), so an
    // orphan cannot mint anything. But an index entry is written with no
    // TTL and nothing else removes a superseded entry, so without this pass
    // they accumulate for the life of the store.
    //
    // Currency is read from the `refresh-current:` record, never from the
    // session row's `refresh_token`: read-modify-write writers of the row
    // (`resolve_did_session`, `touch_last_seen`, step-up) can put an older
    // token back into it, and deciding from the row would then delete the
    // index of the token the client actually holds and sign it out. The
    // record is safe to race: issuing a token writes it *before* the
    // index entry, so any entry that exists was current when it was
    // written, and only a newer issuance can move the record off it.
    //
    // Sessions issued before the record existed have none; for those the
    // row is the only evidence, as it is on the refresh path.
    let mut pages = sessions.scan_pager(ScanOpts::new("refresh:", SWEEP_PAGE));
    let mut orphan_refresh_removed = 0u64;
    while let Some(page) = next_page(&mut pages).await? {
        for (key, value) in page {
            let session_id = match std::str::from_utf8(&value) {
                Ok(s) => s.to_string(),
                // Malformed; it can never authorise anything. Drop it.
                Err(_) => {
                    sessions.remove(key).await?;
                    orphan_refresh_removed += 1;
                    continue;
                }
            };
            // No row, nothing to refresh into — `/auth/refresh` answers
            // `SessionNotFound` — whatever the current-token record says.
            let Some(row) = sessions.get::<Session>(session_key(&session_id)).await? else {
                sessions.remove(key).await?;
                orphan_refresh_removed += 1;
                continue;
            };
            let still_current = match current_refresh_hash(sessions, &session_id).await? {
                Some(hash) => format!("refresh:{hash}").as_bytes() == key.as_slice(),
                None => row
                    .refresh_token
                    .is_some_and(|live| refresh_key(&live).as_bytes() == key.as_slice()),
            };
            if !still_current {
                sessions.remove(key).await?;
                orphan_refresh_removed += 1;
            }
        }
    }

    // GC `refresh-current:` records whose session row is gone. Every
    // writer stores the row before the record, so a record without a row
    // belongs to a session that was deleted or expired. Removing one that a
    // concurrent login is about to pair with a fresh row costs nothing: the
    // refresh path then falls back to the row, which names the same token.
    let mut pages = sessions.scan_pager(ScanOpts::new("refresh-current:", SWEEP_PAGE));
    while let Some(page) = next_page(&mut pages).await? {
        for (key, _) in page {
            let Some(session_id) = key
                .strip_prefix(b"refresh-current:".as_slice())
                .and_then(|id| std::str::from_utf8(id).ok())
            else {
                sessions.remove(key).await?;
                continue;
            };
            if sessions.get_raw(session_key(session_id)).await?.is_none() {
                sessions.remove(key).await?;
            }
        }
    }

    // GC `pending-challenge:` entries past the challenge TTL. The pass above
    // removed each expired row's entry with it; this catches entries whose
    // row was removed or rewritten some other way, which
    // `list_pending_challenges` skips but never removes.
    let mut pages = sessions.scan_pager(ScanOpts::new("pending-challenge:", SWEEP_PAGE));
    while let Some(page) = next_page(&mut pages).await? {
        for (key, value) in page {
            let created_at = serde_json::from_slice::<PendingChallengeEntry>(&value)
                .map(|e| e.created_at)
                .unwrap_or(0);
            if now.saturating_sub(created_at) > challenge_ttl {
                sessions.remove(key).await?;
            }
        }
    }

    // GC orphan `nonce:{challenge}` index entries. `auth::challenge` writes
    // these on every challenge issue but never deletes them, so without
    // this sweep the keyspace grows unbounded over a long-running TEE.
    // A nonce is orphan if its session record is gone (either expired-in-
    // this-pass or already cleaned up). Decoding the value is safe because
    // it's UTF-8 ASCII (the session_id) by construction.
    let mut pages = sessions.scan_pager(ScanOpts::new("nonce:", SWEEP_PAGE));
    let mut nonce_removed = 0u64;
    while let Some(page) = next_page(&mut pages).await? {
        for (key, value) in page {
            let session_id = match std::str::from_utf8(&value) {
                Ok(s) => s,
                Err(_) => {
                    // Malformed; treat as orphan and clean up.
                    sessions.remove(key).await?;
                    nonce_removed += 1;
                    continue;
                }
            };
            if !live_sessions.contains(session_id) {
                sessions.remove(key).await?;
                nonce_removed += 1;
            }
        }
    }

    // Reap rotated-refresh-token tombstones that have outlived the
    // token they describe (`rotated_at + refresh_token_ttl`). Past that
    // point the token is refused on expiry grounds anyway, so the record
    // can no longer change any decision.
    //
    // Purely time-based, deliberately: a tombstone is NOT removed when
    // its session dies. Replay *after* a revocation — the attacker still
    // holding a token from a session an operator already killed — is the
    // case most worth detecting, and dropping the record with the
    // session would blind exactly that.
    let mut pages = sessions.scan_pager(ScanOpts::new("rotated:", SWEEP_PAGE));
    let mut tombstones_removed = 0u64;
    while let Some(page) = next_page(&mut pages).await? {
        for (key, value) in page {
            let expired = match serde_json::from_slice::<RefreshTombstone>(&value) {
                Ok(t) => now > t.expires_at,
                // Malformed or written by an older schema — it can no longer
                // be interpreted, so it cannot inform a decision. Drop it.
                Err(_) => true,
            };
            if expired {
                sessions.remove(key).await?;
                tombstones_removed += 1;
            }
        }
    }

    debug!(
        removed,
        nonces_removed = nonce_removed,
        orphan_refresh_removed,
        tombstones_removed,
        "session cleanup complete"
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::StoreConfig;
    use crate::store::Store;

    fn temp_sessions_ks() -> (KeyspaceHandle, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StoreConfig {
            data_dir: dir.path().to_path_buf(),
        };
        let store = Store::open(&config).expect("open store");
        let ks = store.keyspace("sessions").expect("keyspace");
        (ks, dir)
    }

    fn sample_session(session_id: &str, did: &str, state: SessionState) -> Session {
        Session {
            session_id: session_id.to_string(),
            did: did.to_string(),
            challenge: "test-challenge-hex".into(),
            state,
            created_at: now_epoch(),
            last_seen: now_epoch(),
            refresh_token: None,
            refresh_expires_at: None,
            tee_attested: false,
            amr: Vec::new(),
            acr: String::new(),
            acr_expires_at: None,
            token_id: None,
            session_pubkey_b58btc: None,
            not_after: None,
        }
    }

    /// A touch carrying a copy read before a sign-out must not write the
    /// session back: the stale write resurrected it.
    #[tokio::test]
    async fn touch_never_resurrects_a_deleted_session() {
        let (ks, _d) = temp_sessions_ks();
        let mut s = sample_session("sess-t", "did:key:zT", SessionState::Authenticated);
        s.last_seen = 1_000;
        store_session(&ks, &s).await.unwrap();
        let stale = get_session(&ks, "sess-t").await.unwrap().unwrap();
        delete_session(&ks, "sess-t").await.unwrap();

        assert!(!touch_last_seen(&ks, &stale, 5_000).await.unwrap());
        assert!(
            get_session(&ks, "sess-t").await.unwrap().is_none(),
            "a touch resurrected a signed-out session"
        );
    }

    /// A touch carrying a copy read before a revocation must not restore the
    /// elevation the revocation cleared.
    #[tokio::test]
    async fn touch_never_restores_a_revoked_elevation() {
        let (ks, _d) = temp_sessions_ks();
        let mut s = sample_session("sess-e", "did:key:zE", SessionState::Authenticated);
        s.last_seen = 1_000;
        s.acr = "aal2".into();
        s.acr_expires_at = Some(u64::MAX);
        store_session(&ks, &s).await.unwrap();
        let stale = get_session(&ks, "sess-e").await.unwrap().unwrap();
        update_session_with(&ks, "sess-e", |s| {
            s.acr_expires_at = None;
            true
        })
        .await
        .unwrap()
        .unwrap();

        touch_last_seen(&ks, &stale, 5_000).await.unwrap();
        let now = get_session(&ks, "sess-e").await.unwrap().unwrap();
        assert_eq!(
            now.acr_expires_at, None,
            "a touch restored a revoked elevation"
        );
    }

    #[tokio::test]
    async fn update_session_with_never_creates_a_row() {
        let (ks, _d) = temp_sessions_ks();
        let out = update_session_with(&ks, "absent", |s| {
            s.last_seen = 9;
            true
        })
        .await
        .unwrap();
        assert!(out.is_none());
        assert!(get_session(&ks, "absent").await.unwrap().is_none());
    }

    /// Every DIDComm/TSP message runs `resolve_did_session`. One racing a
    /// revocation of the session's elevation must not write its pre-revocation
    /// copy back over it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn resolve_did_session_never_restores_a_revoked_elevation() {
        let (ks, _d) = temp_sessions_ks();
        let now = now_epoch();
        for round in 0..60 {
            let did = format!("did:key:zRace{round}");
            let mut s = resolve_did_session(&ks, &did, now).await.unwrap();
            s.acr = "aal2".into();
            s.acr_expires_at = Some(now + 10_000);
            update_session(&ks, &s).await.unwrap();

            let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(9));
            let mut tasks = Vec::new();
            for _ in 0..8 {
                let (ks, barrier, did) = (ks.clone(), barrier.clone(), did.clone());
                tasks.push(tokio::spawn(async move {
                    barrier.wait().await;
                    resolve_did_session(&ks, &did, now).await.unwrap();
                }));
            }
            let revoke = {
                let (ks, barrier, did) = (ks.clone(), barrier.clone(), did.clone());
                tokio::spawn(async move {
                    barrier.wait().await;
                    update_session_with(&ks, &did, |s| {
                        s.acr_expires_at = None;
                        true
                    })
                    .await
                    .unwrap();
                })
            };
            for t in tasks {
                t.await.unwrap();
            }
            revoke.await.unwrap();
            let after = get_session(&ks, &did).await.unwrap().unwrap();
            assert_eq!(
                after.acr_expires_at, None,
                "a resolve wrote back a revoked elevation"
            );
        }
    }

    /// Two first messages from one DID racing must resolve one session.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_first_resolves_create_one_session() {
        let (ks, _d) = temp_sessions_ks();
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(8));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (ks, barrier) = (ks.clone(), barrier.clone());
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                resolve_did_session(&ks, "did:key:zFirst", 100)
                    .await
                    .unwrap()
            }));
        }
        for t in tasks {
            assert_eq!(t.await.unwrap().session_id, "did:key:zFirst");
        }
    }

    #[test]
    fn debug_redacts_refresh_token() {
        // Regression: Session derives a manual Debug that must hide
        // refresh_token. A `tracing::debug!("{session:?}")` in any code
        // path holding a Session must not exfiltrate the bearer-
        // equivalent secret.
        let mut s = sample_session("sess-1", "did:key:zA", SessionState::Authenticated);
        s.refresh_token = Some("super-secret-refresh-uuid".into());
        let rendered = format!("{s:?}");
        assert!(
            !rendered.contains("super-secret-refresh-uuid"),
            "raw refresh token must not appear in Debug output, got: {rendered}"
        );
        assert!(
            rendered.contains("<redacted>"),
            "expected redaction marker, got: {rendered}"
        );
    }

    // ── Elevation window ────────────────────────────────────────────

    #[test]
    fn elevation_is_active_only_inside_the_window() {
        let now = now_epoch();
        let mut s = sample_session("sess-1", "did:key:zA", SessionState::Authenticated);

        // Never stepped up: fail closed. This is the case that matters — a
        // passkey *login* reaches aal2 with no window, and must not read as a
        // recent step-up.
        s.acr = "aal2".into();
        assert!(!s.elevation_active(now), "absent deadline is not elevation");

        s.acr_expires_at = Some(now + 900);
        assert!(s.elevation_active(now));
        assert!(s.elevation_active(now + 899));

        // The deadline itself is already lapsed (the check is `now < deadline`,
        // matching the intrinsic resolver's `now >= deadline` downgrade).
        assert!(!s.elevation_active(now + 900));
        assert!(!s.elevation_active(now + 901));
    }

    #[test]
    fn downgrade_lapsed_elevation_resets_only_once_lapsed() {
        let now = now_epoch();
        let mut s = sample_session("sess-1", "did:key:zA", SessionState::Authenticated);
        s.acr = "aal2".into();
        s.amr = vec!["did".into(), "passkey".into()];
        s.acr_expires_at = Some(now + 900);

        assert!(
            !s.downgrade_lapsed_elevation(now),
            "still inside the window"
        );
        assert_eq!(s.acr, "aal2");

        assert!(s.downgrade_lapsed_elevation(now + 900), "window closed");
        assert_eq!(s.acr, "aal1");
        assert_eq!(s.acr_expires_at, None);
        assert_eq!(s.amr, vec!["did".to_string()]);

        // Idempotent: a second call has nothing left to downgrade.
        assert!(!s.downgrade_lapsed_elevation(now + 1800));
    }

    // ── Passkey-only step-up: clearing a non-passkey elevation ──────

    #[test]
    fn clear_non_passkey_elevation_downgrades_a_live_did_signed_elevation() {
        let now = now_epoch();
        let mut s = sample_session("sess-1", "did:key:zA", SessionState::Authenticated);
        s.acr = "aal2".into();
        s.amr = vec!["did".into()]; // did-signed gate, no passkey factor
        s.acr_expires_at = Some(now + 900); // still well inside the window

        assert!(s.clear_non_passkey_elevation());
        assert_eq!(s.acr, "aal1");
        assert_eq!(s.acr_expires_at, None);
        assert_eq!(s.amr, vec!["did".to_string()]);

        // Idempotent: nothing left to clear.
        assert!(!s.clear_non_passkey_elevation());
    }

    #[test]
    fn clear_non_passkey_elevation_leaves_a_passkey_backed_one_alone() {
        let now = now_epoch();
        let mut s = sample_session("sess-1", "did:key:zA", SessionState::Authenticated);
        s.acr = "aal2".into();
        s.amr = vec!["did".into(), "passkey".into()];
        s.acr_expires_at = Some(now + 900);

        assert!(
            !s.clear_non_passkey_elevation(),
            "an elevation the subject reached WITH a passkey must not be cleared"
        );
        assert_eq!(s.acr, "aal2");
        assert_eq!(s.acr_expires_at, Some(now + 900));
    }

    #[test]
    fn clear_non_passkey_elevation_leaves_an_unelevated_session_alone() {
        // No `acr_expires_at` at all — never stepped up (or a passkey *login*,
        // which is aal2 from first request with no window). Nothing to clear.
        let mut s = sample_session("sess-1", "did:key:zA", SessionState::Authenticated);
        s.acr = "aal2".into();
        s.amr = vec!["did".into(), "passkey".into()];

        assert!(!s.clear_non_passkey_elevation());
        assert_eq!(s.acr, "aal2");
    }

    // ── Session key helpers ─────────────────────────────────────────

    #[test]
    fn session_key_is_prefixed_for_scan() {
        assert_eq!(session_key("abc"), "session:abc");
    }

    #[test]
    fn refresh_key_hashes_token_not_stores_raw() {
        // S-7 invariant: a storage dump must not yield live refresh
        // tokens. The reverse-index key is keyed by SHA-256 hex, not
        // the raw token. Regressions that revert to raw-token keying
        // leak credentials on any backup / memory dump.
        let key = refresh_key("very-secret-uuid-v4-12345");
        assert!(
            key.starts_with("refresh:"),
            "prefix must survive for prefix scans"
        );
        let hash_part = key.strip_prefix("refresh:").unwrap();
        assert_eq!(
            hash_part.len(),
            64,
            "SHA-256 as hex is 64 chars; got {hash_part}"
        );
        assert!(
            !hash_part.contains("very-secret"),
            "raw token must not appear in the index key — got {key}"
        );

        // Same input → same hash (deterministic lookup).
        assert_eq!(refresh_key("very-secret-uuid-v4-12345"), key);
        // Different input → different hash.
        assert_ne!(refresh_key("other-token"), key);
    }

    // ── Store round-trip ────────────────────────────────────────────

    #[tokio::test]
    async fn store_and_load_session() {
        let (ks, _dir) = temp_sessions_ks();
        let session = sample_session("sess-1", "did:key:zA", SessionState::ChallengeSent);
        store_session(&ks, &session).await.unwrap();

        let loaded = get_session(&ks, "sess-1")
            .await
            .unwrap()
            .expect("session must be present");
        assert_eq!(loaded.session_id, "sess-1");
        assert_eq!(loaded.did, "did:key:zA");
        assert_eq!(loaded.state, SessionState::ChallengeSent);
    }

    #[tokio::test]
    async fn get_session_returns_none_for_missing() {
        let (ks, _dir) = temp_sessions_ks();
        let result = get_session(&ks, "never-existed").await.unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn update_session_overwrites_state() {
        let (ks, _dir) = temp_sessions_ks();
        let mut session = sample_session("sess-1", "did:key:zA", SessionState::ChallengeSent);
        store_session(&ks, &session).await.unwrap();

        session.state = SessionState::Authenticated;
        update_session(&ks, &session).await.unwrap();

        let loaded = get_session(&ks, "sess-1").await.unwrap().unwrap();
        assert_eq!(loaded.state, SessionState::Authenticated);
    }

    // ── Refresh-token index ─────────────────────────────────────────

    #[tokio::test]
    async fn refresh_index_lookup_round_trip() {
        let (ks, _dir) = temp_sessions_ks();
        store_refresh_index(&ks, "refresh-token-abc", "sess-1")
            .await
            .unwrap();

        let session_id = get_session_by_refresh(&ks, "refresh-token-abc")
            .await
            .unwrap()
            .expect("refresh token must resolve to session id");
        assert_eq!(session_id, "sess-1");
    }

    #[tokio::test]
    async fn refresh_index_returns_none_for_unknown_token() {
        let (ks, _dir) = temp_sessions_ks();
        let result = get_session_by_refresh(&ks, "bogus-token").await.unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn delete_refresh_index_removes_only_the_named_token() {
        // Rotation invariant: deleting a presented refresh token's
        // index must not affect any other live tokens. Two sessions
        // with separate tokens — deleting one leaves the other usable.
        let (ks, _dir) = temp_sessions_ks();
        store_refresh_index(&ks, "token-a", "sess-a").await.unwrap();
        store_refresh_index(&ks, "token-b", "sess-b").await.unwrap();

        delete_refresh_index(&ks, "token-a").await.unwrap();

        assert!(
            get_session_by_refresh(&ks, "token-a")
                .await
                .unwrap()
                .is_none(),
            "deleted token must no longer resolve"
        );
        assert_eq!(
            get_session_by_refresh(&ks, "token-b")
                .await
                .unwrap()
                .as_deref(),
            Some("sess-b"),
            "untouched token must still resolve"
        );
    }

    /// The REST server runs on one worker per CPU, so two presentations of one
    /// refresh token can be claimed on two threads at once. Exactly one may
    /// win (RFC 9700 §4.14.2) — on the local store as on the vsock store.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_claims_of_one_refresh_token_admit_exactly_one() {
        let (ks, _dir) = temp_sessions_ks();
        for round in 0..20 {
            let token = format!("contested-{round}");
            store_refresh_index(&ks, &token, "sess-c").await.unwrap();
            let tasks: Vec<_> = (0..16)
                .map(|_| {
                    let ks = ks.clone();
                    let token = token.clone();
                    tokio::spawn(async move { take_session_id_by_refresh(&ks, &token).await })
                })
                .collect();
            let mut wins = 0;
            for t in tasks {
                if t.await.unwrap().unwrap().is_some() {
                    wins += 1;
                }
            }
            assert_eq!(wins, 1, "round {round}: one rotation per token");
        }
    }

    #[tokio::test]
    async fn delete_refresh_index_is_idempotent() {
        // Deleting a token that was never stored — and deleting twice —
        // must succeed silently. The rotation path calls delete on the
        // presented token after writing the new index; a double-call
        // (e.g. retry after partial failure) must not error.
        let (ks, _dir) = temp_sessions_ks();
        delete_refresh_index(&ks, "never-existed").await.unwrap();

        store_refresh_index(&ks, "once", "sess-x").await.unwrap();
        delete_refresh_index(&ks, "once").await.unwrap();
        delete_refresh_index(&ks, "once").await.unwrap();
    }

    #[tokio::test]
    async fn refresh_index_is_keyed_by_hash_not_raw_token() {
        // Integration-level assertion of S-7: the stored key contains
        // the hash, not the raw token. A `prefix_iter_raw("refresh:")`
        // on a compromised store must not yield a usable token.
        let (ks, _dir) = temp_sessions_ks();
        store_refresh_index(&ks, "super-secret-token-value", "sess-xyz")
            .await
            .unwrap();

        let all: Vec<_> = ks.prefix_iter_raw("refresh:").await.unwrap();
        assert_eq!(all.len(), 1, "exactly one refresh index entry");
        let (key_bytes, _value_bytes) = &all[0];
        let key = String::from_utf8_lossy(key_bytes);
        assert!(
            !key.contains("super-secret-token-value"),
            "raw token must not appear in stored key — got {key}"
        );
    }

    // ── Delete ──────────────────────────────────────────────────────

    #[tokio::test]
    async fn delete_session_removes_session_and_refresh_index() {
        let (ks, _dir) = temp_sessions_ks();
        let mut session = sample_session("sess-1", "did:key:zA", SessionState::Authenticated);
        session.refresh_token = Some("refresh-token-abc".into());
        session.refresh_expires_at = Some(now_epoch() + 86400);
        store_session(&ks, &session).await.unwrap();
        store_refresh_index(&ks, "refresh-token-abc", "sess-1")
            .await
            .unwrap();

        delete_session(&ks, "sess-1").await.unwrap();

        assert!(get_session(&ks, "sess-1").await.unwrap().is_none());
        assert!(
            get_session_by_refresh(&ks, "refresh-token-abc")
                .await
                .unwrap()
                .is_none(),
            "refresh-index entry must be removed alongside the session"
        );
    }

    #[tokio::test]
    async fn delete_missing_session_is_a_noop() {
        let (ks, _dir) = temp_sessions_ks();
        // No session with this id; delete must succeed silently.
        delete_session(&ks, "never-existed")
            .await
            .expect("delete of missing session must not error");
    }

    // ── List ────────────────────────────────────────────────────────

    #[tokio::test]
    async fn list_sessions_returns_all_records() {
        let (ks, _dir) = temp_sessions_ks();
        for i in 0..3 {
            let session = sample_session(
                &format!("sess-{i}"),
                &format!("did:key:z{i}"),
                SessionState::Authenticated,
            );
            store_session(&ks, &session).await.unwrap();
        }

        let listed = list_sessions(&ks).await.unwrap();
        assert_eq!(listed.len(), 3);
    }

    #[tokio::test]
    async fn list_sessions_ignores_refresh_index_entries() {
        // Both session:... and refresh:... share the keyspace. The
        // "session:" prefix scan must not pull refresh entries into
        // the listing, or the JSON decode would silently skip them
        // (fine) but an off-by-one in the prefix would break the scan.
        let (ks, _dir) = temp_sessions_ks();
        store_session(
            &ks,
            &sample_session("sess-1", "did:key:zA", SessionState::Authenticated),
        )
        .await
        .unwrap();
        store_refresh_index(&ks, "refresh-token-1", "sess-1")
            .await
            .unwrap();

        let listed = list_sessions(&ks).await.unwrap();
        assert_eq!(listed.len(), 1, "only the session entry should appear");
        assert_eq!(listed[0].session_id, "sess-1");
    }

    // ── Cleanup ─────────────────────────────────────────────────────

    #[tokio::test]
    async fn cleanup_removes_challenge_sent_past_ttl() {
        let (ks, _dir) = temp_sessions_ks();
        let challenge_ttl = 300u64;

        let mut expired = sample_session("sess-stale", "did:key:zA", SessionState::ChallengeSent);
        expired.created_at = now_epoch().saturating_sub(challenge_ttl + 60);
        store_session(&ks, &expired).await.unwrap();

        let mut fresh = sample_session("sess-fresh", "did:key:zB", SessionState::ChallengeSent);
        fresh.created_at = now_epoch();
        store_session(&ks, &fresh).await.unwrap();

        cleanup_expired_sessions(&ks, challenge_ttl).await.unwrap();

        assert!(
            get_session(&ks, "sess-stale").await.unwrap().is_none(),
            "stale ChallengeSent session must be removed"
        );
        assert!(
            get_session(&ks, "sess-fresh").await.unwrap().is_some(),
            "fresh ChallengeSent session must remain"
        );
    }

    #[tokio::test]
    async fn cleanup_removes_authenticated_past_refresh_expiry() {
        let (ks, _dir) = temp_sessions_ks();

        let mut expired = sample_session("sess-expired", "did:key:zA", SessionState::Authenticated);
        expired.refresh_token = Some("expired-token".into());
        expired.refresh_expires_at = Some(now_epoch().saturating_sub(10));
        store_session(&ks, &expired).await.unwrap();
        store_refresh_index(&ks, "expired-token", "sess-expired")
            .await
            .unwrap();

        cleanup_expired_sessions(&ks, 300).await.unwrap();

        assert!(
            get_session(&ks, "sess-expired").await.unwrap().is_none(),
            "expired Authenticated session must be removed"
        );
        assert!(
            get_session_by_refresh(&ks, "expired-token")
                .await
                .unwrap()
                .is_none(),
            "refresh index must be cleaned up alongside the session"
        );
    }

    #[tokio::test]
    async fn cleanup_removes_authenticated_with_no_refresh_expiry() {
        // A defensive invariant: Authenticated sessions without a
        // refresh_expires_at should be treated as expired (the None
        // branch uses `is_none_or` which returns true). This prevents
        // a buggy code path from leaving sessions that never expire.
        let (ks, _dir) = temp_sessions_ks();
        let mut odd = sample_session("sess-odd", "did:key:zA", SessionState::Authenticated);
        odd.refresh_token = Some("odd-token".into());
        odd.refresh_expires_at = None;
        store_session(&ks, &odd).await.unwrap();

        cleanup_expired_sessions(&ks, 300).await.unwrap();

        assert!(
            get_session(&ks, "sess-odd").await.unwrap().is_none(),
            "Authenticated session with no expiry must be garbage-collected"
        );
    }

    #[tokio::test]
    async fn cleanup_gc_orphan_nonce_indices() {
        // Regression: `auth::challenge` writes `nonce:{challenge}` →
        // `session_id` reverse indexes but never deletes them. Without
        // this sweep, the keyspace grows linearly with every challenge
        // ever issued — significant in a long-running TEE.
        let (ks, _dir) = temp_sessions_ks();

        // Live session: `nonce:` index for it must survive.
        let live = sample_session("sess-live", "did:key:zA", SessionState::ChallengeSent);
        store_session(&ks, &live).await.unwrap();
        ks.insert_raw("nonce:live-challenge".to_string(), b"sess-live".to_vec())
            .await
            .unwrap();

        // Orphan: nonce points at a session_id that doesn't exist.
        ks.insert_raw(
            "nonce:orphan-challenge".to_string(),
            b"sess-vanished".to_vec(),
        )
        .await
        .unwrap();

        // Stale challenge: session past TTL — its nonce should be cleaned
        // up alongside the session itself.
        let mut stale = sample_session("sess-stale", "did:key:zB", SessionState::ChallengeSent);
        stale.created_at = now_epoch().saturating_sub(3600);
        store_session(&ks, &stale).await.unwrap();
        ks.insert_raw("nonce:stale-challenge".to_string(), b"sess-stale".to_vec())
            .await
            .unwrap();

        cleanup_expired_sessions(&ks, 300).await.unwrap();

        let nonces = ks.prefix_iter_raw("nonce:").await.unwrap();
        let nonce_keys: Vec<String> = nonces
            .iter()
            .map(|(k, _)| String::from_utf8_lossy(k).into_owned())
            .collect();

        assert!(
            nonce_keys.iter().any(|k| k == "nonce:live-challenge"),
            "live session's nonce must survive — got {nonce_keys:?}"
        );
        assert!(
            !nonce_keys.iter().any(|k| k == "nonce:orphan-challenge"),
            "orphan nonce must be removed — got {nonce_keys:?}"
        );
        assert!(
            !nonce_keys.iter().any(|k| k == "nonce:stale-challenge"),
            "stale-session nonce must be removed — got {nonce_keys:?}"
        );
    }

    #[tokio::test]
    async fn cleanup_preserves_active_authenticated_session() {
        let (ks, _dir) = temp_sessions_ks();
        let mut active = sample_session("sess-live", "did:key:zA", SessionState::Authenticated);
        active.refresh_token = Some("live-token".into());
        active.refresh_expires_at = Some(now_epoch() + 86400);
        store_session(&ks, &active).await.unwrap();
        store_refresh_index(&ks, "live-token", "sess-live")
            .await
            .unwrap();

        cleanup_expired_sessions(&ks, 300).await.unwrap();

        let loaded = get_session(&ks, "sess-live").await.unwrap();
        assert!(loaded.is_some(), "live session must not be cleaned up");
    }

    // ── resolve_did_session (intrinsic-sender / DIDComm-TSP) ─────────

    #[tokio::test]
    async fn resolve_did_session_creates_aal1_keyed_on_did() {
        let (ks, _dir) = temp_sessions_ks();
        let did = "did:key:zResolveNew";
        let now = now_epoch();
        let s = resolve_did_session(&ks, did, now).await.unwrap();
        assert_eq!(s.session_id, did, "canonical session_id is the DID itself");
        assert_eq!(s.did, did);
        assert_eq!(s.state, SessionState::Authenticated);
        assert_eq!(s.acr, "aal1");
        assert_eq!(s.amr, vec!["did".to_string()]);
        assert!(
            s.refresh_token.is_none(),
            "intrinsic session has no refresh token"
        );
        assert_eq!(s.last_seen, now);
        // Persisted under session:{did}: a second resolve reads the same row.
        assert!(get_session(&ks, did).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn resolve_did_session_reports_elevation_within_window() {
        let (ks, _dir) = temp_sessions_ks();
        let did = "did:key:zResolveElevated";
        let now = now_epoch();
        // Create, then elevate the row exactly as the step-up handler does.
        let mut s = resolve_did_session(&ks, did, now).await.unwrap();
        s.acr = "aal2".into();
        s.amr.push("did-signed".into());
        s.acr_expires_at = Some(now + 900);
        update_session(&ks, &s).await.unwrap();
        // A later message (within the window) observes the elevation — the
        // property that makes intrinsic-sender step-up take effect at all.
        let seen = resolve_did_session(&ks, did, now + 60).await.unwrap();
        assert_eq!(seen.acr, "aal2");
        assert!(seen.amr.iter().any(|m| m == "did-signed"));
    }

    #[tokio::test]
    async fn resolve_did_session_downgrades_after_window() {
        let (ks, _dir) = temp_sessions_ks();
        let did = "did:key:zResolveLapsed";
        let now = now_epoch();
        let mut s = resolve_did_session(&ks, did, now).await.unwrap();
        s.acr = "aal2".into();
        s.amr = vec!["did".into(), "did-signed".into()];
        s.acr_expires_at = Some(now + 900);
        update_session(&ks, &s).await.unwrap();
        // Past the deadline → downgraded to aal1, factors reset, downgrade
        // persisted so a single approval can't grant permanent aal2.
        let seen = resolve_did_session(&ks, did, now + 901).await.unwrap();
        assert_eq!(seen.acr, "aal1");
        assert_eq!(seen.acr_expires_at, None);
        assert_eq!(seen.amr, vec!["did".to_string()]);
        let stored = get_session(&ks, did).await.unwrap().unwrap();
        assert_eq!(stored.acr, "aal1");
        assert_eq!(stored.acr_expires_at, None);
    }

    /// #2625: a message inside `LAST_SEEN_GRANULARITY_SECS` of the last write
    /// leaves the row as it is (no store write); one at or past it advances
    /// `last_seen`; a lapsed elevation is persisted whatever the granularity.
    #[tokio::test]
    async fn resolve_did_session_writes_last_seen_at_the_rest_granularity() {
        let (ks, _dir) = temp_sessions_ks();
        let did = "did:key:zResolveGranular";
        let now = now_epoch();
        resolve_did_session(&ks, did, now).await.unwrap();
        let raw_before = ks.get_raw(session_key(did)).await.unwrap().unwrap();

        let seen = resolve_did_session(&ks, did, now + LAST_SEEN_GRANULARITY_SECS - 1)
            .await
            .unwrap();
        assert_eq!(seen.last_seen, now, "inside the granularity: not advanced");
        let raw_after = ks.get_raw(session_key(did)).await.unwrap().unwrap();
        assert_eq!(raw_before, raw_after, "inside the granularity: no write");

        let later = now + LAST_SEEN_GRANULARITY_SECS;
        let seen = resolve_did_session(&ks, did, later).await.unwrap();
        assert_eq!(seen.last_seen, later);
        assert_eq!(
            get_session(&ks, did).await.unwrap().unwrap().last_seen,
            later
        );

        // A lapsed elevation is written even one second after the last touch.
        let mut s = get_session(&ks, did).await.unwrap().unwrap();
        s.acr = "aal2".into();
        s.acr_expires_at = Some(later + 1);
        update_session(&ks, &s).await.unwrap();
        let seen = resolve_did_session(&ks, did, later + 1).await.unwrap();
        assert_eq!(seen.acr, "aal1");
        let stored = get_session(&ks, did).await.unwrap().unwrap();
        assert_eq!(stored.acr, "aal1");
        assert_eq!(stored.last_seen, later + 1);
    }

    #[tokio::test]
    async fn intrinsic_session_reaped_only_after_idle_ttl() {
        let (ks, _dir) = temp_sessions_ks();
        let did = "did:key:zIdle";
        let mut s = resolve_did_session(&ks, did, now_epoch()).await.unwrap();
        // Fresh: survives a sweep (session_id == did → idle-TTL branch).
        cleanup_expired_sessions(&ks, 60).await.unwrap();
        assert!(
            get_session(&ks, did).await.unwrap().is_some(),
            "a just-seen intrinsic session must not be reaped"
        );
        // Idle beyond the TTL: reaped.
        s.last_seen = now_epoch().saturating_sub(INTRINSIC_SESSION_IDLE_TTL_SECS + 10);
        s.created_at = s.last_seen;
        update_session(&ks, &s).await.unwrap();
        cleanup_expired_sessions(&ks, 60).await.unwrap();
        assert!(
            get_session(&ks, did).await.unwrap().is_none(),
            "an idle intrinsic session must be reaped"
        );
    }

    #[tokio::test]
    async fn rest_session_sweep_rule_unchanged_for_uuid_sessions() {
        let (ks, _dir) = temp_sessions_ks();
        // UUID session_id != did → REST branch, bounded by refresh deadline.
        let mut live = sample_session("uuid-live", "did:key:zRest", SessionState::Authenticated);
        live.refresh_token = Some("rt-live".into());
        live.refresh_expires_at = Some(now_epoch() + 3600);
        store_session(&ks, &live).await.unwrap();
        let mut dead = sample_session("uuid-dead", "did:key:zRest", SessionState::Authenticated);
        dead.refresh_token = Some("rt-dead".into());
        dead.refresh_expires_at = Some(now_epoch().saturating_sub(10));
        store_session(&ks, &dead).await.unwrap();
        cleanup_expired_sessions(&ks, 60).await.unwrap();
        assert!(get_session(&ks, "uuid-live").await.unwrap().is_some());
        assert!(get_session(&ks, "uuid-dead").await.unwrap().is_none());
    }

    // ── Orphan refresh-index entries ────────────────────────────────

    /// The gap a code fix alone cannot reach: entries written by logins
    /// that predate the retirement in `handle_authenticate`.
    ///
    /// They are not inert. `/auth/refresh` authorises from this index
    /// alone, so an orphan pointing at a DID works again as soon as that
    /// DID has a session row — it outlives a revocation and returns at
    /// the next login. Only the sweep removes them.
    #[tokio::test]
    async fn cleanup_removes_a_refresh_index_its_session_no_longer_names() {
        let (ks, _dir) = temp_sessions_ks();
        let now = now_epoch();
        let mut session = sample_session("did:key:zA", "did:key:zA", SessionState::Authenticated);
        session.refresh_token = Some("current-token".into());
        session.refresh_expires_at = Some(now + 86_400);
        store_session(&ks, &session).await.unwrap();
        // Written as a login before this change did: index entries only, no
        // current-token record, so the row is the only evidence of currency.
        for token in ["current-token", "token-from-an-earlier-login"] {
            ks.insert_raw(refresh_key(token), b"did:key:zA".to_vec())
                .await
                .unwrap();
        }

        cleanup_expired_sessions(&ks, 60).await.unwrap();

        assert_eq!(
            get_session_by_refresh(&ks, "current-token").await.unwrap(),
            Some("did:key:zA".to_string()),
            "the token the session names must survive",
        );
        assert!(
            get_session_by_refresh(&ks, "token-from-an-earlier-login")
                .await
                .unwrap()
                .is_none(),
            "the superseded entry must not resolve after the sweep",
        );
    }

    /// The sweep decides currency from the current-token record, not from
    /// the session row. Read-modify-write writers of the row (an activity
    /// touch, `resolve_did_session`, step-up) can put an older
    /// `refresh_token` back into it after a rotation; a sweep that trusted
    /// the row would then delete the index of the token the client holds and
    /// sign it out.
    #[tokio::test]
    async fn cleanup_keeps_the_current_token_when_the_row_names_an_older_one() {
        let (ks, _dir) = temp_sessions_ks();
        let now = now_epoch();
        let mut session = sample_session("did:key:zA", "did:key:zA", SessionState::Authenticated);
        session.refresh_token = Some("rotated".into());
        session.refresh_expires_at = Some(now + 86_400);
        store_session(&ks, &session).await.unwrap();
        store_refresh_index(&ks, "rotated", "did:key:zA")
            .await
            .unwrap();
        // The rotation: new token current, its predecessor's entry claimed.
        let mut after = session.clone();
        after.refresh_token = Some("successor".into());
        store_session(&ks, &after).await.unwrap();
        store_refresh_index(&ks, "successor", "did:key:zA")
            .await
            .unwrap();
        take_session_id_by_refresh(&ks, "rotated").await.unwrap();
        // The lost update: a writer that read the row before the rotation
        // saves it back.
        update_session(&ks, &session).await.unwrap();

        cleanup_expired_sessions(&ks, 60).await.unwrap();

        assert_eq!(
            get_session_by_refresh(&ks, "successor").await.unwrap(),
            Some("did:key:zA".to_string()),
        );
    }

    /// An entry whose session row is gone entirely — left by a
    /// revocation that removed only the token the row named.
    #[tokio::test]
    async fn cleanup_removes_a_refresh_index_whose_session_is_gone() {
        let (ks, _dir) = temp_sessions_ks();
        store_refresh_index(&ks, "stranded", "did:key:zVanished")
            .await
            .unwrap();

        cleanup_expired_sessions(&ks, 60).await.unwrap();

        assert!(
            get_session_by_refresh(&ks, "stranded")
                .await
                .unwrap()
                .is_none(),
        );
    }

    // ── Retired-token tombstones ────────────────────────────────────

    /// A `Rotated` tombstone for `successor`, retired `rotated_at` with
    /// `ttl` seconds of usefulness left.
    fn tombstone(session_id: &str, successor: &str, rotated_at: u64, ttl: u64) -> RefreshTombstone {
        RefreshTombstone {
            session_id: session_id.to_string(),
            did: session_id.to_string(),
            rotated_at,
            expires_at: rotated_at + ttl,
            successor_hash: refresh_token_hash(successor),
            cause: TombstoneCause::Rotated,
        }
    }

    #[tokio::test]
    async fn a_tombstone_round_trips_and_is_keyed_by_the_token_it_describes() {
        let (ks, _dir) = temp_sessions_ks();
        let now = now_epoch();
        store_refresh_tombstone(
            &ks,
            "spent",
            &tombstone("did:key:zA", "successor", now, 86_400),
        )
        .await
        .unwrap();

        let t = get_refresh_tombstone(&ks, "spent")
            .await
            .unwrap()
            .expect("tombstone");
        assert_eq!(t.session_id, "did:key:zA");
        assert_eq!(t.did, "did:key:zA");
        assert_eq!(t.rotated_at, now);
        assert_eq!(t.expires_at, now + 86_400);
        assert_eq!(t.successor_hash, refresh_token_hash("successor"));
        assert_eq!(t.cause, TombstoneCause::Rotated);

        assert!(
            get_refresh_tombstone(&ks, "some-other-token")
                .await
                .unwrap()
                .is_none(),
            "tombstones must not leak across tokens",
        );
    }

    /// A record written before `cause` and `did` existed must still
    /// decode, and must default to the conservative reading: `Rotated`,
    /// the only cause the grace window was ever applied to.
    #[tokio::test]
    async fn a_tombstone_without_the_newer_fields_still_decodes() {
        let (ks, _dir) = temp_sessions_ks();
        let legacy = serde_json::json!({
            "session_id": "did:key:zA",
            "rotated_at": 1_000_u64,
            "expires_at": 2_000_u64,
            "successor_hash": refresh_token_hash("next"),
        });
        ks.insert(format!("rotated:{}", refresh_token_hash("old")), &legacy)
            .await
            .unwrap();

        let t = get_refresh_tombstone(&ks, "old")
            .await
            .unwrap()
            .expect("a legacy tombstone must still decode");
        assert_eq!(t.cause, TombstoneCause::Rotated);
        assert_eq!(t.did, "");
    }

    /// Neither the tombstoned token nor its successor may be recoverable
    /// from the stored bytes — the record exists to recognise tokens,
    /// not to hold them.
    #[tokio::test]
    async fn a_tombstone_stores_no_token_in_recoverable_form() {
        let (ks, _dir) = temp_sessions_ks();
        store_refresh_tombstone(
            &ks,
            "spent-secret-uuid",
            &tombstone("did:key:zA", "successor-secret-uuid", now_epoch(), 86_400),
        )
        .await
        .unwrap();

        for (key, value) in ks.prefix_iter_raw("rotated:").await.unwrap() {
            let rendered = format!(
                "{}{}",
                String::from_utf8_lossy(&key),
                String::from_utf8_lossy(&value)
            );
            assert!(!rendered.contains("spent-secret-uuid"), "{rendered}");
            assert!(!rendered.contains("successor-secret-uuid"), "{rendered}");
        }
    }

    #[tokio::test]
    async fn cleanup_reaps_only_tombstones_past_their_own_deadline() {
        let (ks, _dir) = temp_sessions_ks();
        let now = now_epoch();
        // Retired 10s ago with a 1h TTL — still useful for detection.
        store_refresh_tombstone(
            &ks,
            "fresh",
            &tombstone("did:key:zA", "next", now - 10, 3600),
        )
        .await
        .unwrap();
        // Retired two days ago with a 1-day TTL — the token it describes
        // would be refused on expiry anyway.
        store_refresh_tombstone(
            &ks,
            "stale",
            &tombstone("did:key:zA", "next", now - 172_800, 86_400),
        )
        .await
        .unwrap();

        cleanup_expired_sessions(&ks, 60).await.unwrap();

        assert!(get_refresh_tombstone(&ks, "fresh").await.unwrap().is_some());
        assert!(get_refresh_tombstone(&ks, "stale").await.unwrap().is_none());
    }

    /// The post-revocation replay is the case most worth catching, so a
    /// tombstone must outlive the session it points at rather than being
    /// swept alongside it.
    #[tokio::test]
    async fn cleanup_keeps_a_tombstone_whose_session_is_already_gone() {
        let (ks, _dir) = temp_sessions_ks();
        let now = now_epoch();
        store_refresh_tombstone(
            &ks,
            "spent",
            &tombstone("did:key:zGone", "next", now, 86_400),
        )
        .await
        .unwrap();
        // No `session:did:key:zGone` row exists at all.

        cleanup_expired_sessions(&ks, 60).await.unwrap();

        assert!(
            get_refresh_tombstone(&ks, "spent").await.unwrap().is_some(),
            "a dead session must not blind the detector",
        );
    }

    // ── now_epoch ───────────────────────────────────────────────────

    #[test]
    fn now_epoch_is_monotonic() {
        // Guard against the fallback path (0 on clock < UNIX_EPOCH)
        // silently returning without the test noticing. If this test
        // fires on a machine with a broken clock, the fallback is
        // doing its job — rerun on a sane host.
        let t = now_epoch();
        assert!(t > 1_700_000_000, "epoch should be post-2023; got {t}");
    }

    /// A row written before `not_after` existed carries no such member. It
    /// must still load — as an unbounded session, the behaviour it was
    /// issued under — and an unbounded row must serialise without the
    /// member, so existing rows stay byte-identical.
    #[test]
    fn a_row_written_before_not_after_existed_loads_as_unbounded() {
        let old = serde_json::json!({
            "session_id": "s-1",
            "did": "did:key:zOld",
            "challenge": "",
            "state": "Authenticated",
            "created_at": 1_700_000_000u64,
            "last_seen": 1_700_000_000u64,
            "refresh_token": "rt",
            "refresh_expires_at": 1_700_086_400u64,
            "tee_attested": false,
            "amr": ["did"],
            "acr": "aal1"
        });
        let s: Session = serde_json::from_value(old).expect("an old row loads");
        assert_eq!(s.not_after, None);
        assert!(!s.past_end(u64::MAX));
        assert_eq!(s.clamp_to_end(u64::MAX), u64::MAX);
        let back = serde_json::to_value(&s).unwrap();
        assert!(back.get("not_after").is_none(), "{back}");
    }

    #[test]
    fn a_bounded_session_clamps_and_ends_at_not_after() {
        let mut s = sample_session("s-2", "did:key:zNew", SessionState::Authenticated);
        s.not_after = Some(1_000);
        assert_eq!(s.clamp_to_end(900), 900);
        assert_eq!(s.clamp_to_end(5_000), 1_000);
        assert!(!s.past_end(999));
        assert!(s.past_end(1_000), "the end itself is past it");
        let round: Session = serde_json::from_value(serde_json::to_value(&s).unwrap()).unwrap();
        assert_eq!(round.not_after, Some(1_000));
    }

    // ── Pending-challenge index ─────────────────────────────────────

    fn pending_ids(pending: &[Session]) -> Vec<&str> {
        pending.iter().map(|s| s.session_id.as_str()).collect()
    }

    #[tokio::test]
    async fn pending_challenges_are_listed_per_subject_oldest_first() {
        let (ks, _dir) = temp_sessions_ks();
        let mut newer = sample_session("c-new", "did:web:a", SessionState::ChallengeSent);
        newer.created_at = 200;
        let mut older = sample_session("c-old", "did:web:a", SessionState::ChallengeSent);
        older.created_at = 100;
        store_session(&ks, &newer).await.unwrap();
        store_session(&ks, &older).await.unwrap();
        // `did:web:a:b` starts with `did:web:a:` — hashing the DID is what
        // keeps its challenges out of `did:web:a`'s listing.
        store_session(
            &ks,
            &sample_session("c-other", "did:web:a:b", SessionState::ChallengeSent),
        )
        .await
        .unwrap();
        store_session(
            &ks,
            &sample_session("s-authed", "did:web:a", SessionState::Authenticated),
        )
        .await
        .unwrap();

        let pending = list_pending_challenges(&ks, "did:web:a").await.unwrap();
        assert_eq!(pending_ids(&pending), ["c-old", "c-new"]);
    }

    /// The per-DID cap's count comes from the index, so it sees only `did`'s
    /// own challenges and ignores everyone else's rows, including a DID that
    /// shares its prefix.
    #[tokio::test]
    async fn pending_challenges_are_counted_from_the_per_did_index() {
        let (ks, _dir) = temp_sessions_ks();
        for id in ["a1", "a2", "a3"] {
            store_session(
                &ks,
                &sample_session(id, "did:web:a", SessionState::ChallengeSent),
            )
            .await
            .unwrap();
        }
        for id in ["b1", "b2"] {
            store_session(
                &ks,
                &sample_session(id, "did:web:a:b", SessionState::ChallengeSent),
            )
            .await
            .unwrap();
        }
        store_session(
            &ks,
            &sample_session("a-authed", "did:web:a", SessionState::Authenticated),
        )
        .await
        .unwrap();

        assert_eq!(count_pending_challenges(&ks, "did:web:a").await.unwrap(), 3);
        assert_eq!(
            count_pending_challenges(&ks, "did:web:a:b").await.unwrap(),
            2
        );
        assert_eq!(count_pending_challenges(&ks, "did:web:z").await.unwrap(), 0);

        take_session(&ks, "a1").await.unwrap().expect("row");
        update_session(
            &ks,
            &sample_session("a2", "did:web:a", SessionState::Authenticated),
        )
        .await
        .unwrap();
        assert_eq!(count_pending_challenges(&ks, "did:web:a").await.unwrap(), 1);
    }

    #[tokio::test]
    async fn a_challenge_leaves_the_index_when_its_row_is_taken_or_deleted() {
        let (ks, _dir) = temp_sessions_ks();
        for id in ["taken", "authed", "deleted"] {
            store_session(
                &ks,
                &sample_session(id, "did:key:zA", SessionState::ChallengeSent),
            )
            .await
            .unwrap();
        }

        take_session(&ks, "taken").await.unwrap().expect("row");
        update_session(
            &ks,
            &sample_session("authed", "did:key:zA", SessionState::Authenticated),
        )
        .await
        .unwrap();
        delete_session(&ks, "deleted").await.unwrap();

        assert!(
            list_pending_challenges(&ks, "did:key:zA")
                .await
                .unwrap()
                .is_empty(),
            "a row that moved on is no longer a pending challenge"
        );
        let left: Vec<Vec<u8>> = ks
            .prefix_iter_raw(pending_challenge_prefix("did:key:zA"))
            .await
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert_eq!(
            left,
            [pending_challenge_key("did:key:zA", "authed").into_bytes()],
            "taken and deleted challenges leave the index; the moved-on row's \
             entry waits for the sweep"
        );
    }

    /// Listing is read-only: an entry whose row is gone is skipped, not
    /// removed, so a lister outside the cap lock cannot race a challenge
    /// being written (index first, then row).
    #[tokio::test]
    async fn listing_skips_an_index_entry_without_its_row_and_leaves_it() {
        let (ks, _dir) = temp_sessions_ks();
        store_session(
            &ks,
            &sample_session("orphaned", "did:key:zA", SessionState::ChallengeSent),
        )
        .await
        .unwrap();
        // The row goes some way that does not know about the index.
        ks.remove(session_key("orphaned")).await.unwrap();

        assert!(
            list_pending_challenges(&ks, "did:key:zA")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            ks.get_raw(pending_challenge_key("did:key:zA", "orphaned"))
                .await
                .unwrap()
                .is_some()
        );
    }

    /// `created_at` has one-second resolution; challenges issued in the same
    /// second are listed in the order they were issued, not by session id.
    #[tokio::test]
    async fn challenges_issued_in_the_same_second_are_listed_in_issue_order() {
        let (ks, _dir) = temp_sessions_ks();
        // Session ids in reverse lexical order, so key order is not issue order.
        let ids = ["c-9", "c-5", "c-1"];
        for id in ids {
            let mut row = sample_session(id, "did:key:zA", SessionState::ChallengeSent);
            row.created_at = 1_000;
            store_session(&ks, &row).await.unwrap();
        }
        let pending = list_pending_challenges(&ks, "did:key:zA").await.unwrap();
        assert_eq!(pending_ids(&pending), ids);
    }

    #[tokio::test]
    async fn cleanup_removes_expired_pending_challenge_entries() {
        let (ks, _dir) = temp_sessions_ks();
        let mut expired = sample_session("expired", "did:key:zA", SessionState::ChallengeSent);
        expired.created_at = now_epoch() - 1_000;
        store_session(&ks, &expired).await.unwrap();
        let mut orphan = sample_session("orphan", "did:key:zA", SessionState::ChallengeSent);
        orphan.created_at = now_epoch() - 1_000;
        store_session(&ks, &orphan).await.unwrap();
        ks.remove(session_key("orphan")).await.unwrap();
        store_session(
            &ks,
            &sample_session("live", "did:key:zA", SessionState::ChallengeSent),
        )
        .await
        .unwrap();

        cleanup_expired_sessions(&ks, 300).await.unwrap();

        let left: Vec<Vec<u8>> = ks
            .prefix_iter_raw(pending_challenge_prefix("did:key:zA"))
            .await
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert_eq!(
            left,
            [pending_challenge_key("did:key:zA", "live").into_bytes()]
        );
    }
}
