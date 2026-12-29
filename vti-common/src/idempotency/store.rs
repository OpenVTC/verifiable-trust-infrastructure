//! Persistent idempotency cache: `(principal, key) → CacheEntry`.

use std::net::IpAddr;

use axum::extract::ConnectInfo;
use axum::http::request::Parts;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::class::IdempotencyClass;
use crate::error::AppError;
use crate::store::expiry_index::{ExpiryIndex, RecordState, SweepCount, Unreadable};
use crate::store::{Batch, KeyspaceHandle};

/// Records ordered by expiry, so the sweep reads only what expired (#2626):
/// rows `idem-exp:{deadline}:idem:{principal}:{key}`. Records an older build
/// wrote are indexed by the first sweep that runs without the marker.
const EXPIRY: ExpiryIndex = ExpiryIndex {
    record_prefix: b"idem:",
    index_prefix: b"idem-exp:",
    marker: b"meta:idem-exp-index",
};

/// Remove every expired idempotency record in `ks`, reading only the ones due
/// (bounded pages over the expiry index, never one read of every record —
/// each holds a whole response, and over vsock that read is one frame that
/// stops fitting, #2626). An unreadable record is removed.
pub async fn sweep_expired(
    ks: &KeyspaceHandle,
    now: std::time::SystemTime,
) -> Result<SweepCount, AppError> {
    EXPIRY
        .sweep(
            ks,
            now,
            Unreadable::Remove,
            |v| match serde_json::from_slice::<CacheEntry>(v) {
                Ok(entry) if entry.is_expired(now) => RecordState::Expired,
                Ok(entry) => RecordState::Live(entry.expires_at),
                Err(_) => RecordState::Unreadable,
            },
        )
        .await
}

/// `response_body` as a base64 string rather than a JSON array of numbers,
/// which costs three to four bytes per byte on disk, in the journal and in
/// every sweep's decode (#2629). Reads both forms, so a record an older build
/// wrote still replays.
mod body_bytes {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::de::{self, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Vec<u8>, D::Error> {
        struct BodyVisitor;
        impl<'de> Visitor<'de> for BodyVisitor {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a base64 string or an array of bytes")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Vec<u8>, E> {
                STANDARD.decode(v).map_err(E::custom)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Vec<u8>, A::Error> {
                let mut out = Vec::with_capacity(items.size_hint().unwrap_or(0));
                while let Some(b) = items.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }
        de.deserialize_any(BodyVisitor)
    }
}

/// Identifier scoping the idempotency cache. **Never plaintext on
/// disk** — the principal bytes are hashed and the hash becomes part
/// of the storage key. Different principals therefore inhabit
/// disjoint namespaces.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Principal {
    /// Authenticated request — principal is the bearer credential
    /// itself (hashed at storage time, never persisted in the clear).
    /// Different tokens are different principals; token rotation
    /// resets the cache namespace (conservatively).
    AuthToken(Vec<u8>),
    /// Unauthenticated request scoped to the source IP. Phase-0
    /// unauth surfaces are `/v1/join-requests` and `/v1/install/*`;
    /// the IP-scoping prevents one IP's idempotent retry returning
    /// another IP's cached response.
    Ip(IpAddr),
    /// Authenticated request scoped to the caller's **DID**.
    ///
    /// Preferred over [`Principal::AuthToken`] wherever the DID is known,
    /// for two reasons. It survives token rotation, so a retry that
    /// straddles a refresh still lands in the same namespace — with the
    /// token as the principal, rotating mid-retry silently starts a fresh
    /// cache and re-runs the operation, which is the failure the cache
    /// exists to prevent. And it is the *only* identity the DIDComm and
    /// TSP transports have: neither carries a bearer token, so a
    /// Trust-Task caller on either transport would otherwise collapse to
    /// [`Principal::Anonymous`] and share a namespace with every other
    /// caller.
    Did(String),
    /// Fallback when neither Authorization nor `ConnectInfo` is
    /// available (e.g. unit tests). Cache is effectively shared
    /// across anonymous callers — acceptable because no Phase-0
    /// production path lacks both signals.
    Anonymous,
}

impl Principal {
    /// 32-byte hash of the principal — the actual cache namespace.
    /// Stable across calls; equal `Principal`s hash to equal bytes.
    pub fn hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        match self {
            Principal::AuthToken(bytes) => {
                hasher.update(b"auth-token:");
                hasher.update(bytes);
            }
            Principal::Did(did) => {
                hasher.update(b"did:");
                hasher.update(did.as_bytes());
            }
            Principal::Ip(ip) => {
                hasher.update(b"ip:");
                hasher.update(ip.to_string().as_bytes());
            }
            Principal::Anonymous => {
                hasher.update(b"anonymous");
            }
        }
        hasher.finalize().into()
    }
}

/// Derive a [`Principal`] from request parts.
///
/// Prefers the Authorization header (hashed) when present, falls
/// back to `ConnectInfo<SocketAddr>` (which Axum populates from
/// `into_make_service_with_connect_info`), and finally to
/// [`Principal::Anonymous`].
///
/// Public so a service can inspect / log the principal without
/// re-implementing the precedence.
pub fn principal_from_request(parts: &Parts) -> Principal {
    if let Some(auth) = parts.headers.get(axum::http::header::AUTHORIZATION) {
        return Principal::AuthToken(auth.as_bytes().to_vec());
    }
    if let Some(ConnectInfo(addr)) = parts.extensions.get::<ConnectInfo<std::net::SocketAddr>>() {
        return Principal::Ip(addr.ip());
    }
    Principal::Anonymous
}

// ---------------------------------------------------------------------------
// Cache entry
// ---------------------------------------------------------------------------

/// What stage of its life a [`CacheEntry`] is in.
///
/// The HTTP middleware only ever writes [`EntryState::Completed`], which is
/// why that is the serde default: a record written before this enum existed
/// reads back as a completed one, unchanged.
///
/// The other two variants exist for callers that claim a key *before* running
/// the operation — see [`IdempotencyStore::claim`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum EntryState {
    /// Claimed, but the outcome is not known yet — the first attempt is still
    /// running. A concurrent attempt seeing this must wait, not proceed.
    InFlight,
    /// Finished. The response fields hold the original response verbatim.
    #[default]
    Completed,
    /// Finished, and the response deliberately **not** retained — because it
    /// carried secret material, or exceeded the caller's size cap. The effect
    /// is still deduplicated; only the replay is unavailable, and a caller
    /// seeing this should say so rather than answer with an empty body.
    CompletedNotRetained,
}

/// Persisted cache record. The response is held in full so a retry
/// reproduces every header + body byte the original delivered.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheEntry {
    /// Which stage this record is in. Defaults to [`EntryState::Completed`]
    /// so records written by the HTTP middleware — which has no in-flight
    /// stage — deserialize unchanged.
    #[serde(default)]
    pub state: EntryState,
    pub idempotency_key: String,
    /// SHA-256 over the request body. Differing hashes for the same
    /// `(principal, key)` cause [`AppError::IdempotencyKeyConflict`].
    pub request_hash: [u8; 32],
    pub response_status: u16,
    pub response_headers: Vec<(String, String)>,
    /// Stored as base64; an older record's array of numbers still reads.
    #[serde(with = "body_bytes")]
    pub response_body: Vec<u8>,
    pub class: IdempotencyClass,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: std::time::SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub expires_at: std::time::SystemTime,
}

impl CacheEntry {
    pub fn is_expired(&self, now: std::time::SystemTime) -> bool {
        self.expires_at <= now
    }

    /// Whether the outcome is still unknown.
    pub fn is_in_flight(&self) -> bool {
        self.state == EntryState::InFlight
    }

    /// Whether [`Self::response_body`] holds the original response.
    ///
    /// False for an in-flight claim (no outcome yet) and for a deliberately
    /// unretained one — in both cases the body field is empty, and answering
    /// a retry with it would be answering with a lie.
    pub fn has_replayable_response(&self) -> bool {
        self.state == EntryState::Completed
    }
}

// ---------------------------------------------------------------------------
// IdempotencyStore
// ---------------------------------------------------------------------------

/// How many times a conditional write re-reads a record another attempt
/// changed between the read and the write. Each lost attempt is another
/// attempt's applied write; the bound only stops a pathological stream.
const WRITE_ATTEMPTS: usize = 64;

/// Wraps an `idempotency` keyspace. Cheap to clone — the underlying
/// keyspace handle is `Arc`-shared.
#[derive(Clone)]
pub struct IdempotencyStore {
    ks: KeyspaceHandle,
}

impl IdempotencyStore {
    pub fn new(ks: KeyspaceHandle) -> Self {
        Self { ks }
    }

    /// Look up an existing entry. **Expired entries are treated as
    /// absent** so a long-stale cached response is never served, even
    /// if a background sweeper hasn't yet reclaimed the disk space.
    pub async fn get(
        &self,
        principal_hash: &[u8; 32],
        key: &str,
    ) -> Result<Option<CacheEntry>, AppError> {
        let storage_key = storage_key(principal_hash, key);
        let entry: Option<CacheEntry> = self.ks.get(storage_key).await?;
        let now = affinidi_time::now();
        Ok(entry.filter(|e| !e.is_expired(now)))
    }

    /// Insert or replace a cache entry. Caller is responsible for
    /// setting `expires_at = created_at + class.ttl_seconds()`.
    pub async fn put(&self, principal_hash: &[u8; 32], entry: &CacheEntry) -> Result<(), AppError> {
        let storage_key = storage_key(principal_hash, &entry.idempotency_key);
        EXPIRY
            .insert(&self.ks, entry.expires_at, &storage_key)
            .await?;
        self.ks.insert(storage_key, entry).await
    }

    /// Claim `(principal, key)` **before** running the operation.
    ///
    /// This is the difference between deduplicating a *finished* request and
    /// deduplicating a request at all. [`Self::get`] followed by
    /// [`Self::put`] leaves a window: two concurrent attempts both read
    /// `None`, both run, and both produce the effect the cache exists to
    /// prevent. Claiming closes it — the write is `insert_if_absent`, so
    /// exactly one attempt wins and the other is told to wait.
    ///
    /// It also survives a crash, without performing the operation twice. An
    /// attempt that dies between claiming and completing leaves an
    /// [`EntryState::InFlight`] record. Within `in_flight_grace` of the claim
    /// that is [`ClaimOutcome::InFlight`] (it may still be running); after
    /// it, [`ClaimOutcome::Abandoned`] — and the key is **never reclaimed**
    /// while the record lives. The dead attempt may have committed its effect
    /// and died before recording it, and nothing here can tell that apart from
    /// one that died first, so running it again could be the second effect the
    /// key exists to prevent (VTI-OPS-061, #2402). Only an *expired* record —
    /// past its retention, the window inside which a key means anything — is
    /// claimed afresh.
    ///
    /// The caller must finish with [`Self::complete`] or [`Self::release`];
    /// a claim left dangling holds its key until the record expires.
    ///
    /// The record lasts the class TTL. A caller whose requests are documents
    /// with an acceptance window uses [`Self::claim_retained`] instead.
    pub async fn claim(
        &self,
        principal_hash: &[u8; 32],
        key: &str,
        request_hash: [u8; 32],
        class: IdempotencyClass,
        in_flight_grace: std::time::Duration,
    ) -> Result<ClaimOutcome, AppError> {
        self.claim_retained(
            principal_hash,
            key,
            request_hash,
            class,
            in_flight_grace,
            None,
        )
        .await
    }

    /// [`Self::claim`], keeping the record until at least `retain_until`.
    ///
    /// **VTI-OPS-066**: a keyed operation's record must last until the latest
    /// acceptance end (plus the skew) of any document carrying the key that the
    /// node has accepted. The attempts at one operation are separate documents —
    /// each retry, and each new document a producer issues under VTI-TRN-046,
    /// has its own `id` and `issuedAt` — and one stating an `expiresAt` is
    /// acceptable for up to thirty days (VTI-OPS-028). A record kept only for
    /// the class TTL would let the attempt arriving after it perform the
    /// operation again.
    ///
    /// So `retain_until` is the acceptance end of the document being claimed
    /// for, and the record's expiry is the later of it and the class TTL — on
    /// a new claim, and on a repeat of the same request (completed, in flight
    /// or abandoned), which extends the record it finds. A different request
    /// under the key is refused as [`ClaimOutcome::Conflict`] and extends
    /// nothing: it was not accepted under the key.
    pub async fn claim_retained(
        &self,
        principal_hash: &[u8; 32],
        key: &str,
        request_hash: [u8; 32],
        class: IdempotencyClass,
        in_flight_grace: std::time::Duration,
        retain_until: Option<std::time::SystemTime>,
    ) -> Result<ClaimOutcome, AppError> {
        let now = affinidi_time::now();
        let ttl_end = now + std::time::Duration::from_secs(class.ttl_seconds());
        let pending = CacheEntry {
            state: EntryState::InFlight,
            idempotency_key: key.to_string(),
            request_hash,
            response_status: 0,
            response_headers: Vec::new(),
            response_body: Vec::new(),
            class,
            created_at: now,
            expires_at: retain_until.map_or(ttl_end, |until| until.max(ttl_end)),
        };
        let sk = storage_key(principal_hash, key);

        // Every write below is conditional on the row as read — absent, or
        // exactly the expired / stale record the decision was made on — so of
        // any number of attempts reclaiming one key exactly one wins. Writing
        // the reclaim unconditionally after the read let every attempt that
        // read the same stale record take it, and each run the operation.
        for _ in 0..WRITE_ATTEMPTS {
            // Indexed first: an index row without its record is dropped by the
            // sweep, a record without one would never be swept.
            EXPIRY.insert(&self.ks, pending.expires_at, &sk).await?;
            if self.ks.insert_if_absent(sk.clone(), &pending).await? {
                return Ok(ClaimOutcome::Claimed);
            }

            let Some(raw) = self.ks.get_raw(sk.clone()).await? else {
                // Raced the sweeper, or a release. Nothing holds the key now;
                // claim it through `insert_if_absent` like anyone else.
                continue;
            };
            let mut existing: CacheEntry = serde_json::from_slice(&raw)?;

            // Checked before the in-flight branch: a mismatched body is a
            // caller error whichever stage the first attempt is in, and
            // reporting "wait and try again" to a request that will never be
            // accepted would send the caller round a loop it cannot exit.
            if !existing.is_expired(now) {
                if existing.request_hash != request_hash {
                    return Ok(ClaimOutcome::Conflict);
                }
                // A repeat of the same request: the record must outlast this
                // document's acceptance end too (VTI-OPS-066). Written only
                // over the row as read, so a completion landing meanwhile is
                // not undone; on a lost race, decide again on what it wrote.
                if let Some(until) = retain_until
                    && until > existing.expires_at
                {
                    existing.expires_at = until;
                    let mut batch = Batch::new();
                    batch
                        .require_unchanged(sk.clone(), raw)
                        .insert(sk.clone(), &existing)?;
                    EXPIRY.stage(&mut batch, until, &sk);
                    if !self.ks.apply_batch(batch).await?.is_applied() {
                        continue;
                    }
                }
                if existing.is_in_flight() {
                    // Past the grace the claiming attempt cannot still be
                    // running: it died, and whether its effect happened is
                    // unknown. Never reclaimed — see the method docs.
                    // A claim dated after `now` (the clock stepped back) is
                    // not past it.
                    if now
                        .duration_since(existing.created_at)
                        .is_ok_and(|held| held > in_flight_grace)
                    {
                        return Ok(ClaimOutcome::Abandoned {
                            claimed_at: existing.created_at,
                        });
                    }
                    return Ok(ClaimOutcome::InFlight);
                }
                return Ok(ClaimOutcome::Completed(Box::new(existing)));
            }

            let mut batch = Batch::new();
            batch
                .require_unchanged(sk.clone(), raw)
                .insert(sk.clone(), &pending)?;
            EXPIRY.stage(&mut batch, pending.expires_at, &sk);
            if self.ks.apply_batch(batch).await?.is_applied() {
                return Ok(ClaimOutcome::Claimed);
            }
            // Another attempt reclaimed (or completed) it first: decide again
            // against what it wrote.
        }
        Err(AppError::Conflict(
            "idempotency key kept changing while it was being claimed".into(),
        ))
    }

    /// Record the outcome of a claimed key.
    ///
    /// `response` is `None` when the body must not be retained — a
    /// secret-bearing or oversized response. The record still marks the
    /// operation done, so the duplicate effect is still prevented; only the
    /// replay is given up, and [`EntryState::CompletedNotRetained`] says so
    /// explicitly rather than leaving an empty body to be misread as one.
    ///
    /// Written only while the in-flight claim is still the row read: a claim
    /// released (or swept) meanwhile is not resurrected, and an outcome
    /// another attempt already recorded is not overwritten.
    pub async fn complete(
        &self,
        principal_hash: &[u8; 32],
        key: &str,
        response: Option<CompletedResponse>,
    ) -> Result<(), AppError> {
        let sk = storage_key(principal_hash, key);
        for _ in 0..WRITE_ATTEMPTS {
            let Some(raw) = self.ks.get_raw(sk.clone()).await? else {
                // The claim went away underneath us. Nothing to complete, and
                // writing a fresh record here would resurrect a key the sweeper
                // (or a reclaim) deliberately dropped.
                return Ok(());
            };
            let mut entry: CacheEntry = serde_json::from_slice(&raw)?;
            if !entry.is_in_flight() {
                return Ok(());
            }
            match response.clone() {
                Some(r) => {
                    entry.state = EntryState::Completed;
                    entry.response_status = r.status;
                    entry.response_headers = r.headers;
                    entry.response_body = r.body;
                }
                None => {
                    entry.state = EntryState::CompletedNotRetained;
                    entry.response_status = 0;
                    entry.response_headers = Vec::new();
                    entry.response_body = Vec::new();
                }
            }
            let mut batch = Batch::new();
            batch
                .require_unchanged(sk.clone(), raw)
                .insert(sk.clone(), &entry)?;
            if self.ks.apply_batch(batch).await?.is_applied() {
                return Ok(());
            }
        }
        Err(AppError::Conflict(
            "idempotency key kept changing while its outcome was recorded".into(),
        ))
    }

    /// Drop a claim without recording an outcome.
    ///
    /// For the case where the operation *failed*: the effect never happened,
    /// so a retry should be allowed to actually run rather than be answered
    /// with the failure. Caching failures would turn one transient error into
    /// a sticky one for the lifetime of the record.
    ///
    /// A store batch rather than a plain remove, so it is ordered against
    /// [`Self::complete`]'s conditional write: that either lands first (and is
    /// released here) or finds the claim gone. A plain remove could land
    /// between the completion's check and its commit and be undone by it.
    pub async fn release(&self, principal_hash: &[u8; 32], key: &str) -> Result<(), AppError> {
        let mut batch = Batch::new();
        batch.remove(storage_key(principal_hash, key));
        self.ks.apply_batch(batch).await?;
        Ok(())
    }
}

/// The response fields to record against a completed claim.
#[derive(Debug, Clone)]
pub struct CompletedResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// What [`IdempotencyStore::claim`] found.
#[derive(Debug)]
#[non_exhaustive]
pub enum ClaimOutcome {
    /// The key is ours. Run the operation, then `complete` or `release`.
    Claimed,
    /// An attempt with the same request is still running. Answer "try again"
    /// — not "duplicate", because at this instant nobody knows the outcome.
    InFlight,
    /// An attempt with the same request claimed the key longer ago than the
    /// grace and never recorded an outcome: it died, and whether it took
    /// effect is unknown. The key is not handed out again until the record
    /// expires, because running the operation a second time could be the
    /// duplicate the key exists to prevent (VTI-OPS-061). Answer "outcome
    /// unknown" — the caller must find out what happened and use a new key.
    Abandoned {
        /// When the dead attempt claimed the key.
        claimed_at: std::time::SystemTime,
    },
    /// The request already ran. Replay it if
    /// [`CacheEntry::has_replayable_response`], otherwise say it happened and
    /// the result is not retained.
    Completed(Box<CacheEntry>),
    /// This key was already used for a *different* request. Answering it with
    /// the first request's result would be answering the wrong question.
    Conflict,
}

fn storage_key(principal_hash: &[u8; 32], key: &str) -> Vec<u8> {
    // Hex-encode the principal hash so the resulting fjall key stays
    // ASCII for grepping during debugging. Newlines / NUL bytes are
    // rejected upstream by the idempotency middleware's header
    // validation, so the unencoded `key` part is safe to embed
    // directly.
    let mut out = Vec::with_capacity(64 + key.len() + 5);
    out.extend_from_slice(b"idem:");
    out.extend_from_slice(hex::encode(principal_hash).as_bytes());
    out.push(b':');
    out.extend_from_slice(key.as_bytes());
    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::StoreConfig;
    use crate::store::Store;
    use std::time::Duration;

    fn temp_store() -> (IdempotencyStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = StoreConfig {
            data_dir: dir.path().to_path_buf(),
        };
        let store = Store::open(&cfg).expect("store");
        let ks = store.keyspace("idempotency-test").expect("ks");
        (IdempotencyStore::new(ks), dir)
    }

    fn sample_entry() -> CacheEntry {
        let now = affinidi_time::now();
        CacheEntry {
            state: EntryState::Completed,
            idempotency_key: "key-1".into(),
            request_hash: [0xAB; 32],
            response_status: 201,
            response_headers: vec![("content-type".into(), "application/json".into())],
            response_body: br#"{"ok":true}"#.to_vec(),
            class: IdempotencyClass::NonDestructive,
            created_at: now,
            expires_at: now + Duration::from_secs(IdempotencyClass::NonDestructive.ttl_seconds()),
        }
    }

    #[test]
    fn principal_hash_is_stable_and_distinct_across_kinds() {
        let a = Principal::AuthToken(b"Bearer abc".to_vec());
        let a_again = Principal::AuthToken(b"Bearer abc".to_vec());
        let b = Principal::AuthToken(b"Bearer xyz".to_vec());
        let ip = Principal::Ip(IpAddr::V4("127.0.0.1".parse().unwrap()));
        let anon = Principal::Anonymous;

        assert_eq!(a.hash(), a_again.hash());
        assert_ne!(a.hash(), b.hash());
        assert_ne!(a.hash(), ip.hash());
        assert_ne!(a.hash(), anon.hash());
        assert_ne!(ip.hash(), anon.hash());
    }

    #[tokio::test]
    async fn put_then_get_returns_entry() {
        let (store, _dir) = temp_store();
        let principal = Principal::AuthToken(b"Bearer t".to_vec()).hash();
        let entry = sample_entry();

        store.put(&principal, &entry).await.unwrap();
        let got = store.get(&principal, &entry.idempotency_key).await.unwrap();
        assert_eq!(got.as_ref(), Some(&entry));
    }

    #[tokio::test]
    async fn entries_are_scoped_by_principal() {
        let (store, _dir) = temp_store();
        let a = Principal::AuthToken(b"alice".to_vec()).hash();
        let b = Principal::AuthToken(b"bob".to_vec()).hash();
        let entry = sample_entry();

        store.put(&a, &entry).await.unwrap();
        let got_a = store.get(&a, &entry.idempotency_key).await.unwrap();
        let got_b = store.get(&b, &entry.idempotency_key).await.unwrap();
        assert!(got_a.is_some());
        assert!(got_b.is_none(), "principal scoping leaked");
    }

    const GRACE: Duration = Duration::from_secs(60 * 10);

    /// The property `get` + `put` cannot provide: two concurrent attempts, one
    /// winner. Without this, both read `None` and both run the operation.
    #[tokio::test]
    async fn a_second_claim_on_the_same_request_does_not_also_win() {
        let (store, _d) = temp_store();
        let p = Principal::Did("did:web:alice".into()).hash();

        let first = store
            .claim(&p, "k", [1u8; 32], IdempotencyClass::NonDestructive, GRACE)
            .await
            .expect("claim");
        assert!(matches!(first, ClaimOutcome::Claimed));

        let second = store
            .claim(&p, "k", [1u8; 32], IdempotencyClass::NonDestructive, GRACE)
            .await
            .expect("claim");
        assert!(
            matches!(second, ClaimOutcome::InFlight),
            "a concurrent attempt must be told to wait, got {second:?}"
        );
    }

    /// Attempts racing to reclaim one expired record: exactly one wins. An
    /// unconditional write after the read let every one of them reclaim it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn racing_reclaims_of_an_expired_claim_have_one_winner() {
        let (store, _d) = temp_store();
        let p = Principal::Did("did:web:alice".into()).hash();
        for round in 0..40 {
            let key = format!("k{round}");
            let mut stale = sample_entry();
            stale.idempotency_key = key.clone();
            stale.state = EntryState::InFlight;
            stale.request_hash = [1u8; 32];
            stale.created_at = affinidi_time::now() - std::time::Duration::from_secs(3_600 * 25);
            stale.expires_at = affinidi_time::now() - std::time::Duration::from_secs(3_600);
            store.put(&p, &stale).await.unwrap();

            let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(16));
            let mut tasks = Vec::new();
            for _ in 0..16 {
                let (store, barrier, key) = (store.clone(), barrier.clone(), key.clone());
                tasks.push(tokio::spawn(async move {
                    barrier.wait().await;
                    matches!(
                        store
                            .claim(&p, &key, [1u8; 32], IdempotencyClass::NonDestructive, GRACE)
                            .await
                            .unwrap(),
                        ClaimOutcome::Claimed
                    )
                }));
            }
            let mut won = 0;
            for t in tasks {
                won += t.await.unwrap() as usize;
            }
            assert_eq!(won, 1, "{won} attempts reclaimed one expired claim");
        }
    }

    /// A completion racing a release must not write the released claim back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn a_completion_never_resurrects_a_released_claim() {
        let (store, _d) = temp_store();
        let p = Principal::Did("did:web:alice".into()).hash();
        for round in 0..100 {
            let key = format!("k{round}");
            store
                .claim(&p, &key, [1u8; 32], IdempotencyClass::NonDestructive, GRACE)
                .await
                .unwrap();
            let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
            let complete = {
                let (store, barrier, key) = (store.clone(), barrier.clone(), key.clone());
                tokio::spawn(async move {
                    barrier.wait().await;
                    store.complete(&p, &key, None).await.unwrap();
                })
            };
            let release = {
                let (store, barrier, key) = (store.clone(), barrier.clone(), key.clone());
                tokio::spawn(async move {
                    barrier.wait().await;
                    store.release(&p, &key).await.unwrap();
                })
            };
            complete.await.unwrap();
            release.await.unwrap();
            assert!(
                store.get(&p, &key).await.unwrap().is_none(),
                "a released claim came back"
            );
        }
    }

    #[tokio::test]
    async fn a_completed_claim_replays_its_response() {
        let (store, _d) = temp_store();
        let p = Principal::Did("did:web:alice".into()).hash();
        store
            .claim(&p, "k", [1u8; 32], IdempotencyClass::NonDestructive, GRACE)
            .await
            .expect("claim");
        store
            .complete(
                &p,
                "k",
                Some(CompletedResponse {
                    status: 201,
                    headers: vec![],
                    body: b"body".to_vec(),
                }),
            )
            .await
            .expect("complete");

        match store
            .claim(&p, "k", [1u8; 32], IdempotencyClass::NonDestructive, GRACE)
            .await
            .expect("claim")
        {
            ClaimOutcome::Completed(e) => {
                assert!(e.has_replayable_response());
                assert_eq!(e.response_status, 201);
                assert_eq!(e.response_body, b"body".to_vec());
            }
            other => panic!("expected a completed replay, got {other:?}"),
        }
    }

    /// **VTI-OPS-066.** A claim for a document acceptable for longer than the
    /// class TTL keeps its record until that document's acceptance end, so the
    /// same request arriving on day two is still answered from the record, not
    /// performed again. A shorter acceptance end never cuts the TTL.
    #[tokio::test]
    async fn a_record_lasts_until_the_documents_acceptance_end() {
        let (store, _d) = temp_store();
        let p = Principal::Did("did:web:alice".into()).hash();
        let ttl = Duration::from_secs(IdempotencyClass::NonDestructive.ttl_seconds());
        let ten_days = affinidi_time::now() + std::time::Duration::from_secs(86_400 * 10);
        store
            .claim_retained(
                &p,
                "long",
                [1u8; 32],
                IdempotencyClass::NonDestructive,
                GRACE,
                Some(ten_days),
            )
            .await
            .expect("claim");
        let entry = store.get(&p, "long").await.unwrap().expect("record");
        assert_eq!(entry.expires_at, ten_days);

        store
            .claim_retained(
                &p,
                "short",
                [1u8; 32],
                IdempotencyClass::NonDestructive,
                GRACE,
                Some(affinidi_time::now() + std::time::Duration::from_secs(60 * 10)),
            )
            .await
            .expect("claim");
        let entry = store.get(&p, "short").await.unwrap().expect("record");
        assert!(
            entry.expires_at >= entry.created_at + ttl,
            "the class TTL is the floor"
        );
    }

    /// **VTI-OPS-066.** Each attempt is a document of its own, and the record
    /// must outlast the latest one accepted: a repeat of the same request with a
    /// later acceptance end extends the record it finds — completed or still
    /// claimed — and a different request under the key extends nothing.
    #[tokio::test]
    async fn a_repeat_with_a_later_acceptance_end_extends_the_record() {
        let (store, _d) = temp_store();
        let p = Principal::Did("did:web:alice".into()).hash();
        let class = IdempotencyClass::NonDestructive;
        store
            .claim(&p, "k", [1u8; 32], class, GRACE)
            .await
            .expect("claim");
        let first = store.get(&p, "k").await.unwrap().expect("record");

        let later = affinidi_time::now() + std::time::Duration::from_secs(86_400 * 20);
        assert!(matches!(
            store
                .claim_retained(&p, "k", [1u8; 32], class, GRACE, Some(later))
                .await
                .expect("claim"),
            ClaimOutcome::InFlight
        ));
        assert_eq!(
            store
                .get(&p, "k")
                .await
                .unwrap()
                .expect("record")
                .expires_at,
            later,
            "an in-flight claim is extended"
        );

        store
            .complete(
                &p,
                "k",
                Some(CompletedResponse {
                    status: 200,
                    headers: vec![],
                    body: b"done".to_vec(),
                }),
            )
            .await
            .expect("complete");
        let latest = affinidi_time::now() + std::time::Duration::from_secs(86_400 * 25);
        match store
            .claim_retained(&p, "k", [1u8; 32], class, GRACE, Some(latest))
            .await
            .expect("claim")
        {
            ClaimOutcome::Completed(e) => assert_eq!(e.expires_at, latest),
            other => panic!("expected a completed replay, got {other:?}"),
        }
        assert_eq!(
            store
                .get(&p, "k")
                .await
                .unwrap()
                .expect("record")
                .expires_at,
            latest,
            "a completed record is extended, and keeps its response"
        );

        assert!(matches!(
            store
                .claim_retained(
                    &p,
                    "k",
                    [2u8; 32],
                    class,
                    GRACE,
                    Some(affinidi_time::now() + std::time::Duration::from_secs(86_400 * 29))
                )
                .await
                .expect("claim"),
            ClaimOutcome::Conflict
        ));
        let after = store.get(&p, "k").await.unwrap().expect("record");
        assert_eq!(after.expires_at, latest, "a conflict extends nothing");
        assert!(after.has_replayable_response());
        assert!(first.expires_at < latest);
    }

    /// The secret-bearing case: the effect is still deduplicated, but the
    /// record must not be mistaken for a real empty response.
    #[tokio::test]
    async fn an_unretained_completion_dedups_without_offering_a_body() {
        let (store, _d) = temp_store();
        let p = Principal::Did("did:web:alice".into()).hash();
        store
            .claim(&p, "k", [1u8; 32], IdempotencyClass::NonDestructive, GRACE)
            .await
            .expect("claim");
        store.complete(&p, "k", None).await.expect("complete");

        match store
            .claim(&p, "k", [1u8; 32], IdempotencyClass::NonDestructive, GRACE)
            .await
            .expect("claim")
        {
            ClaimOutcome::Completed(e) => {
                assert_eq!(e.state, EntryState::CompletedNotRetained);
                assert!(!e.has_replayable_response());
                assert!(e.response_body.is_empty());
            }
            other => panic!("expected a completed record, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn the_same_key_with_a_different_request_conflicts() {
        let (store, _d) = temp_store();
        let p = Principal::Did("did:web:alice".into()).hash();
        store
            .claim(&p, "k", [1u8; 32], IdempotencyClass::NonDestructive, GRACE)
            .await
            .expect("claim");
        let other = store
            .claim(&p, "k", [2u8; 32], IdempotencyClass::NonDestructive, GRACE)
            .await
            .expect("claim");
        assert!(
            matches!(other, ClaimOutcome::Conflict),
            "a different body under the same key must conflict, got {other:?}"
        );
    }

    /// A mismatched body conflicts even while the first attempt is still
    /// running — telling that caller to "try again" would loop it forever on a
    /// request that can never be accepted.
    #[tokio::test]
    async fn conflict_is_reported_ahead_of_in_flight() {
        let (store, _d) = temp_store();
        let p = Principal::Did("did:web:alice".into()).hash();
        store
            .claim(&p, "k", [1u8; 32], IdempotencyClass::NonDestructive, GRACE)
            .await
            .expect("claim");
        // First attempt deliberately left in flight.
        let other = store
            .claim(&p, "k", [9u8; 32], IdempotencyClass::NonDestructive, GRACE)
            .await
            .expect("claim");
        assert!(matches!(other, ClaimOutcome::Conflict), "got {other:?}");
    }

    /// A process that dies between claiming and completing may have committed
    /// its effect, so its claim is never handed to a retry: past the grace it
    /// is `Abandoned`, however often it is asked (VTI-OPS-061, #2402).
    #[tokio::test]
    async fn a_stale_in_flight_claim_is_abandoned_not_reclaimed() {
        let (store, _d) = temp_store();
        let p = Principal::Did("did:web:alice".into()).hash();
        store
            .claim(&p, "k", [1u8; 32], IdempotencyClass::NonDestructive, GRACE)
            .await
            .expect("claim");
        // Zero grace: any in-flight claim is already stale.
        for _ in 0..3 {
            let again = store
                .claim(
                    &p,
                    "k",
                    [1u8; 32],
                    IdempotencyClass::NonDestructive,
                    std::time::Duration::ZERO,
                )
                .await
                .expect("claim");
            assert!(
                matches!(again, ClaimOutcome::Abandoned { .. }),
                "got {again:?}"
            );
        }
        // A different request under the key is still a conflict, not "unknown".
        let other = store
            .claim(
                &p,
                "k",
                [2u8; 32],
                IdempotencyClass::NonDestructive,
                std::time::Duration::ZERO,
            )
            .await
            .expect("claim");
        assert!(matches!(other, ClaimOutcome::Conflict), "got {other:?}");
    }

    /// Once the record expires the key means nothing any more, abandoned or
    /// not, and is claimed afresh.
    #[tokio::test]
    async fn an_expired_abandoned_claim_is_claimed_afresh() {
        let (store, _d) = temp_store();
        let p = Principal::Did("did:web:alice".into()).hash();
        let mut dead = sample_entry();
        dead.idempotency_key = "k".into();
        dead.state = EntryState::InFlight;
        dead.request_hash = [1u8; 32];
        dead.created_at = affinidi_time::now() - std::time::Duration::from_secs(3_600 * 25);
        dead.expires_at = affinidi_time::now() - std::time::Duration::from_secs(3_600);
        store.put(&p, &dead).await.unwrap();
        let again = store
            .claim(&p, "k", [1u8; 32], IdempotencyClass::NonDestructive, GRACE)
            .await
            .expect("claim");
        assert!(matches!(again, ClaimOutcome::Claimed), "got {again:?}");
    }

    /// A failed operation releases its key, so the retry actually runs rather
    /// than being answered with a cached failure.
    #[tokio::test]
    async fn releasing_a_claim_frees_the_key() {
        let (store, _d) = temp_store();
        let p = Principal::Did("did:web:alice".into()).hash();
        store
            .claim(&p, "k", [1u8; 32], IdempotencyClass::NonDestructive, GRACE)
            .await
            .expect("claim");
        store.release(&p, "k").await.expect("release");
        let again = store
            .claim(&p, "k", [1u8; 32], IdempotencyClass::NonDestructive, GRACE)
            .await
            .expect("claim");
        assert!(matches!(again, ClaimOutcome::Claimed), "got {again:?}");
    }

    #[tokio::test]
    async fn claims_are_scoped_by_principal() {
        let (store, _d) = temp_store();
        let alice = Principal::Did("did:web:alice".into()).hash();
        let bob = Principal::Did("did:web:bob".into()).hash();
        store
            .claim(
                &alice,
                "k",
                [1u8; 32],
                IdempotencyClass::NonDestructive,
                GRACE,
            )
            .await
            .expect("claim");
        let bobs = store
            .claim(
                &bob,
                "k",
                [1u8; 32],
                IdempotencyClass::NonDestructive,
                GRACE,
            )
            .await
            .expect("claim");
        assert!(
            matches!(bobs, ClaimOutcome::Claimed),
            "one caller's key must not block another's, got {bobs:?}"
        );
    }

    /// A DID principal is stable across token rotation — the reason it exists.
    #[test]
    fn did_principals_are_distinct_and_stable() {
        let a = Principal::Did("did:web:alice".into());
        assert_eq!(a.hash(), Principal::Did("did:web:alice".into()).hash());
        assert_ne!(a.hash(), Principal::Did("did:web:bob".into()).hash());
        assert_ne!(
            a.hash(),
            Principal::AuthToken(b"did:web:alice".to_vec()).hash()
        );
    }

    /// Records written before `state` existed must still read as completed.
    #[test]
    fn a_record_without_a_state_member_reads_as_completed() {
        let json = serde_json::json!({
            "idempotency_key": "k",
            "request_hash": vec![0u8; 32],
            "response_status": 200,
            "response_headers": [],
            "response_body": [],
            "class": "NonDestructive",
            "created_at": "2026-01-01T00:00:00Z",
            "expires_at": "2036-01-01T00:00:00Z",
        });
        let e: CacheEntry = serde_json::from_value(json).expect("legacy record decodes");
        assert_eq!(e.state, EntryState::Completed);
        assert!(e.has_replayable_response());
    }

    /// #2629: the body is written as base64, and a record an older build wrote
    /// with the body as an array of numbers still reads, byte for byte.
    #[test]
    fn the_response_body_is_base64_and_the_old_array_form_still_reads() {
        let mut entry = sample_entry();
        entry.response_body = b"{\"ok\":true}\n\x00\xff".to_vec();
        let written = serde_json::to_value(&entry).unwrap();
        assert!(written["response_body"].is_string(), "{written}");
        let back: CacheEntry = serde_json::from_value(written).unwrap();
        assert_eq!(back, entry);

        let mut legacy = serde_json::to_value(&entry).unwrap();
        legacy["response_body"] = serde_json::json!(entry.response_body);
        assert!(legacy["response_body"].is_array());
        let read: CacheEntry = serde_json::from_value(legacy).unwrap();
        assert_eq!(read.response_body, entry.response_body);
    }

    /// #2626: the sweep removes what expired through the expiry index, and a
    /// record written before the index existed is still swept.
    #[tokio::test]
    async fn the_sweep_finds_indexed_and_legacy_records() {
        let (store, _dir) = temp_store();
        let principal = Principal::AuthToken(b"Bearer t".to_vec()).hash();
        let now = affinidi_time::now();
        let mut dead = sample_entry();
        dead.idempotency_key = "dead".into();
        dead.expires_at = now - std::time::Duration::from_secs(1);
        store.put(&principal, &dead).await.unwrap();
        let mut live = sample_entry();
        live.idempotency_key = "live".into();
        live.expires_at = now + std::time::Duration::from_secs(3_600);
        store.put(&principal, &live).await.unwrap();
        // Written as an older build did: no index row.
        let mut legacy = sample_entry();
        legacy.idempotency_key = "legacy".into();
        legacy.expires_at = now - std::time::Duration::from_secs(1);
        store
            .ks
            .insert(storage_key(&principal, "legacy"), &legacy)
            .await
            .unwrap();

        let swept = sweep_expired(&store.ks, now).await.unwrap();
        assert_eq!(swept.purged, 2);
        let left = store.ks.prefix_keys("idem:").await.unwrap();
        assert_eq!(left, vec![storage_key(&principal, "live")]);
    }

    #[tokio::test]
    async fn expired_entries_are_filtered_at_read_time() {
        let (store, _dir) = temp_store();
        let principal = Principal::AuthToken(b"Bearer t".to_vec()).hash();
        let mut entry = sample_entry();
        entry.expires_at = affinidi_time::now() - std::time::Duration::from_secs(1);
        store.put(&principal, &entry).await.unwrap();

        let got = store.get(&principal, &entry.idempotency_key).await.unwrap();
        assert!(got.is_none(), "stale entry served");
    }

    #[tokio::test]
    async fn put_overwrites_existing_entry_under_same_key() {
        let (store, _dir) = temp_store();
        let principal = Principal::AuthToken(b"Bearer t".to_vec()).hash();
        let first = sample_entry();
        store.put(&principal, &first).await.unwrap();

        let mut second = first.clone();
        second.response_status = 204;
        second.response_body = b"updated".to_vec();
        store.put(&principal, &second).await.unwrap();

        let got = store.get(&principal, &first.idempotency_key).await.unwrap();
        assert_eq!(got.unwrap().response_status, 204);
    }
}
