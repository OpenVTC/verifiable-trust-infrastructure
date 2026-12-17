//! Single-use recognise challenge — the freshness / replay / audience anchor
//! for the two-step cross-community `POST /v1/auth/recognise` flow.
//!
//! Unlike [`crate::credentials::present_challenge`] (keyed by the DIDComm
//! thread id of an in-flight `credential-exchange/query`), the recognise flow
//! has no thread: the caller fetches a nonce from
//! `POST /v1/auth/recognise/challenge`, the foreign-credential holder signs a
//! W3C VP over `{nonce, domain = this VTC's DID, [VAC, VMC]}`, and the
//! `recognise` handler [`consume`]s the challenge by the nonce embedded in that
//! VP. The **nonce itself is the key**.
//!
//! - **single-use** — the record is removed on consume, so a replayed VP (same
//!   nonce) finds no challenge and is refused;
//! - **TTL-bounded** — a stale nonce (aged out) is refused;
//! - **audience-bound** — the stored `aud` is the VTC DID the holder's VP
//!   `domain` must name, so a VP captured by a different VTC can't be replayed
//!   here.
//!
//! Stored in the `join_requests` keyspace under a disjoint
//! `recognise-challenge:` prefix — never collides with `present-challenge:`,
//! `join_requests:`, or `credx-pending:`.

use crate::clock;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use std::time::SystemTime;
use uuid::Uuid;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

/// Primary-key prefix. Disjoint from `present-challenge:`, `join_requests:`,
/// and `credx-pending:`.
const PREFIX: &str = "recognise-challenge:";

/// Default lifetime of a recognise challenge. Short — the holder fetches a
/// nonce and presents in one round-trip.
pub const DEFAULT_CHALLENGE_TTL: Duration = clock::minutes(5);

fn key(nonce: &str) -> Vec<u8> {
    format!("{PREFIX}{nonce}").into_bytes()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RecogniseChallenge {
    /// The verifier identity (this VTC's DID) the holder's VP `domain` must
    /// name. Recovered on [`consume`] and fed to the VP verifier as the
    /// expected audience.
    aud: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    expires_at: SystemTime,
}

/// The audience binding recovered by [`consume`] — the verifier identity the
/// holder's VP `domain` must name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedChallenge {
    /// The VTC DID the holder bound as the presentation `domain`.
    pub aud: String,
}

/// Issue a single-use recognise challenge bound to `aud` (this VTC's DID).
/// Returns the freshly-generated nonce for the caller to sign into its VP.
pub async fn issue(
    ks: &KeyspaceHandle,
    aud: &str,
    ttl: Duration,
    now: SystemTime,
) -> Result<String, AppError> {
    let nonce = Uuid::new_v4().to_string();
    let rec = RecogniseChallenge {
        aud: aud.to_string(),
        expires_at: now + ttl,
    };
    ks.insert(key(&nonce), &rec).await?;
    Ok(nonce)
}

/// Consume the challenge identified by `nonce`. **Single-use**: the record is
/// atomically taken before the expiry check, so a replayed presentation finds no
/// challenge. Errors if absent (unknown / already-consumed) or expired.
pub async fn consume(
    ks: &KeyspaceHandle,
    nonce: &str,
    now: SystemTime,
) -> Result<ConsumedChallenge, AppError> {
    // Read and remove as one atomic take — single-use, even on the expired
    // path, and of two presentations racing on one nonce exactly one finds it.
    let bytes = ks.take_raw(key(nonce)).await?.ok_or_else(|| {
        AppError::Validation(
            "no recognise challenge for this nonce (unknown or already consumed)".into(),
        )
    })?;
    let rec: RecogniseChallenge = serde_json::from_slice(&bytes)?;
    if now >= rec.expires_at {
        return Err(AppError::Validation(
            "recognise challenge expired (fetch a fresh one)".into(),
        ));
    }
    Ok(ConsumedChallenge { aud: rec.aud })
}

#[cfg(test)]
mod tests {
    use super::*;
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    fn fresh_ks() -> (tempfile::TempDir, KeyspaceHandle) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap();
        let ks = store.keyspace("join_requests").unwrap();
        (dir, ks)
    }

    #[tokio::test]
    async fn issue_then_consume_round_trips() {
        let (_dir, ks) = fresh_ks();
        let now = SystemTime::now();
        let nonce = issue(&ks, "did:web:vtc.example", DEFAULT_CHALLENGE_TTL, now)
            .await
            .unwrap();

        let consumed = consume(&ks, &nonce, now).await.unwrap();
        assert_eq!(consumed.aud, "did:web:vtc.example");
    }

    #[tokio::test]
    async fn consume_is_single_use() {
        let (_dir, ks) = fresh_ks();
        let now = SystemTime::now();
        let nonce = issue(&ks, "did:web:vtc.example", DEFAULT_CHALLENGE_TTL, now)
            .await
            .unwrap();

        consume(&ks, &nonce, now).await.expect("first consume");
        // A replay with the same nonce finds no challenge.
        let err = consume(&ks, &nonce, now).await.unwrap_err();
        assert!(
            matches!(&err, AppError::Validation(m) if m.contains("already consumed")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn consume_rejects_an_expired_challenge() {
        let (_dir, ks) = fresh_ks();
        let issued_at = SystemTime::now() - clock::minutes(10);
        let nonce = issue(&ks, "did:web:vtc.example", DEFAULT_CHALLENGE_TTL, issued_at)
            .await
            .unwrap();

        let err = consume(&ks, &nonce, SystemTime::now()).await.unwrap_err();
        assert!(
            matches!(&err, AppError::Validation(m) if m.contains("expired")),
            "{err:?}"
        );
        // Even expired, it was consumed (single-use cleanup).
        let again = consume(&ks, &nonce, SystemTime::now()).await.unwrap_err();
        assert!(matches!(&again, AppError::Validation(m) if m.contains("already consumed")));
    }

    #[tokio::test]
    async fn consume_rejects_an_unknown_nonce() {
        let (_dir, ks) = fresh_ks();
        let err = consume(&ks, "never-issued", SystemTime::now())
            .await
            .unwrap_err();
        assert!(
            matches!(&err, AppError::Validation(m) if m.contains("unknown")),
            "{err:?}"
        );
    }
    /// Single use under contention: of many presentations racing on one
    /// challenge, exactly one consumes it. A get-then-remove let several in.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_consumes_succeed_exactly_once() {
        let (_dir, ks) = fresh_ks();
        let now = SystemTime::now();
        for _ in 0..40 {
            let nonce = issue(&ks, "did:web:vtc.example", DEFAULT_CHALLENGE_TTL, now)
                .await
                .unwrap();
            let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(16));
            let mut tasks = Vec::new();
            for _ in 0..16 {
                let (ks, barrier, nonce) = (ks.clone(), barrier.clone(), nonce.clone());
                tasks.push(tokio::spawn(async move {
                    barrier.wait().await;
                    consume(&ks, &nonce, now).await.is_ok()
                }));
            }
            let mut ok = 0;
            for t in tasks {
                ok += t.await.unwrap() as usize;
            }
            assert_eq!(ok, 1, "a challenge must be consumed exactly once");
        }
    }
}
