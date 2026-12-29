//! Single-use presentation challenge — the freshness / replay anchor for the
//! credential-exchange `present` → join loop (close-the-join-loop, part 3).
//!
//! The VTC generates a nonce when it sends a `credential-exchange/query`, keyed
//! by the query's DIDComm thread id, and binds it to the audience the holder
//! must echo (the VTC's own DID). The holder presents on that thread; the
//! `present` handler [`consume`]s the challenge:
//!
//! - **single-use** — the record is removed on consume, so a replayed
//!   `vp_token` on the same thread finds no challenge and is refused;
//! - **TTL-bounded** — a stale challenge (the nonce aged out) is refused.
//!
//! Stored in the `join_requests` keyspace under a disjoint `present-challenge:`
//! prefix (the same keyspace the credx-pending issuance store uses; the prefixes
//! never collide).

use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime};
use uuid::Uuid;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

/// Primary-key prefix. Disjoint from `join_requests:` and `credx-pending:`.
const PREFIX: &str = "present-challenge:";

/// Default lifetime of a presentation challenge.
pub const DEFAULT_CHALLENGE_TTL: Duration = Duration::from_secs(300);

fn key(thread_id: &str) -> Vec<u8> {
    format!("{PREFIX}{thread_id}").into_bytes()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PresentChallenge {
    nonce: String,
    aud: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    expires_at: SystemTime,
    /// The join criterion the query was built from, which the presentation is
    /// decided under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    criterion: Option<String>,
}

/// The freshness `nonce` + `aud` a holder must have bound into its presentation,
/// recovered by [`consume`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedChallenge {
    /// The single-use nonce the holder's kb-jwt must echo.
    pub nonce: String,
    /// The verifier identity (the VTC DID) the holder's kb-jwt must name.
    pub aud: String,
    /// The join criterion the query was built from, if it was built from one.
    pub criterion: Option<String>,
}

/// Issue a single-use presentation challenge for `thread_id`, bound to `aud`
/// (the verifier identity the holder's kb-jwt must name). Returns the
/// freshly-generated nonce to place in the outgoing `credential-exchange/query`.
pub async fn issue(
    ks: &KeyspaceHandle,
    thread_id: &str,
    aud: &str,
    criterion: Option<&str>,
    ttl: Duration,
    now: SystemTime,
) -> Result<String, AppError> {
    let nonce = Uuid::new_v4().to_string();
    let rec = PresentChallenge {
        nonce: nonce.clone(),
        aud: aud.to_string(),
        expires_at: now + ttl,
        criterion: criterion.map(str::to_string),
    };
    ks.insert(key(thread_id), &rec).await?;
    Ok(nonce)
}

/// Consume the challenge for `thread_id`. **Single-use**: the record is removed
/// before the expiry check, so a replayed presentation on the same thread finds
/// no challenge. Errors if absent (unknown / already-consumed) or expired.
pub async fn consume(
    ks: &KeyspaceHandle,
    thread_id: &str,
    now: SystemTime,
) -> Result<ConsumedChallenge, AppError> {
    // Read and remove as one atomic take — single-use, even on the expired
    // path, and of two presentations racing on one thread exactly one finds it.
    let bytes = ks.take_raw(key(thread_id)).await?.ok_or_else(|| {
        AppError::Validation(format!(
            "no presentation challenge for thread `{thread_id}` (unknown or already consumed)"
        ))
    })?;
    let rec: PresentChallenge = serde_json::from_slice(&bytes)?;
    if now >= rec.expires_at {
        return Err(AppError::Validation(format!(
            "presentation challenge for thread `{thread_id}` expired at {}",
            vta_sdk::tt_time::display_utc(rec.expires_at)
        )));
    }
    Ok(ConsumedChallenge {
        nonce: rec.nonce,
        aud: rec.aud,
        criterion: rec.criterion,
    })
}

/// GC every present-challenge row whose `expires_at` has passed. The
/// happy-path [`consume`] already removes a row single-use, but a challenge
/// that is *never* answered (a `query` sent to a holder who walks away) would
/// otherwise linger in the keyspace past its TTL forever. Returns the count
/// purged. Called by the daemon's retention sweeper.
pub async fn sweep_expired(ks: &KeyspaceHandle, now: SystemTime) -> Result<usize, AppError> {
    let mut purged = 0usize;
    for (k, raw) in ks.prefix_iter_raw(PREFIX.as_bytes().to_vec()).await? {
        // A row we can't parse is left alone — don't delete data we don't
        // understand; this is best-effort GC, not validation.
        if let Ok(rec) = serde_json::from_slice::<PresentChallenge>(&raw)
            && now >= rec.expires_at
        {
            ks.remove(k).await?;
            purged += 1;
        }
    }
    Ok(purged)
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
        let now = vti_rooms::clock::now();
        let nonce = issue(
            &ks,
            "thread-1",
            "did:web:vtc.example",
            None,
            DEFAULT_CHALLENGE_TTL,
            now,
        )
        .await
        .unwrap();

        let consumed = consume(&ks, "thread-1", now).await.unwrap();
        assert_eq!(consumed.nonce, nonce);
        assert_eq!(consumed.aud, "did:web:vtc.example");
    }

    #[tokio::test]
    async fn consume_is_single_use() {
        let (_dir, ks) = fresh_ks();
        let now = vti_rooms::clock::now();
        issue(
            &ks,
            "thread-1",
            "did:web:vtc.example",
            None,
            DEFAULT_CHALLENGE_TTL,
            now,
        )
        .await
        .unwrap();

        consume(&ks, "thread-1", now).await.expect("first consume");
        // A replay on the same thread finds no challenge.
        let err = consume(&ks, "thread-1", now).await.unwrap_err();
        assert!(
            matches!(&err, AppError::Validation(m) if m.contains("already consumed")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn consume_rejects_an_expired_challenge() {
        let (_dir, ks) = fresh_ks();
        let issued_at =
            vti_rooms::clock::sub(vti_rooms::clock::now(), std::time::Duration::from_secs(600));
        issue(
            &ks,
            "thread-1",
            "did:web:vtc.example",
            None,
            DEFAULT_CHALLENGE_TTL,
            issued_at,
        )
        .await
        .unwrap();

        let err = consume(&ks, "thread-1", vti_rooms::clock::now())
            .await
            .unwrap_err();
        assert!(
            matches!(&err, AppError::Validation(m) if m.contains("expired")),
            "{err:?}"
        );
        // Even expired, it was consumed (single-use cleanup).
        let again = consume(&ks, "thread-1", vti_rooms::clock::now())
            .await
            .unwrap_err();
        assert!(matches!(&again, AppError::Validation(m) if m.contains("already consumed")));
    }

    #[tokio::test]
    async fn consume_rejects_an_unknown_thread() {
        let (_dir, ks) = fresh_ks();
        let err = consume(&ks, "never-issued", vti_rooms::clock::now())
            .await
            .unwrap_err();
        assert!(
            matches!(&err, AppError::Validation(m) if m.contains("unknown")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn sweep_expired_removes_only_expired() {
        let (_dir, ks) = fresh_ks();
        let now = vti_rooms::clock::now();
        // Stale: issued 10 min ago with the 5-min TTL → expired.
        issue(
            &ks,
            "stale",
            "did:web:v",
            None,
            DEFAULT_CHALLENGE_TTL,
            vti_rooms::clock::sub(now, std::time::Duration::from_secs(600)),
        )
        .await
        .unwrap();
        // Fresh: issued now → survives.
        issue(&ks, "fresh", "did:web:v", None, DEFAULT_CHALLENGE_TTL, now)
            .await
            .unwrap();

        let purged = sweep_expired(&ks, now).await.unwrap();
        assert_eq!(purged, 1, "only the expired challenge should be purged");

        // The fresh row is still consumable; the stale one is gone.
        assert!(consume(&ks, "fresh", now).await.is_ok());
        let err = consume(&ks, "stale", now).await.unwrap_err();
        assert!(matches!(&err, AppError::Validation(m) if m.contains("unknown")));
    }
    /// Single use under contention: of many presentations racing on one
    /// challenge, exactly one consumes it. A get-then-remove let several in.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_consumes_succeed_exactly_once() {
        let (_dir, ks) = fresh_ks();
        let now = vti_rooms::clock::now();
        for _ in 0..40 {
            issue(
                &ks,
                "thread-1",
                "did:web:vtc.example",
                None,
                DEFAULT_CHALLENGE_TTL,
                now,
            )
            .await
            .unwrap();
            let nonce = "thread-1".to_string();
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

#[cfg(test)]
mod chrono_fixtures {
    use super::*;

    /// Reads `json` as chrono wrote it and writes it back: it must come out unchanged.
    fn round_trips<T: serde::Serialize + serde::de::DeserializeOwned>(json: &str) {
        let parsed: T = serde_json::from_str(json).expect(json);
        assert_eq!(serde_json::to_string(&parsed).unwrap(), json);
    }

    #[test]
    fn a_stored_challenge_written_by_chrono_round_trips() {
        round_trips::<PresentChallenge>(
            r#"{"nonce":"n-1","aud":"did:web:vtc.example","expires_at":"2026-03-04T05:06:07.250Z","criterion":"residence"}"#,
        );
        round_trips::<PresentChallenge>(
            r#"{"nonce":"n-2","aud":"did:web:vtc.example","expires_at":"2026-03-04T05:06:07Z"}"#,
        );
    }
}
