//! A pull against a primary that changes while it is read: the order a pull must survive is
//! forced here, by a change made between the listing and the fetch of one record.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use vti_rooms::{Record, RecordStatus, Visibility, storage};
use vti_rooms_dtg::test_support::RoomFixture;

use super::*;
use crate::{open_state, router, test_signer};

/// What happens at the primary just before it answers the next fetch of a record.
enum Before {
    Write(Vec<&'static str>),
    Remove(&'static str),
    Fail,
}

/// The changes still to come, each by the record whose fetch it goes before; and every
/// record fetched.
#[derive(Default)]
struct Script {
    next: Mutex<VecDeque<(&'static str, Before)>>,
    fetched: Mutex<Vec<String>>,
}

struct Pair {
    _dirs: (tempfile::TempDir, tempfile::TempDir),
    primary: Arc<HostState>,
    mirror: Arc<HostState>,
    config: MirroredRoom,
    script: Arc<Script>,
}

fn record(key: &str) -> Record {
    Record {
        key: key.into(),
        version: 0,
        epoch: None,
        status: RecordStatus::Active,
        pinned: false,
        sealed: None,
        nonce: None,
        sealed_version: None,
        cleartext: Some(serde_json::json!({ "body": "hello" })),
        author: None,
        updated_at: 0,
        created_at: None,
        created_by: None,
        body_stored_at: None,
    }
}

async fn write(host: &HostState, room: &str, key: &str) {
    storage::put_record(host.rooms(), host.records(), room, record(key), None, now())
        .await
        .unwrap();
}

impl Pair {
    async fn new() -> Self {
        let dirs = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let primary = open_state(dirs.0.path()).unwrap();
        let mirror = open_state(dirs.1.path()).unwrap();
        let signer = test_signer::DidKeySigner::from_seed(0x51);
        let primary_did = signer.did().to_string();
        primary.set_answer_signer(signer.shared());
        let f = RoomFixture::new(Visibility::Open).await;
        storage::create_room(primary.rooms(), &f.room)
            .await
            .unwrap();

        let script = Arc::new(Script::default());
        let primary_url = serve(primary.clone(), f.room.room_id.clone(), script.clone()).await;
        let copy = vti_rooms::Room {
            mirror_of: Some(primary_url.clone()),
            next_version: 1,
            ..f.room.clone()
        };
        storage::create_room(mirror.rooms(), &copy).await.unwrap();
        let config = MirroredRoom {
            room_id: f.room.room_id.clone(),
            primary_url,
            primary_did: Some(primary_did),
            membership: f.membership.clone(),
            authority: f.owner_chain.clone(),
            signer_did: f.owner.did.clone(),
            signer_key_multibase: f.owner.secret_multibase.clone(),
        };
        Self {
            _dirs: dirs,
            primary,
            mirror,
            config,
            script,
        }
    }

    async fn write(&self, key: &str) {
        write(&self.primary, &self.config.room_id, key).await;
    }

    async fn at_primary(&self, key: &str) -> Record {
        storage::get_record(self.primary.records(), &self.config.room_id, key)
            .await
            .unwrap()
    }

    fn before(&self, fetch: &'static str, what: Before) {
        self.script.next.lock().unwrap().push_back((fetch, what));
    }

    async fn pull(&self) -> anyhow::Result<PullOutcome> {
        pull_once(&self.mirror, &self.config).await
    }

    async fn held(&self, host: &HostState) -> Vec<(String, u64)> {
        storage::list_records(host.records(), &self.config.room_id, None, None)
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.key, r.version))
            .collect()
    }

    /// Both hold the same records at the same versions, under the same commitment.
    async fn assert_same(&self) {
        assert_eq!(
            self.held(&self.mirror).await,
            self.held(&self.primary).await
        );
        let head = |h: Arc<HostState>| async move {
            storage::tree_head(h.records(), &self.config.room_id)
                .await
                .unwrap()
                .root
        };
        assert_eq!(
            head(self.mirror.clone()).await,
            head(self.primary.clone()).await
        );
    }
}

/// The primary on a real socket, with the script run before a fetch it names.
async fn serve(state: Arc<HostState>, room: String, script: Arc<Script>) -> String {
    let host = state.clone();
    let app: Router = router(state).layer(axum::middleware::from_fn(
        move |req: Request, next: axum::middleware::Next| {
            let (host, room, script) = (host.clone(), room.clone(), script.clone());
            async move {
                let (parts, body) = req.into_parts();
                let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
                let fetch = doc["type"]
                    .as_str()
                    .is_some_and(|t| t.contains("/rooms/records/get/"));
                if let Some(key) = doc["payload"]["key"].as_str().filter(|_| fetch) {
                    script.fetched.lock().unwrap().push(key.to_string());
                    let due = {
                        let mut next = script.next.lock().unwrap();
                        let is_due = next.front().is_some_and(|(k, _)| *k == key);
                        is_due.then(|| next.pop_front()).flatten()
                    };
                    match due.map(|(_, what)| what) {
                        Some(Before::Write(keys)) => {
                            for k in keys {
                                write(&host, &room, k).await;
                            }
                        }
                        Some(Before::Remove(k)) => {
                            storage::remove_pruned(
                                host.rooms(),
                                host.records(),
                                &room,
                                &[k.to_string()],
                                now(),
                            )
                            .await
                            .unwrap();
                        }
                        Some(Before::Fail) => {
                            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                        }
                        None => {}
                    }
                }
                next.run(Request::from_parts(parts, Body::from(bytes)))
                    .await
            }
        },
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

/// A listed record rewritten before it is fetched takes nothing listed after it with it,
/// and is there itself after the same pull.
#[tokio::test]
async fn a_record_rewritten_before_its_fetch_hides_none_of_the_others() {
    let p = Pair::new().await;
    for key in ["a", "b", "c"] {
        p.write(key).await;
    }
    p.before("a", Before::Write(vec!["a"]));
    let outcome = p.pull().await.unwrap();
    assert_eq!((outcome.copied, outcome.watermark), (3, 4));
    p.assert_same().await;
}

/// Nor a record written after the listing and before the rewrite, which no listing has named.
#[tokio::test]
async fn a_record_rewritten_before_its_fetch_hides_none_written_meanwhile() {
    let p = Pair::new().await;
    p.write("a").await;
    p.before("a", Before::Write(vec!["d", "a"]));
    p.pull().await.unwrap();
    p.assert_same().await;
}

/// A record rewritten before every fetch of it waits, and the others do not.
#[tokio::test]
async fn a_record_that_keeps_changing_holds_up_no_other() {
    let p = Pair::new().await;
    for key in ["a", "b"] {
        p.write(key).await;
    }
    for _ in 0..MAX_LISTINGS {
        p.before("a", Before::Write(vec!["a"]));
    }
    let outcome = p.pull().await.unwrap();
    assert_eq!((outcome.copied, outcome.watermark), (1, 2));
    assert_eq!(p.held(&p.mirror).await, [("b".to_string(), 2)]);
    p.pull().await.unwrap();
    p.assert_same().await;
}

/// A pull that stops part-way keeps what it stored, and the next one goes on from there.
#[tokio::test]
async fn a_pull_that_stops_part_way_leaves_no_gap() {
    let p = Pair::new().await;
    for key in ["a", "b", "c"] {
        p.write(key).await;
    }
    p.before("a", Before::Write(vec!["a"]));
    p.before("c", Before::Fail);
    p.pull().await.unwrap_err();
    assert_eq!(p.held(&p.mirror).await, [("b".to_string(), 2)]);
    p.pull().await.unwrap();
    p.assert_same().await;
}

/// A record pruned at the primary between the listing and its fetch ends the pull; the next
/// one no longer looks for it and copies the rest.
#[tokio::test]
async fn a_record_removed_before_its_fetch_hides_none_of_the_others() {
    let p = Pair::new().await;
    for key in ["a", "b", "c"] {
        p.write(key).await;
    }
    p.before("b", Before::Remove("b"));
    p.pull().await.unwrap_err();
    p.pull().await.unwrap();
    p.assert_same().await;
}

/// A mirror whose watermark is above records it never stored gets them back, and only them.
#[tokio::test]
async fn a_mirror_that_misses_records_gets_them_back() {
    let p = Pair::new().await;
    for key in ["a", "b", "c", "d", "a", "e"] {
        p.write(key).await;
    }
    // As an earlier pull left it: `a` at 5 without the ones below it, `d` out of date.
    let room = &p.config.room_id;
    let old = Record {
        version: 1,
        ..record("d")
    };
    for r in [old, p.at_primary("a").await] {
        storage::store_mirrored_record(p.mirror.rooms(), p.mirror.records(), room, r, now())
            .await
            .unwrap();
    }
    p.pull().await.unwrap();
    assert_eq!(
        p.held(&p.mirror).await,
        [("d".into(), 1), ("a".into(), 5), ("e".into(), 6)],
        "no pull asks for what is below the watermark"
    );

    p.script.fetched.lock().unwrap().clear();
    assert_eq!(fill_gaps(&p.mirror, &p.config).await.unwrap(), 3);
    assert_eq!(*p.script.fetched.lock().unwrap(), ["b", "c", "d"]);
    p.assert_same().await;
    assert_eq!(fill_gaps(&p.mirror, &p.config).await.unwrap(), 0);
    assert_eq!(
        p.script.fetched.lock().unwrap().len(),
        3,
        "nothing more to fetch"
    );
}

/// A missing record that fails holds up none of the others, and the error says to come back.
#[tokio::test]
async fn a_missing_record_that_fails_holds_up_no_other() {
    let p = Pair::new().await;
    for key in ["b", "c", "a"] {
        p.write(key).await;
    }
    let room = &p.config.room_id;
    let r = p.at_primary("a").await;
    storage::store_mirrored_record(p.mirror.rooms(), p.mirror.records(), room, r, now())
        .await
        .unwrap();

    p.before("b", Before::Fail);
    assert!(fill_gaps(&p.mirror, &p.config).await.is_err());
    assert_eq!(
        p.held(&p.mirror).await,
        [("c".into(), 2), ("a".into(), 3)],
        "`c` comes although `b` failed"
    );

    assert_eq!(fill_gaps(&p.mirror, &p.config).await.unwrap(), 1);
    p.assert_same().await;
}

/// A primary that fails every fetch is not asked for every missing record; one that answers
/// in between is asked for the rest.
#[tokio::test]
async fn a_primary_that_keeps_failing_ends_the_comparison() {
    const MISSING: [&str; 8] = ["b", "c", "d", "e", "f", "g", "h", "i"];
    let p = Pair::new().await;
    for key in MISSING.into_iter().chain(["a"]) {
        p.write(key).await;
    }
    let room = &p.config.room_id;
    let r = p.at_primary("a").await;
    storage::store_mirrored_record(p.mirror.rooms(), p.mirror.records(), room, r, now())
        .await
        .unwrap();

    for key in MISSING {
        p.before(key, Before::Fail);
    }
    assert!(fill_gaps(&p.mirror, &p.config).await.is_err());
    assert_eq!(p.script.fetched.lock().unwrap().len(), MAX_PRIMARY_FAILURES);
    assert_eq!(p.held(&p.mirror).await, [("a".to_string(), 9)]);

    p.script.next.lock().unwrap().clear();
    for key in ["b", "c", "e", "f"] {
        p.before(key, Before::Fail);
    }
    assert!(fill_gaps(&p.mirror, &p.config).await.is_err());
    let held: Vec<_> = p.held(&p.mirror).await.into_iter().map(|r| r.0).collect();
    assert_eq!(held, ["d", "g", "h", "i", "a"]);

    assert_eq!(fill_gaps(&p.mirror, &p.config).await.unwrap(), 4);
    p.assert_same().await;
}

/// A comparison that keeps failing is tried ever more rarely, and at least once a day.
#[test]
fn a_failed_comparison_waits_twice_as_long_each_time() {
    let (start, interval) = (Instant::now(), Duration::from_secs(60));
    let mut c = Comparison::default();
    assert!(c.is_due(start));
    for minutes in [2, 4, 8] {
        let wait = Duration::from_secs(minutes * 60);
        assert_eq!(c.failed(start, interval), wait);
        assert!(!c.is_due(start + wait - Duration::from_secs(1)));
        assert!(c.is_due(start + wait));
    }
    for _ in 0..20 {
        c.failed(start, interval);
    }
    assert_eq!(c.failed(start, interval), MAX_COMPARISON_WAIT);
    assert!(!Comparison::Done.is_due(start + MAX_COMPARISON_WAIT));
}

/// A record rewritten while the gaps are filled is left to the next pull.
#[tokio::test]
async fn a_missing_record_rewritten_meanwhile_comes_with_the_next_pull() {
    let p = Pair::new().await;
    for key in ["b", "c", "a"] {
        p.write(key).await;
    }
    let room = &p.config.room_id;
    let r = p.at_primary("a").await;
    storage::store_mirrored_record(p.mirror.rooms(), p.mirror.records(), room, r, now())
        .await
        .unwrap();
    p.before("b", Before::Write(vec!["b"]));
    assert_eq!(fill_gaps(&p.mirror, &p.config).await.unwrap(), 1);
    p.pull().await.unwrap();
    p.assert_same().await;
}

/// A primary that has gone back, as after a restore, fills nothing.
#[tokio::test]
async fn a_primary_behind_its_mirror_fills_nothing() {
    let p = Pair::new().await;
    p.write("b").await;
    let r = Record {
        version: 9,
        ..record("a")
    };
    storage::store_mirrored_record(
        p.mirror.rooms(),
        p.mirror.records(),
        &p.config.room_id,
        r,
        now(),
    )
    .await
    .unwrap();
    assert_eq!(fill_gaps(&p.mirror, &p.config).await.unwrap(), 0);
    assert_eq!(p.held(&p.mirror).await, [("a".to_string(), 9)]);
}

/// The host does it by itself after a start, for a room of more than one page.
#[tokio::test]
async fn a_started_host_gets_missing_records_back_by_itself() {
    let p = Pair::new().await;
    let count = storage::MAX_PAGE + 2;
    for n in 0..count {
        p.write(&format!("k{n:04}")).await;
    }
    // Everything but the first and the last two of them.
    let all = storage::list_records(p.primary.records(), &p.config.room_id, None, None)
        .await
        .unwrap();
    for r in &all[1..count - 2] {
        storage::store_mirrored_record(
            p.mirror.rooms(),
            p.mirror.records(),
            &p.config.room_id,
            r.clone(),
            now(),
        )
        .await
        .unwrap();
    }
    let config = MirrorConfig {
        rooms: vec![p.config.clone()],
    };
    let running = tokio::spawn(run(p.mirror.clone(), config, 3600));
    for _ in 0..600 {
        if p.held(&p.mirror).await.len() == count {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    running.abort();
    p.assert_same().await;
}
