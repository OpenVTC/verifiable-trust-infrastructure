//! The service over HTTP: signed requests in, signed answers out, a restart from the journal.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::time::{Duration, SystemTime};
use tower::ServiceExt;
use trust_tasks_rs::TrustTask;
use uuid::Uuid;
use vti_voting::{
    election::{Election, ElectionId},
    rand::{SeedableRng, rngs::StdRng},
    registrar::Registrar,
    rules::{digest_multibase, manifest_digest},
    voter::Voter,
};
use vti_voting_service::{
    AppState,
    boxes::Boxes,
    config::{CommunitiesConfig, RateLimitsConfig},
    identity::Identity,
    journal::FileJournal,
    router, serving_router,
};

/// A request as the server sees it: from `peer`, as `into_make_service_with_connect_info`
/// records it.
fn from_peer<B>(mut request: Request<B>, peer: &str) -> Request<B> {
    request.extensions_mut().insert(axum::extract::ConnectInfo(
        peer.parse::<std::net::SocketAddr>().unwrap(),
    ));
    request
}

fn state(dir: &std::path::Path) -> Arc<AppState> {
    state_serving(dir, CommunitiesConfig::any())
}

fn state_serving(dir: &std::path::Path, communities: CommunitiesConfig) -> Arc<AppState> {
    let resolver = vti_common::auth::TrustTaskVmResolver::did_key_only();
    state_resolving(dir, communities, resolver)
}

fn state_resolving(
    dir: &std::path::Path,
    communities: CommunitiesConfig,
    resolver: vti_common::auth::TrustTaskVmResolver,
) -> Arc<AppState> {
    let identity = Identity::load_or_mint(dir).unwrap();
    let journal = Arc::new(FileJournal::open(&dir.join("journal")).unwrap());
    let restored = journal.load().unwrap();
    let bb = Boxes::restore(&identity.did, journal, restored).unwrap();
    Arc::new(AppState::new(
        bb,
        identity,
        resolver,
        communities,
        accepted_ids(dir),
    ))
}

/// The accepted-id keyspace of the store under `dir`: one store per process, as the service
/// opens it, shared by every state a test builds over the same directory (a "restart").
fn accepted_ids(dir: &std::path::Path) -> vti_common::store::KeyspaceHandle {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};
    static STORES: LazyLock<Mutex<HashMap<std::path::PathBuf, vti_common::store::Store>>> =
        LazyLock::new(Mutex::default);
    let mut stores = STORES.lock().unwrap();
    let store = stores.entry(dir.to_path_buf()).or_insert_with(|| {
        vti_common::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.join("store"),
        })
        .unwrap()
    });
    store
        .keyspace(vti_voting_service::dispatch::ACCEPTED_IDS_KEYSPACE)
        .unwrap()
}

/// A registration of `community`'s election `id` on the box `service_did`.
fn registration(community: &Identity, service_did: &str, id: &str) -> Value {
    let reg = Registrar::generate(&community.did, &mut StdRng::seed_from_u64(1)).unwrap();
    let now = SystemTime::now();
    let t = |d: SystemTime| affinidi_time::format_rfc3339_secs(d).unwrap();
    let manifest = json!({
        "electionId": id,
        "community": community.did,
        "questions": [{ "key": "chair", "type": "choice",
            "options": [{ "key": "ana" }, { "key": "bo" }],
            "minSelections": 1, "maxSelections": 1, "optional": false }],
        "secrecy": "open",
        "roll": { "rule": "members" },
        "registrationOpensAt": t(now - Duration::from_secs(2 * 86_400)),
        "votingOpensAt": t(now - Duration::from_secs(3600)),
        "votingClosesAt": t(now + Duration::from_secs(86_400)),
        "revote": "replace",
        "board": { "visibility": "public", "auditors": [] },
        "ballotBox": service_did,
        "binding": false,
        "allowEarlyClose": false,
        "resultsBeforeClose": false,
        "textReleaseThreshold": 10
    });
    let digest = manifest_digest(&manifest).unwrap();
    json!({
        "community": community.did,
        "manifest": manifest,
        "manifestDigest": digest_multibase(&digest),
        "parameters": { "suite": "ps-ddh-bls12381", "votingKey": reg.public_text(&election_of(&community.did, &manifest, &digest)).unwrap() },
    })
}

/// A box registers the elections of the communities it serves, and no more of each at once
/// than its quota: a box anyone can register with is a store anyone can fill.
#[tokio::test]
async fn only_a_served_community_registers_and_within_its_quota() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let community = Identity::from_seed(&[0x31; 32]).unwrap();
    let svc = state_serving(
        &dir,
        CommunitiesConfig {
            allowed: vec![community.did.clone()],
            max_unfinished: 1,
            ..Default::default()
        },
    );
    let box_did = svc.identity.did.clone();

    // A community the box does not serve, registering its own election.
    let stranger = Identity::from_seed(&[0x32; 32]).unwrap();
    let (status, answer) = send(
        &svc,
        doc(
            "election/register",
            &box_did,
            Some(&stranger),
            registration(&stranger, &box_did, "agm"),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert_eq!(answer["payload"]["code"], "permissionDenied");

    // The community it serves: one election, and a repeat of it, but not a second.
    let first = registration(&community, &box_did, "agm");
    for _ in 0..2 {
        let (status, answer) = send(
            &svc,
            doc(
                "election/register",
                &box_did,
                Some(&community),
                first.clone(),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }
    let (status, answer) = send(
        &svc,
        doc(
            "election/register",
            &box_did,
            Some(&community),
            registration(&community, &box_did, "egm"),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert_eq!(answer["payload"]["code"], "unavailable");
}

/// Each election is its own box under its own lock (#2604): one held — as a cast holds it
/// across its journal write — holds up no other election's tasks, and a restart rebuilds each
/// into a box of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_election_held_holds_up_no_other() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let community = Identity::from_seed(&[0x3a; 32]).unwrap();
    let svc = state(&dir);
    let box_did = svc.identity.did.clone();
    for id in ["agm", "egm"] {
        let (status, answer) = send(
            &svc,
            doc(
                "election/register",
                &box_did,
                Some(&community),
                registration(&community, &box_did, id),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }

    let held = svc.ballot_boxes.get(&community.did, "agm").unwrap();
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let _guard = held.lock().unwrap();
        locked_tx.send(()).unwrap();
        release_rx.recv().unwrap();
    });
    locked_rx.recv().unwrap();

    let show = |id: &'static str| {
        let svc = svc.clone();
        let community = community.did.clone();
        let box_did = box_did.clone();
        async move {
            send(
                &svc,
                doc(
                    "election/show",
                    &box_did,
                    None,
                    json!({ "community": community, "electionId": id }),
                )
                .await,
            )
            .await
        }
    };
    let (status, answer) = tokio::time::timeout(std::time::Duration::from_secs(5), show("egm"))
        .await
        .expect("another election's show waited on a held one");
    assert_eq!(status, StatusCode::OK, "{answer}");
    // The held election's own task waits for it, and is answered once it is let go.
    let waiting = tokio::spawn(show("agm"));
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(
        !waiting.is_finished(),
        "a task waits for its election's lock"
    );
    release_tx.send(()).unwrap();
    holder.join().unwrap();
    let (status, answer) = waiting.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{answer}");

    // A restart holds both, each its own.
    drop(svc);
    let svc = state(&dir);
    let (a, b) = (
        svc.ballot_boxes.get(&community.did, "agm").unwrap(),
        svc.ballot_boxes.get(&community.did, "egm").unwrap(),
    );
    assert!(!Arc::ptr_eq(&a, &b));
}

/// One election the journal cannot give back holds up no other: the service starts and serves the
/// rest. The damaged one is `unavailable` to every task and never `electionUnknown`, and it cannot
/// be registered again over the record that is there; repaired, it is served as it was.
#[tokio::test]
async fn an_unreadable_election_stops_no_other_and_is_never_started_again() {
    let community = Identity::from_seed(&[0x3b; 32]).unwrap();
    // An entry as the journal frames it, of a kind no release has written.
    let later_kind = {
        let entry = br#"{"kind":"fromALaterRelease"}"#;
        let mut record = u32::try_from(entry.len()).unwrap().to_be_bytes().to_vec();
        record.extend(entry);
        record
    };
    for (file, damage) in [
        ("election.json", Some(b"{ cut sh".to_vec())),
        ("election.json", None),
        ("entries.log", Some(later_kind)),
    ] {
        let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
        let svc = state(&dir);
        let box_did = svc.identity.did.clone();
        let agm = registration(&community, &box_did, "agm");
        for payload in [agm.clone(), registration(&community, &box_did, "egm")] {
            let request = doc("election/register", &box_did, Some(&community), payload).await;
            let (status, answer) = send(&svc, request).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
        }
        let sel = |id: &str| json!({ "community": community.did, "electionId": id });
        let (_, head) = send(&svc, doc("board/head", &box_did, None, sel("agm")).await).await;
        let root = head["payload"]["head"]["rootHash"].clone();
        assert!(root.is_string(), "{head}");
        drop(svc);

        let held = std::fs::read_dir(dir.join("journal"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| {
                std::fs::read_to_string(p.join("election.json"))
                    .unwrap()
                    .contains("\"agm\"")
            })
            .unwrap();
        let sound = std::fs::read(held.join(file)).unwrap();
        match &damage {
            Some(bytes) => std::fs::write(held.join(file), bytes).unwrap(),
            None => std::fs::remove_file(held.join(file)).unwrap(),
        }

        let svc = state(&dir);
        let (status, answer) =
            send(&svc, doc("election/show", &box_did, None, sel("egm")).await).await;
        assert_eq!(status, StatusCode::OK, "{file}: {answer}");
        for request in [
            doc("election/show", &box_did, None, sel("agm")).await,
            doc("election/register", &box_did, Some(&community), agm.clone()).await,
        ] {
            let (status, answer) = send(&svc, request).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{file}: {answer}");
            assert_eq!(answer["payload"]["code"], "unavailable", "{file}");
        }
        assert_eq!(
            std::fs::read(held.join(file)).ok(),
            damage,
            "{file}: nothing was written over it"
        );
        drop(svc);

        std::fs::write(held.join(file), sound).unwrap();
        let svc = state(&dir);
        let (_, head) = send(&svc, doc("board/head", &box_did, None, sel("agm")).await).await;
        assert_eq!(head["payload"]["head"]["rootHash"], root, "{file}: {head}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The box serves `voting/election/{register,show}` at 0.3 and 0.2 and `voting/board/read` at
/// 0.2 — the manifest and the lifecycle entries name their instants `…At` (voting/_shared/0.2
/// and later) — and says so to a 0.1 request rather than reading one it cannot.
#[tokio::test]
async fn a_0_1_registration_show_or_board_read_is_unsupported_version() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let community = Identity::from_seed(&[0x33; 32]).unwrap();
    let svc = state_serving(
        &dir,
        CommunitiesConfig {
            allowed: vec![community.did.clone()],
            ..Default::default()
        },
    );
    let box_did = svc.identity.did.clone();
    for (task, payload) in [
        (
            "election/register",
            registration(&community, &box_did, "agm"),
        ),
        (
            "election/show",
            json!({ "community": community.did, "electionId": "agm" }),
        ),
        (
            "board/read",
            json!({ "community": community.did, "electionId": "agm", "from": 0, "limit": 1 }),
        ),
    ] {
        let mut d = doc(task, &box_did, None, payload).await;
        d["type"] = json!(format!(
            "https://trusttasks.org/spec/voting/{task}/0.1#request"
        ));
        d["issuer"] = json!(community.did);
        let mut typed: TrustTask<Value> = serde_json::from_value(d).unwrap();
        vta_sdk::trust_task_sign::sign_in_place_with(&mut typed, &community.key)
            .await
            .unwrap();
        let (status, answer) = send(&svc, serde_json::to_value(&typed).unwrap()).await;
        assert_ne!(status, StatusCode::OK, "{answer}");
        assert_eq!(
            answer["payload"]["code"], "unsupportedVersion",
            "{task}: {answer}"
        );
    }
}

/// VTI-VOT-065: the box registers and shows a `textReleaseThreshold` of 1 – 9 at
/// `voting/election/{register,show}/0.3`, and never refuses one there. Under 0.2, whose schema
/// says 10, such a registration is malformed and such an election is not shown — 0.2 is
/// refused `unsupportedVersion` for it — while one of 10 or more is served at both versions.
#[tokio::test]
async fn vti_vot_065_a_threshold_below_ten_is_registered_and_shown_at_0_3_only() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let community = Identity::from_seed(&[0x34; 32]).unwrap();
    let svc = state(&dir);
    let box_did = svc.identity.did.clone();

    let low = |id: &str| {
        let mut r = registration(&community, &box_did, id);
        r["manifest"]["textReleaseThreshold"] = json!(3);
        let digest = manifest_digest(&r["manifest"]).unwrap();
        r["manifestDigest"] = json!(digest_multibase(&digest));
        r
    };
    let register_at = |version: &'static str, payload: Value| {
        let box_did = box_did.clone();
        let community = &community;
        async move {
            doc_at(
                "election/register",
                version,
                &box_did,
                Some(community),
                payload,
            )
            .await
        }
    };

    let (status, answer) = send(&svc, register_at("0.2", low("small")).await).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert_eq!(answer["payload"]["code"], "malformedRequest");

    let (status, answer) = send(&svc, register_at("0.3", low("small")).await).await;
    assert_eq!(status, StatusCode::OK, "{answer}");

    let show = |version: &'static str, id: &str| {
        let payload = json!({ "community": community.did, "electionId": id });
        let box_did = box_did.clone();
        async move { doc_at("election/show", version, &box_did, None, payload).await }
    };
    let (status, answer) = send(&svc, show("0.3", "small").await).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["payload"]["manifest"]["textReleaseThreshold"], 3);
    let (status, answer) = send(&svc, show("0.2", "small").await).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["payload"]["code"], "unsupportedVersion");

    // Ten or more: registered under 0.2, as a community from before 0.3 sends it, and shown
    // at either version.
    let usual = registration(&community, &box_did, "usual");
    let (status, answer) = send(&svc, register_at("0.2", usual).await).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    for version in ["0.2", "0.3"] {
        let (status, answer) = send(&svc, show(version, "usual").await).await;
        assert_eq!(status, StatusCode::OK, "{version}: {answer}");
        assert_eq!(answer["payload"]["manifest"]["textReleaseThreshold"], 10);
    }
}

/// VTI-VOT-025: the box registers and shows an election under a credential roll at
/// `voting/election/{register,show}/0.4` only. Under 0.3 and 0.2, whose manifest has no
/// `credential` rule, such a registration is malformed and such an election is not shown —
/// those versions are refused `unsupportedVersion` for it — while a members roll registered at
/// 0.4 is still shown at every version.
#[tokio::test]
async fn vti_vot_025_a_credential_roll_is_registered_and_shown_at_0_4_only() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let community = Identity::from_seed(&[0x35; 32]).unwrap();
    let svc = state(&dir);
    let box_did = svc.identity.did.clone();

    let credential = |id: &str| {
        let mut r = registration(&community, &box_did, id);
        r["manifest"]["roll"] = json!({
            "rule": "credential",
            "memberOf": format!("{}:groups:g7", community.did),
        });
        let digest = manifest_digest(&r["manifest"]).unwrap();
        r["manifestDigest"] = json!(digest_multibase(&digest));
        r
    };
    let register_at = |version: &'static str, payload: Value| {
        let box_did = box_did.clone();
        let community = &community;
        async move {
            doc_at(
                "election/register",
                version,
                &box_did,
                Some(community),
                payload,
            )
            .await
        }
    };
    for version in ["0.2", "0.3"] {
        let (status, answer) = send(&svc, register_at(version, credential("roll")).await).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{version}: {answer}");
        assert_eq!(answer["payload"]["code"], "malformedRequest");
    }
    let (status, answer) = send(&svc, register_at("0.4", credential("roll")).await).await;
    assert_eq!(status, StatusCode::OK, "{answer}");

    let show = |version: &'static str, id: &str| {
        let payload = json!({ "community": community.did, "electionId": id });
        let box_did = box_did.clone();
        async move { doc_at("election/show", version, &box_did, None, payload).await }
    };
    let (status, answer) = send(&svc, show("0.4", "roll").await).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["payload"]["manifest"]["roll"]["rule"], "credential");
    for version in ["0.2", "0.3"] {
        let (status, answer) = send(&svc, show(version, "roll").await).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{version}: {answer}"
        );
        assert_eq!(answer["payload"]["code"], "unsupportedVersion");
    }

    let usual = registration(&community, &box_did, "usual");
    let (status, answer) = send(&svc, register_at("0.4", usual).await).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    for version in ["0.2", "0.3", "0.4"] {
        let (status, answer) = send(&svc, show(version, "usual").await).await;
        assert_eq!(status, StatusCode::OK, "{version}: {answer}");
    }
}

/// CONVENTIONS §10: an election registered under `voting/election/register/0.5`, found in the
/// journal, runs under its own rules for every older version of a task that names it, and what was
/// not published stays so across the restart (VTI-VOT-054).
#[tokio::test]
async fn a_0_5_election_in_the_journal_keeps_its_rules_for_every_older_task() {
    use vti_voting::service::ElectionVersion;
    let community = Identity::from_seed(&[0x3c; 32]).unwrap();
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let box_did = state(&dir).identity.did.clone();
    let earlier = registration(&community, &box_did, "agm");
    let mut later = earlier.clone();
    later["crowdFloor"] = json!(10);
    // An hour ahead of the service's clock, so that no hour of its own ends during the test: the
    // opening is on the board and in no batch.
    let ahead = SystemTime::now() + std::time::Duration::from_secs(3600);
    {
        let journal = Arc::new(FileJournal::open(&dir.join("journal")).unwrap());
        let mut bb = vti_voting::service::BallotBox::with_journal(&box_did, journal);
        let answer = bb
            .register_at(ElectionVersion::V0_5, &community.did, &later, ahead)
            .unwrap();
        assert_eq!(answer["election"]["state"], "voting");
    }

    let svc = state(&dir);
    let sel = |extra: Value| {
        let mut v = json!({ "community": community.did, "electionId": "agm" });
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        v
    };
    let ask = async |task: &str, version: &str, payload: Value| {
        let d = doc_at(task, version, &box_did, Some(&community), payload).await;
        let (_, answer) = send(&svc, d).await;
        answer["payload"].clone()
    };
    for v in ["0.2", "0.3", "0.4"] {
        let a = ask("election/show", v, sel(json!({}))).await;
        assert_eq!(a["code"], "unsupportedVersion", "{v}: {a}");
        let a = ask("election/register", v, earlier.clone()).await;
        assert_eq!(
            a["code"], "voting/election/register:alreadyRegistered",
            "{v}: {a}"
        );
    }
    let a = ask("board/head", "0.1", sel(json!({}))).await;
    assert_eq!(a["head"]["treeSize"], 0, "{a}");
    let a = ask("board/read", "0.2", sel(json!({ "from": 0, "limit": 5 }))).await;
    assert_eq!(a, json!({ "treeSize": 0, "entries": [] }));
    for (task, q) in [
        ("inclusion", json!({ "leafIndex": 0, "treeSize": 1 })),
        ("consistency", json!({ "firstSize": 1, "secondSize": 1 })),
    ] {
        let a = ask(&format!("board/{task}"), "0.1", sel(q)).await;
        assert_eq!(a["code"], format!("voting/board/{task}:outOfRange"), "{a}");
    }
    let a = ask("result/show", "0.1", sel(json!({}))).await;
    assert_eq!(a["code"], "voting/result/show:notTallied", "{a}");
    // Cancelling publishes the board.
    let a = ask(
        "election/cancel",
        "0.1",
        sel(json!({ "reason": "Withdrawn." })),
    )
    .await;
    assert_eq!(a["election"]["head"]["treeSize"], 2, "{a}");
    let _ = std::fs::remove_dir_all(&dir);
}

async fn send(state: &Arc<AppState>, doc: Value) -> (StatusCode, Value) {
    let res = router(state.clone())
        .oneshot(from_peer(
            Request::post("/trust-tasks")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&doc).unwrap()))
                .unwrap(),
            "192.0.2.1:4000",
        ))
        .await
        .unwrap();
    let status = res.status();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

/// A request document, signed by `signer` when given.
async fn doc(task: &str, to: &str, signer: Option<&Identity>, payload: Value) -> Value {
    let version = match task {
        "election/register" | "election/show" => "0.3",
        "board/read" => "0.2",
        _ => "0.1",
    };
    doc_at(task, version, to, signer, payload).await
}

/// [`doc`], at `version`.
async fn doc_at(
    task: &str,
    version: &str,
    to: &str,
    signer: Option<&Identity>,
    payload: Value,
) -> Value {
    let mut d = json!({
        "id": format!("urn:uuid:{}", Uuid::new_v4()),
        "type": format!("https://trusttasks.org/spec/voting/{task}/{version}#request"),
        "recipient": to,
        "issuedAt": affinidi_time::format_rfc3339_secs(SystemTime::now()).unwrap(),
        "payload": payload,
    });
    if let Some(s) = signer {
        d["issuer"] = json!(s.did);
        let mut typed: TrustTask<Value> = serde_json::from_value(d).unwrap();
        vta_sdk::trust_task_sign::sign_in_place_with(&mut typed, &s.key)
            .await
            .unwrap();
        return serde_json::to_value(&typed).unwrap();
    }
    d
}

async fn signed_by(answer: &Value) -> String {
    vti_common::auth::verify_trust_task_issuer(
        answer,
        &vti_common::auth::TrustTaskVmResolver::did_key_only(),
    )
    .await
    .expect("every answer is signed")
}

#[tokio::test]
async fn an_election_over_http_with_a_restart() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let svc = state(&dir);
    let service_did = svc.identity.did.clone();

    let community = Identity::from_seed(&[7; 32]).unwrap();
    let reg = Registrar::generate(&community.did, &mut StdRng::seed_from_u64(1)).unwrap();
    let now = SystemTime::now();
    let manifest = json!({
        "electionId": "board-2027",
        "community": community.did,
        "questions": [{ "key": "chair", "type": "choice",
            "options": [{ "key": "ana" }, { "key": "bo" }],
            "minSelections": 1, "maxSelections": 1, "optional": false }],
        "secrecy": "open",
        "roll": { "rule": "members" },
        "registrationOpensAt": affinidi_time::format_rfc3339_secs(now - Duration::from_secs(2 * 86_400)).unwrap(),
        "votingOpensAt": affinidi_time::format_rfc3339_secs(now - Duration::from_secs(3600)).unwrap(),
        "votingClosesAt": affinidi_time::format_rfc3339_secs(now + Duration::from_secs(86_400)).unwrap(),
        "revote": "replace",
        "board": { "visibility": "public", "auditors": [] },
        "ballotBox": service_did,
        "binding": false,
        "allowEarlyClose": false,
        "resultsBeforeClose": false,
        "textReleaseThreshold": 10
    });
    let digest = manifest_digest(&manifest).unwrap();
    let register = json!({
        "community": community.did,
        "manifest": manifest,
        "manifestDigest": digest_multibase(&digest),
        "parameters": { "suite": "ps-ddh-bls12381", "votingKey": reg.public_text(&election_of(&community.did, &manifest, &digest)).unwrap() },
    });

    // Unsigned registration: refused, and the refusal is signed too.
    let (status, answer) = send(
        &svc,
        doc("election/register", &service_did, None, register.clone()).await,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(answer["payload"]["code"], "proofRequired");
    assert_eq!(signed_by(&answer).await, service_did);

    // Signed by somebody else: permission denied.
    let stranger = Identity::from_seed(&[8; 32]).unwrap();
    let (status, answer) = send(
        &svc,
        doc(
            "election/register",
            &service_did,
            Some(&stranger),
            register.clone(),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(answer["payload"]["code"], "permissionDenied");

    let (status, answer) = send(
        &svc,
        doc(
            "election/register",
            &service_did,
            Some(&community),
            register,
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["payload"]["election"]["state"], "voting");
    assert_eq!(signed_by(&answer).await, service_did);

    // A voter: ticket from the registrar, cast from a one-time key.
    let election = Election::new(
        &community.did,
        ElectionId::new("board-2027").unwrap(),
        digest,
    )
    .unwrap();
    let params = reg.params(&election);
    let mut r = StdRng::seed_from_u64(3);
    let voter = Voter::generate(&params, &mut r).unwrap();
    let (req, st) = voter.ticket_request(&params, &election, &mut r).unwrap();
    let pre = reg
        .issue_ticket(&election, &voter.id(&params).unwrap(), &req, &mut r)
        .unwrap();
    let ticket = voter.accept_ticket(&params, &election, &pre, st).unwrap();
    let ballot = json!({
        "electionId": "board-2027",
        "manifestDigest": digest_multibase(&digest),
        "answers": [{ "question": "chair", "choice": ["ana"] }],
    });
    let cast = voter.cast_wire(&params, &ticket, &ballot, &mut r).unwrap();
    let one_time = Identity::from_seed(&[9; 32]).unwrap();
    let cast_doc = doc(
        "ballot/cast",
        &service_did,
        Some(&one_time),
        json!({ "community": community.did, "electionId": "board-2027", "cast": cast }),
    )
    .await;
    let (status, receipt) = send(&svc, cast_doc.clone()).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["payload"]["outcome"], "counted");
    assert_eq!(receipt["recipient"], one_time.did);
    assert_eq!(
        signed_by(&receipt).await,
        service_did,
        "the receipt is signed"
    );

    // A task-specific refusal carries its slug.
    let mut bad = cast.clone();
    bad["ballot"]["answers"][0]["choice"] = json!(["bo"]);
    let (status, answer) = send(
        &svc,
        doc(
            "ballot/cast",
            &service_did,
            Some(&one_time),
            json!({ "community": community.did, "electionId": "board-2027", "cast": bad }),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(answer["payload"]["code"], "voting/ballot/cast:castInvalid");

    // An anonymous head read of a public board.
    let sel = json!({ "community": community.did, "electionId": "board-2027" });
    let (_, head) = send(
        &svc,
        doc("board/head", &service_did, None, sel.clone()).await,
    )
    .await;
    assert_eq!(head["payload"]["head"]["treeSize"], 2);

    // Restart: a new service over the same data directory has the same board and the same
    // identity, and answers a resend with the first receipt.
    drop(svc);
    let restarted = state(&dir);
    assert_eq!(restarted.identity.did, service_did);
    let (_, head2) = send(&restarted, doc("board/head", &service_did, None, sel).await).await;
    assert_eq!(
        head2["payload"]["head"]["rootHash"],
        head["payload"]["head"]["rootHash"]
    );
    // The same document again is a redelivery: the duplicate-id record, kept in the store
    // across the restart, answers it with the first answer itself (VTI-OPS-025 … 029).
    let (_, redelivered) = send(&restarted, cast_doc).await;
    assert_eq!(redelivered, receipt);
    // The same cast in a new document is a resend: the ballot box answers it as it did.
    let resend = doc(
        "ballot/cast",
        &service_did,
        Some(&one_time),
        json!({ "community": community.did, "electionId": "board-2027", "cast": cast }),
    )
    .await;
    let (_, again) = send(&restarted, resend).await;
    assert_eq!(again["payload"]["outcome"], "alreadyCounted");
    assert_eq!(
        again["payload"]["receiptToken"],
        receipt["payload"]["receiptToken"]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Over TSP or DIDComm the transport proves the sender, and the document's issuer must be it: a
/// party cannot relay another's request as its own (framework §7.2 item 6).
#[tokio::test]
async fn over_messaging_the_issuer_must_be_the_proven_sender() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let st = state(&dir);
    let community = Identity::from_seed(&[7u8; 32]).unwrap();
    let request = doc(
        "board/head",
        &st.identity.did,
        Some(&community),
        json!({ "community": community.did, "electionId": "e1" }),
    )
    .await;
    let bytes = serde_json::to_vec(&request).unwrap();

    let relayed =
        vti_voting_service::dispatch::answer(&st, &bytes, Some("did:key:z6MkOther")).await;
    let refused = relayed.doc.expect("a refusal is answered");
    assert_eq!(refused["payload"]["code"], "permissionDenied", "{refused}");
    signed_by(&refused).await;

    let direct = vti_voting_service::dispatch::answer(&st, &bytes, Some(&community.did)).await;
    let answered = direct.doc.expect("answered");
    assert_ne!(
        answered["payload"]["code"], "permissionDenied",
        "{answered}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A reply or an error is never answered: over messaging, an error answering an error is a loop.
#[tokio::test]
async fn a_reply_is_never_answered() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let st = state(&dir);
    for type_uri in [
        "https://trusttasks.org/spec/voting/board/head/0.1#response",
        "https://trusttasks.org/spec/trust-task-error/0.1",
    ] {
        let reply = json!({
            "id": format!("urn:uuid:{}", Uuid::new_v4()),
            "type": type_uri,
            "issuer": "did:key:z6MkOther",
            "recipient": st.identity.did,
            "issuedAt": affinidi_time::format_rfc3339_secs(SystemTime::now()).unwrap(),
            "payload": {},
        });
        let bytes = serde_json::to_vec(&reply).unwrap();
        let out =
            vti_voting_service::dispatch::answer(&st, &bytes, Some("did:key:z6MkOther")).await;
        assert!(out.doc.is_none(), "{type_uri} was answered");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A sealed election's trustees enrol over the service: only the trustee the manifest names at
/// an index enrols as it, and only signed.
#[tokio::test]
async fn trustees_enrol_over_http() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let svc = state(&dir);
    let service_did = svc.identity.did.clone();
    let community = Identity::from_seed(&[5; 32]).unwrap();
    let trustees: Vec<Identity> = (1..=3u8)
        .map(|i| Identity::from_seed(&[20 + i; 32]).unwrap())
        .collect();
    let reg = Registrar::generate(&community.did, &mut StdRng::seed_from_u64(2)).unwrap();
    let now = SystemTime::now();
    let manifest = json!({
        "electionId": "sealed-2027",
        "community": community.did,
        "questions": [{ "key": "chair", "type": "choice",
            "options": [{ "key": "ana" }, { "key": "bo" }],
            "minSelections": 1, "maxSelections": 1, "optional": false }],
        "secrecy": "sealed",
        "trustees": { "dids": trustees.iter().map(|t| t.did.clone()).collect::<Vec<_>>(), "threshold": 2 },
        "roll": { "rule": "members" },
        "registrationOpensAt": affinidi_time::format_rfc3339_secs(now - Duration::from_secs(86_400)).unwrap(),
        "votingOpensAt": affinidi_time::format_rfc3339_secs(now + Duration::from_secs(86_400)).unwrap(),
        "votingClosesAt": affinidi_time::format_rfc3339_secs(now + Duration::from_secs(2 * 86_400)).unwrap(),
        "revote": "replace",
        "board": { "visibility": "public", "auditors": [] },
        "ballotBox": service_did,
        "binding": false,
        "allowEarlyClose": false,
        "resultsBeforeClose": false,
        "textReleaseThreshold": 10
    });
    let digest = manifest_digest(&manifest).unwrap();
    let register = json!({
        "community": community.did,
        "manifest": manifest,
        "manifestDigest": digest_multibase(&digest),
        "parameters": { "suite": "ps-ddh-bls12381", "votingKey": reg.public_text(&election_of(&community.did, &manifest, &digest)).unwrap() },
    });
    let (status, _) = send(
        &svc,
        doc(
            "election/register",
            &service_did,
            Some(&community),
            register,
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let ctx = Election::new(
        &community.did,
        ElectionId::new("sealed-2027").unwrap(),
        digest,
    )
    .unwrap()
    .trustee_context();
    let tk = vti_voting::trustees::TransportSecret::generate(1, &mut StdRng::seed_from_u64(3))
        .publish(&ctx, &mut StdRng::seed_from_u64(4));
    let enrol = json!({
        "community": community.did,
        "electionId": "sealed-2027",
        "transportKey": vti_voting::wire::transport_key_value(&tk),
    });
    let (status, answer) = send(
        &svc,
        doc("trustees/enrol", &service_did, None, enrol.clone()).await,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    let (status, answer) = send(
        &svc,
        doc(
            "trustees/enrol",
            &service_did,
            Some(&trustees[1]),
            enrol.clone(),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    let (status, answer) = send(
        &svc,
        doc("trustees/enrol", &service_did, Some(&trustees[0]), enrol).await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["payload"]["phase"], "enrolling");
    assert_eq!(signed_by(&answer).await, service_did);

    let (status, answer) = send(
        &svc,
        doc(
            "trustees/status",
            &service_did,
            None,
            json!({ "community": community.did, "electionId": "sealed-2027" }),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["payload"]["transportKeys"][0]["trustee"], 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The `#request` fragment is optional: a peer sending through the generated payload types uses
/// the bare type URI, and is served the same.
#[tokio::test]
async fn a_bare_request_type_is_served() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let st = state(&dir);
    let community = Identity::from_seed(&[9u8; 32]).unwrap();
    let mut request = doc(
        "board/head",
        &st.identity.did,
        None,
        json!({ "community": community.did, "electionId": "e1" }),
    )
    .await;
    request["type"] = json!("https://trusttasks.org/spec/voting/board/head/0.1");
    let out =
        vti_voting_service::dispatch::answer(&st, &serde_json::to_vec(&request).unwrap(), None)
            .await;
    let answer = out.doc.expect("answered");
    assert_ne!(answer["payload"]["code"], "unsupportedType", "{answer}");
    let _ = std::fs::remove_dir_all(&dir);
}

async fn sign(d: Value, s: &Identity) -> Value {
    let mut typed: TrustTask<Value> = serde_json::from_value(d).unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut typed, &s.key)
        .await
        .unwrap();
    serde_json::to_value(&typed).unwrap()
}

/// What a signed request carries before its proof is checked: a recipient (a captured document
/// is no bearer token for another ballot box), `issuedAt` on a consequential task, and on a cast
/// a `did:key` signer, so an anonymous sender cannot have the service fetch a DID of its choosing
/// (VTI-VOT-003).
#[tokio::test]
async fn a_request_names_its_recipient_and_a_cast_its_did_key() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let st = state(&dir);
    let community = Identity::from_seed(&[11u8; 32]).unwrap();
    let payload = json!({ "community": community.did, "electionId": "e1" });

    let mut unaddressed = doc("election/close", &st.identity.did, None, payload.clone()).await;
    unaddressed.as_object_mut().unwrap().remove("recipient");
    unaddressed["issuer"] = json!(community.did);
    let (status, answer) = send(&st, sign(unaddressed, &community).await).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert_eq!(answer["payload"]["code"], "malformedRequest", "{answer}");

    let mut undated = doc("election/close", &st.identity.did, None, payload.clone()).await;
    undated.as_object_mut().unwrap().remove("issuedAt");
    undated["issuer"] = json!(community.did);
    let (status, answer) = send(&st, sign(undated, &community).await).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert_eq!(answer["payload"]["code"], "malformedRequest", "{answer}");

    let mut cast = doc("ballot/cast", &st.identity.did, Some(&community), payload).await;
    cast["issuer"] = json!("did:webvh:QmSomewhere:attacker.example");
    let (status, answer) = send(&st, cast).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["payload"]["code"], "proofInvalid", "{answer}");
    let _ = std::fs::remove_dir_all(&dir);
}

async fn get(state: &Arc<AppState>, path: &str) -> (StatusCode, Value) {
    let res = router(state.clone())
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

/// Without a provisioned identity no community can reach the box: alive, never ready.
#[tokio::test]
async fn health_without_messaging_is_alive_but_never_ready() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let svc = state(&dir);

    let (status, body) = get(&svc, "/health").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "ok");
    assert_eq!(body["messaging"], "disabled");
    assert_eq!(body["did"], svc.identity.did);

    let (status, body) = get(&svc, "/health/ready").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["status"], "notReady");
    assert_eq!(body["messaging"], "disabled");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Readiness follows the mediator session's live state both ways — never latched at the first
/// connect (R6.2) — while liveness stays `200` throughout, so the cast door is never pulled.
#[tokio::test]
async fn readiness_follows_the_mediator_session_both_ways() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let (connected, rx) = tokio::sync::watch::channel(false);
    let svc = Arc::new(
        Arc::into_inner(state(&dir))
            .expect("sole owner")
            .with_messaging(rx),
    );

    for (up, code, messaging) in [
        (false, StatusCode::SERVICE_UNAVAILABLE, "notConnected"),
        (true, StatusCode::OK, "connected"),
        (false, StatusCode::SERVICE_UNAVAILABLE, "notConnected"),
    ] {
        connected.send_replace(up);
        let (status, body) = get(&svc, "/health/ready").await;
        assert_eq!(status, code, "{body}");
        assert_eq!(body["messaging"], messaging);
        let (status, body) = get(&svc, "/health").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["messaging"], messaging);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A copy of [`sign`]'s output with its proof's verification method moved to `did`: what a
/// document naming a DID of its sender's choosing looks like. Its signature no longer verifies,
/// which does not matter: nothing that names such a DID may get as far as resolving it.
fn naming_method(mut d: Value, did: &str) -> Value {
    d["issuer"] = json!(did);
    d["proof"]["verificationMethod"] = json!(format!("{did}#key-0"));
    d
}

/// On the HTTPS door, which proves nobody, the service resolves a signer only where it has a
/// reason to know it: a `did:key` (or `did:peer`), a community `[communities] allowed` names, or a
/// party an election held here names. Anyone else is refused before anything is fetched
/// (`permissionDenied`), and a proof whose verification method is not the issuer's is refused
/// before it is resolved (`proofInvalid`).
#[tokio::test]
async fn the_https_door_resolves_only_a_signer_it_has_a_reason_to_know() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let community = Identity::from_seed(&[31; 32]).unwrap();
    // A community this box serves by name: the parties its elections list are vouched for.
    let svc = state_serving(
        &dir,
        CommunitiesConfig {
            allowed: vec![community.did.clone()],
            ..CommunitiesConfig::default()
        },
    );
    let service_did = svc.identity.did.clone();
    let auditor = "did:webvh:QmAuditor:audit.example";
    let stranger = "did:webvh:QmStranger:stranger.example";

    let mut register = registration(&community, &service_did, "e-door");
    register["manifest"]["board"]["auditors"] = json!([auditor]);
    let digest = manifest_digest(&register["manifest"]).unwrap();
    register["manifestDigest"] = json!(digest_multibase(&digest));
    let (status, answer) = send(
        &svc,
        doc(
            "election/register",
            &service_did,
            Some(&community),
            register,
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");

    let sel = json!({ "community": community.did, "electionId": "e-door" });
    let signed_read = doc("board/head", &service_did, Some(&community), sel.clone()).await;

    // A stranger's DID is never resolved: refused as no party, not as a failed resolution.
    let (status, answer) = send(&svc, naming_method(signed_read.clone(), stranger)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert_eq!(answer["payload"]["code"], "permissionDenied", "{answer}");

    // Nor one naming an election not held here.
    let mut elsewhere = signed_read.clone();
    elsewhere["payload"]["electionId"] = json!("not-here");
    let (status, answer) = send(&svc, naming_method(elsewhere, auditor)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert_eq!(answer["payload"]["code"], "permissionDenied", "{answer}");

    // A party the election names is resolved: here the test resolver cannot, so the proof
    // fails — after the door let it through.
    let (status, answer) = send(&svc, naming_method(signed_read.clone(), auditor)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["payload"]["code"], "proofInvalid", "{answer}");

    // A verification method that is not the issuer's is refused before it is resolved.
    let mut mismatched = signed_read.clone();
    mismatched["proof"]["verificationMethod"] = json!(format!("{stranger}#key-0"));
    let (status, answer) = send(&svc, mismatched).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["payload"]["code"], "proofInvalid", "{answer}");

    // A did:key signer still reads.
    let (status, answer) = send(&svc, signed_read).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A community with an Ed25519 and an ML-DSA key, and a resolver that holds its document. The
/// keys are those of a `did:peer`, under a DID short enough for an election to name.
async fn two_key_community() -> (Identity, vti_common::auth::TrustTaskVmResolver) {
    use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
    let did = "did:web:community.example";
    let mut cache = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .unwrap();
    let mut bundle = vta_sdk::did_peer::mint_pq_client_peer(None).unwrap();
    let peer = std::mem::replace(&mut bundle.did, did.to_string());
    for secret in &mut bundle.secrets {
        secret.key_id = secret.key_id.replace(&peer, did);
    }
    let document = serde_json::to_string(&cache.resolve(&peer).await.unwrap().doc).unwrap();
    let document = serde_json::from_str(&document.replace(&peer, did)).unwrap();
    cache.add_did_document(did, document).await;
    let community = Identity {
        did: did.to_string(),
        key: vta_sdk::did_peer::pq_client_holder_key(&bundle).unwrap(),
    };
    (community, vti_common::auth::TrustTaskVmResolver::new(cache))
}

/// A community with an Ed25519 and an ML-DSA key signs each request with both. The set is
/// accepted only when every proof is the community's and verifies.
#[tokio::test]
async fn a_community_that_signs_with_two_keys_is_served() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let (community, resolver) = two_key_community().await;
    let communities = CommunitiesConfig {
        allowed: vec![community.did.clone()],
        ..Default::default()
    };
    let svc = state_resolving(&dir, communities, resolver);
    let service_did = svc.identity.did.clone();

    let register = doc(
        "election/register",
        &service_did,
        Some(&community),
        registration(&community, &service_did, "e-two-keys"),
    )
    .await;
    assert_eq!(register["proof"].as_array().map(Vec::len), Some(2));
    let (status, answer) = send(&svc, register).await;
    assert_eq!(status, StatusCode::OK, "{answer}");

    let sel = json!({ "community": community.did, "electionId": "e-two-keys" });
    let read = doc("board/head", &service_did, Some(&community), sel.clone()).await;
    // A proof of the same key over another document: well formed, and wrong.
    let elsewhere = doc("board/head", &service_did, Some(&community), sel).await;
    for i in 0..2 {
        let mut foreign = read.clone();
        foreign["proof"][i]["verificationMethod"] =
            json!("did:webvh:QmStranger:stranger.example#key-0");
        let mut broken = read.clone();
        broken["proof"][i] = elsewhere["proof"][i].clone();
        let mut unknown = read.clone();
        unknown["proof"][i]["cryptosuite"] = json!("made-up-2099");
        for (bad, why) in [
            (foreign, "the proof is not the issuer's"),
            (broken, "the proof does not verify"),
            (unknown, "the proof does not verify"),
        ] {
            let (status, answer) = send(&svc, bad).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
            assert_eq!(answer["payload"]["code"], "proofInvalid", "{answer}");
            assert!(answer.to_string().contains(why), "member {i}: {answer}");
        }
    }

    let (status, answer) = send(&svc, read).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// On an open box (`allow_any`), anyone can mint a `did:key`, register over HTTPS as that
/// community and name any DID as an auditor or a trustee. Those parties are not vouched for, so
/// a request signed as one of them is refused before its DID is fetched.
#[tokio::test]
async fn an_open_box_never_resolves_the_parties_a_did_key_community_names() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let svc = state(&dir);
    let service_did = svc.identity.did.clone();
    let community = Identity::from_seed(&[34; 32]).unwrap();
    let named = "did:webvh:QmNamed:someone.example";

    let mut register = registration(&community, &service_did, "e-open");
    register["manifest"]["board"]["auditors"] = json!([named]);
    let digest = manifest_digest(&register["manifest"]).unwrap();
    register["manifestDigest"] = json!(digest_multibase(&digest));
    let (status, answer) = send(
        &svc,
        doc(
            "election/register",
            &service_did,
            Some(&community),
            register,
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");

    let read = doc(
        "board/head",
        &service_did,
        Some(&community),
        json!({ "community": community.did, "electionId": "e-open" }),
    )
    .await;
    let (status, answer) = send(&svc, naming_method(read, named)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert_eq!(answer["payload"]["code"], "permissionDenied", "{answer}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A proof's verification method is a DID URL under the issuer, with a fragment: a bare DID
/// names no method, and is refused before anything is resolved.
#[tokio::test]
async fn a_verification_method_without_a_fragment_is_refused() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let svc = state(&dir);
    let community = Identity::from_seed(&[35; 32]).unwrap();
    let mut read = doc(
        "board/head",
        &svc.identity.did,
        Some(&community),
        json!({ "community": community.did, "electionId": "e1" }),
    )
    .await;
    read["proof"]["verificationMethod"] = json!(community.did);
    let (status, answer) = send(&svc, read).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["payload"]["code"], "proofInvalid", "{answer}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A community named in `[communities] allowed` is resolved on the HTTPS door; an open box
/// (`allow_any`) names nobody, so a stranger registering there over HTTPS is never resolved.
#[tokio::test]
async fn an_allowed_community_is_resolved_on_the_https_door_and_an_open_box_names_nobody() {
    let listed = "did:webvh:QmListed:community.example";
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let svc = state_serving(
        &dir,
        CommunitiesConfig {
            allowed: vec![listed.to_string()],
            ..CommunitiesConfig::default()
        },
    );
    let service_did = svc.identity.did.clone();
    let community = Identity::from_seed(&[32; 32]).unwrap();
    let register = registration(&community, &service_did, "e-listed");
    let signed = doc(
        "election/register",
        &service_did,
        Some(&community),
        register,
    )
    .await;
    let (status, answer) = send(&svc, naming_method(signed, listed)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["payload"]["code"], "proofInvalid", "{answer}");
    let _ = std::fs::remove_dir_all(&dir);

    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let open = state(&dir);
    let open_did = open.identity.did.clone();
    let signed = doc(
        "election/register",
        &open_did,
        Some(&community),
        registration(&community, &open_did, "e-listed"),
    )
    .await;
    let (status, answer) = send(&open, naming_method(signed, listed)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert_eq!(answer["payload"]["code"], "permissionDenied", "{answer}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A community's or a trustee's request is refused once older than the acceptance window every
/// VTI node applies (VTI-OPS-024): a copy of one is not a standing instruction. A cast is not
/// held to it: its key is made for it, and its sender may resend it until voting closes.
#[tokio::test]
async fn a_communitys_request_older_than_the_acceptance_window_is_refused() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let svc = state(&dir);
    let service_did = svc.identity.did.clone();
    let community = Identity::from_seed(&[33; 32]).unwrap();
    let register = registration(&community, &service_did, "e-window");

    let mut old = doc("election/register", &service_did, None, register.clone()).await;
    old["issuer"] = json!(community.did);
    old["issuedAt"] = json!(
        affinidi_time::format_rfc3339_secs(SystemTime::now() - Duration::from_secs(20 * 60))
            .unwrap()
    );
    let (status, answer) = send(&svc, sign(old, &community).await).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["payload"]["code"], "expired", "{answer}");

    let mut recent = doc("election/register", &service_did, None, register).await;
    recent["issuer"] = json!(community.did);
    recent["issuedAt"] = json!(
        affinidi_time::format_rfc3339_secs(SystemTime::now() - Duration::from_secs(5 * 60))
            .unwrap()
    );
    let (status, answer) = send(&svc, sign(recent, &community).await).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The duplicate-id record (VTI-OPS-025 … 027, #2576): a registration redelivered is answered
/// with its first answer and not executed again; a different document reusing its `id` is
/// `idConflict`; a replayed read is answered with nothing.
#[tokio::test]
async fn vti_ops_025_a_redelivered_document_is_answered_once() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let svc = state(&dir);
    let service_did = svc.identity.did.clone();
    let community = Identity::from_seed(&[44; 32]).unwrap();

    let register = doc(
        "election/register",
        &service_did,
        Some(&community),
        registration(&community, &service_did, "e-dup"),
    )
    .await;
    let (status, first) = send(&svc, register.clone()).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let (status, again) = send(&svc, register.clone()).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(
        first, again,
        "a redelivery is answered with the first answer"
    );

    let mut other = doc(
        "election/register",
        &service_did,
        None,
        registration(&community, &service_did, "e-dup-2"),
    )
    .await;
    other["id"] = register["id"].clone();
    other["issuer"] = json!(community.did);
    let (status, answer) = send(&svc, sign(other, &community).await).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["payload"]["code"], "idConflict", "{answer}");

    let head = doc(
        "board/head",
        &service_did,
        None,
        json!({ "community": community.did, "electionId": "e-dup" }),
    )
    .await;
    let (status, answer) = send(&svc, head.clone()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, _) = send(&svc, head).await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "a replayed read is owed nothing"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A public read is asked unsigned over TSP or DIDComm as over HTTPS (VTI-OPS-021), and runs
/// anonymous; a task whose proof is REQUIRED is refused unsigned there too.
#[tokio::test]
async fn an_unsigned_read_over_messaging_is_answered_and_a_close_is_not() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let st = state(&dir);
    let auditor = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    let payload = json!({ "community": "did:key:z6MkCommunity", "electionId": "e1" });

    let mut read = doc("board/head", &st.identity.did, None, payload.clone()).await;
    read["issuer"] = json!(auditor);
    let out = vti_voting_service::dispatch::answer(
        &st,
        &serde_json::to_vec(&read).unwrap(),
        Some(auditor),
    )
    .await;
    let answer = out.doc.expect("answered");
    assert_ne!(answer["payload"]["code"], "proofRequired", "{answer}");
    signed_by(&answer).await;

    let mut close = doc("election/close", &st.identity.did, None, payload).await;
    close["issuer"] = json!(auditor);
    let out = vti_voting_service::dispatch::answer(
        &st,
        &serde_json::to_vec(&close).unwrap(),
        Some(auditor),
    )
    .await;
    let answer = out.doc.expect("answered");
    assert_eq!(answer["payload"]["code"], "proofRequired", "{answer}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The election a registration names: under `pcreds` its voting key is its own.
fn election_of(community: &str, manifest: &serde_json::Value, digest: &[u8; 32]) -> Election {
    Election::new(
        community,
        ElectionId::new(manifest["electionId"].as_str().unwrap()).unwrap(),
        *digest,
    )
    .unwrap()
}

/// The client-address rule with no trusted proxy: every request is charged to its peer.
fn direct() -> vti_common::rate_limit::TrustedProxyKeyExtractor {
    vti_common::rate_limit::TrustedProxyKeyExtractor::new(Vec::new()).unwrap()
}

/// Limits small enough to reach in a test: three requests per address, then one a minute.
fn tight(total_burst: u32) -> RateLimitsConfig {
    use std::num::{NonZeroU32, NonZeroU64};
    RateLimitsConfig {
        address_burst: NonZeroU32::new(3).unwrap(),
        address_interval_ms: NonZeroU64::new(60_000).unwrap(),
        total_per_sec: NonZeroU32::new(1).unwrap(),
        total_burst: NonZeroU32::new(total_burst).unwrap(),
    }
}

/// `POST /trust-tasks` from `peer` on `app`, with a body the spine refuses cheaply.
async fn knock(app: &axum::Router, peer: &str) -> axum::response::Response {
    app.clone()
        .oneshot(from_peer(
            Request::post("/trust-tasks")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
            peer,
        ))
        .await
        .unwrap()
}

/// An address within its burst reaches the spine; past it, `429` with `Retry-After` in the
/// workspace's rate-limit shape, before the spine runs. Another address keeps its own budget,
/// and an IPv6 client is charged as its `/64`.
#[tokio::test]
async fn the_cast_door_limits_each_address_on_its_own() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let app = serving_router(state(&dir), &tight(1_000), direct());

    for _ in 0..3 {
        // The spine's own refusal of `{}`: the request got through.
        assert_eq!(
            knock(&app, "192.0.2.1:4000").await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    let refused = knock(&app, "192.0.2.1:4001").await;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        refused.headers()["x-rate-limit-source"],
        "vti-voting-service"
    );
    let retry_after: u64 = refused.headers()[axum::http::header::RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&retry_after), "{retry_after}");
    let body: Value =
        serde_json::from_slice(&refused.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["error"], "rate_limited", "{body}");
    assert_eq!(body["limiter"], "address", "{body}");

    // Another client is untouched by the first one's flood.
    for _ in 0..3 {
        assert_eq!(
            knock(&app, "198.51.100.7:4000").await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        knock(&app, "198.51.100.7:4000").await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    // Rotating through one IPv6 /64 buys no fresh budget.
    for host in 1..=3 {
        assert_eq!(
            knock(&app, &format!("[2001:db8:1:2::{host}]:4000"))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        knock(&app, "[2001:db8:1:2::ffff]:4000").await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    // The health reads are never limited.
    let health = app
        .clone()
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Across every client the door holds the backstop's burst, refused as the framework's
/// retryable `unavailable`.
#[tokio::test]
async fn the_cast_door_holds_every_client_together_to_the_backstop() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let app = serving_router(state(&dir), &tight(2), direct());
    assert_eq!(
        knock(&app, "192.0.2.1:1").await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        knock(&app, "192.0.2.2:1").await.status(),
        StatusCode::BAD_REQUEST
    );
    let refused = knock(&app, "192.0.2.3:1").await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        refused
            .headers()
            .contains_key(axum::http::header::RETRY_AFTER)
    );
    let body: Value =
        serde_json::from_slice(&refused.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["payload"]["code"], "unavailable", "{body}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A request with no peer address cannot be charged to anyone, so it is refused.
#[tokio::test]
async fn the_cast_door_refuses_a_request_with_no_peer_address() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let res = serving_router(state(&dir), &RateLimitsConfig::default(), direct())
        .oneshot(
            Request::post("/trust-tasks")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `POST /trust-tasks` from `peer`, naming `forwarded` in `X-Forwarded-For`.
async fn knock_via(app: &axum::Router, peer: &str, forwarded: &str) -> axum::response::Response {
    app.clone()
        .oneshot(from_peer(
            Request::post("/trust-tasks")
                .header("content-type", "application/json")
                .header("x-forwarded-for", forwarded)
                .body(Body::from("{}"))
                .unwrap(),
            peer,
        ))
        .await
        .unwrap()
}

/// `X-Forwarded-For` is read only from a peer inside `trust_xff_cidrs`: from a named proxy each
/// client it forwards has its own budget; from any other peer the header is ignored and the
/// peer is charged, whatever client it names.
#[tokio::test]
async fn the_cast_door_reads_x_forwarded_for_only_from_a_trusted_proxy() {
    let dir = std::env::temp_dir().join(format!("vti-voting-service-{}", Uuid::new_v4()));
    let clients =
        vti_common::rate_limit::TrustedProxyKeyExtractor::new(vec!["10.0.0.0/8".parse().unwrap()])
            .unwrap();
    let app = serving_router(state(&dir), &tight(1_000), clients);

    // A trusted proxy: one client spends its own budget, and the next is untouched by it.
    for _ in 0..3 {
        assert_eq!(
            knock_via(&app, "10.0.0.5:4000", "198.51.100.1")
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        knock_via(&app, "10.0.0.5:4000", "198.51.100.1")
            .await
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        knock_via(&app, "10.0.0.5:4000", "198.51.100.2")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );

    // An untrusted peer naming a fresh client each time is still one client: itself.
    for n in 1..=3 {
        assert_eq!(
            knock_via(&app, "192.0.2.9:4000", &format!("203.0.113.{n}"))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        knock_via(&app, "192.0.2.9:4000", "203.0.113.200")
            .await
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    let _ = std::fs::remove_dir_all(&dir);
}
