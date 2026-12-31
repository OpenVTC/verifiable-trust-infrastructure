//! A sealed election on a **private** board, its trustees' whole round run by
//! `pnm elections trustee step` against a real VTA and a real voting service.
//!
//! ## Why this exists
//!
//! The trustee tasks were tested on both sides of the client and never through it: the VTA's
//! handlers against a ballot-box value, the ballot box against documents a test built. Nothing
//! ran the client that carries every document between them — the step that reads the ballot
//! box as the trustee (`vta/pcs/trustee/read`), works out what the ceremony needs, asks the VTA
//! for it and posts it to the ballot box's HTTPS door. On a private board that client can read
//! nothing at all without the trustee's signature, which only the VTA can make.
//!
//! ## What this pins
//!
//! 1. Three trustees, each a `did:key` whose key the VTA holds, enrol, deal and confirm by
//!    running `step` — the ballot box forms the election key, on a board only the community
//!    and the trustees may read.
//! 2. A voter casts a sealed ballot under that key at the HTTPS door.
//! 3. After the community closes, two trustees' `step` decrypts and the result is out; a third
//!    step finds nothing left to do.
//! 4. The same for an election registered under `voting/election/register/0.5`: nothing is
//!    decrypted until the community has counted its tickets, nor ever below the crowd floor
//!    (VTI-VOT-066).
//!
//! Hermetic: `MockVta::start` (REST), the voting service's router on a loopback port, and a
//! `did:peer` naming it as `TrustTaskHTTPS` — so the client finds the door the way it would in
//! a deployment, from the ballot box's DID document.

use std::sync::Arc;

use affinidi_tdk::dids::{
    DID, KeyType, OneOrMany, PeerKeyRole, PeerService, PeerServiceEndpoint, PeerServiceEndpointLong,
};
use serde_json::{Value, json};
use std::time::{Duration, SystemTime};
use trust_tasks_rs::TrustTask;
use vta_cli_common::commands::elections_trustee::{TrusteeTarget, cmd_step};
use vta_sdk::client::{CreateContextRequest, CreateKeyRequest};
use vta_sdk::keys::KeyType as VtaKeyType;
use vta_test_support::MockVta;
use vti_voting::{
    election::{Election, ElectionId},
    rand::{SeedableRng, rngs::StdRng},
    registrar::Registrar,
    rule_set::{self, CrowdRules, RuleSet},
    rules::digest_multibase,
    service::{Caller, TaskVersion},
    trustees::Threshold,
    voter::{Voter, encrypted_form},
    wire,
};
use vti_voting_service::{AppState, identity::Identity, router};

const CTX: &str = "trustees";
const ELECTION: &str = "board-2027";

fn stamp(t: SystemTime) -> String {
    vta_sdk::tt_time::stamp_secs(t)
}

/// The rules the election is registered under.
#[derive(Clone, Copy, PartialEq)]
enum Under {
    Earlier,
    /// `voting/election/register/0.5` with a crowd floor of 10, and the community's ticket count.
    Floor10 {
        tickets: u64,
    },
}

/// A request to the ballot box, signed by `signer`.
async fn signed(task: &str, to: &str, signer: &Identity, payload: Value) -> Value {
    let mut doc: TrustTask<Value> = serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": format!(
            "https://trusttasks.org/spec/voting/{task}{}",
            if task.contains("/0.") {
                ""
            } else if matches!(task, "election/register" | "election/show") {
                "/0.2"
            } else {
                "/0.1"
            }
        ),
        "issuer": signer.did,
        "recipient": to,
        "issuedAt": stamp(SystemTime::now()),
        "payload": payload,
    }))
    .unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &signer.key)
        .await
        .unwrap();
    serde_json::to_value(&doc).unwrap()
}

/// Post to the ballot box's HTTPS door; the answer's status and document.
async fn post(url: &str, doc: &Value) -> (u16, Value) {
    let resp = reqwest::Client::new()
        .post(format!("{url}/trust-tasks"))
        .json(doc)
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn trustees_run_a_sealed_election_on_a_private_board_from_pnm() {
    run(Under::Earlier).await;
}

#[tokio::test]
async fn vti_vot_066_trustees_decrypt_once_the_community_has_counted_its_tickets() {
    run(Under::Floor10 { tickets: 10 }).await;
}

#[tokio::test]
async fn vti_vot_066_trustees_never_decrypt_below_the_crowd_floor() {
    run(Under::Floor10 { tickets: 9 }).await;
}

async fn run(under: Under) {
    let version = match under {
        Under::Earlier => TaskVersion::Earlier,
        Under::Floor10 { .. } => TaskVersion::V0_5,
    };
    // The VTA, holding three trustee keys in one context.
    let vta = MockVta::start_provisionable().await;
    let client = vta.signing_client(0x91, "admin", Vec::new()).await;
    client
        .create_context(CreateContextRequest::new(CTX, "Trustees"))
        .await
        .expect("create the trustees' context");
    let mut trustees = Vec::new();
    for i in 0..3 {
        let key = client
            .create_key(CreateKeyRequest {
                key_type: VtaKeyType::Ed25519,
                derivation_path: None,
                key_id: Some(format!("trustee-{i}")),
                mnemonic: None,
                label: None,
                context_id: Some(CTX.into()),
                internal: None,
            })
            .await
            .expect("a trustee key");
        trustees.push(format!("did:key:{}", key.public_key));
    }

    // The ballot box: the voting service's router on a loopback port, under a did:peer whose
    // document names it as `TrustTaskHTTPS`.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (box_did, box_secrets) = DID::generate_did_peer_with_services(
        vec![
            (PeerKeyRole::Verification, KeyType::Ed25519),
            (PeerKeyRole::Encryption, KeyType::X25519),
        ],
        Some(vec![PeerService {
            type_: "TrustTaskHTTPS".into(),
            endpoint: PeerServiceEndpoint::Long(OneOrMany::One(PeerServiceEndpointLong {
                uri: url.clone(),
                accept: vec![],
                routing_keys: vec![],
            })),
            id: None,
        }]),
    )
    .unwrap();
    // The ballot box's duplicate-id record (VTI-OPS-025 … 029), in a store of its own as the
    // service opens one under its data directory.
    let store_dir = tempfile::tempdir().unwrap();
    let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
        data_dir: store_dir.path().to_path_buf(),
    })
    .unwrap();
    let accepted_ids = store
        .keyspace(vti_voting_service::dispatch::ACCEPTED_IDS_KEYSPACE)
        .unwrap();
    let box_state = Arc::new(AppState::new(
        vti_voting_service::boxes::Boxes::new(&box_did),
        Identity {
            did: box_did.clone(),
            key: vta_sdk::trust_task_sign::HolderKey::new(
                box_secrets[0].id.clone(),
                box_secrets[0].get_private_keymultibase().unwrap(),
            )
            .unwrap(),
        },
        vti_common::auth::TrustTaskVmResolver::did_key_only(),
        vti_voting_service::config::CommunitiesConfig::any(),
        accepted_ids,
    ));
    let server = tokio::spawn(axum::serve(listener, router(box_state.clone())).into_future());

    // The community registers a sealed election on a private board, voting a little ahead so
    // the trustees can form the key first.
    let community = Identity::from_seed(&[0x51; 32]).unwrap();
    let mut rng = StdRng::seed_from_u64(0x52);
    let reg = Registrar::generate(&community.did, &mut rng).unwrap();
    let now = SystemTime::now();
    let manifest = json!({
        "electionId": ELECTION, "community": community.did,
        "questions": [{ "key": "chair", "type": "choice",
            "options": [{ "key": "ana" }, { "key": "ben" }],
            "minSelections": 1, "maxSelections": 1, "optional": false }],
        "secrecy": "sealed",
        "trustees": { "dids": trustees, "threshold": 2 },
        "roll": { "rule": "members" },
        "registrationOpensAt": stamp(now - Duration::from_secs(3600)),
        "votingOpensAt": stamp(now + Duration::from_secs(25)),
        "votingClosesAt": stamp(now + Duration::from_secs(3600)),
        "revote": "replace",
        "board": { "visibility": "private", "auditors": [] },
        "ballotBox": box_did,
        "binding": false, "allowEarlyClose": true, "resultsBeforeClose": false,
        "textReleaseThreshold": 10,
    });
    let rules = match under {
        Under::Earlier => RuleSet::Earlier,
        Under::Floor10 { .. } => RuleSet::V0_5(CrowdRules::registered(&manifest, 10).unwrap()),
    };
    let digest = rule_set::election_digest(&rules, &manifest).unwrap();
    // Each election has its own registrar key (`pcreds`): the key it registers is this one's.
    let election =
        Election::new(&community.did, ElectionId::new(ELECTION).unwrap(), digest).unwrap();
    let mut p = json!({ "community": community.did, "manifest": manifest,
        "manifestDigest": digest_multibase(&digest),
        "parameters": { "suite": "ps-ddh-bls12381", "votingKey": reg.public_text(&election).unwrap() } });
    let task = match under {
        Under::Earlier => "election/register",
        Under::Floor10 { .. } => {
            p["crowdFloor"] = json!(10);
            "election/register/0.5"
        }
    };
    let register = signed(task, &box_did, &community, p).await;
    let (status, answer) = post(&url, &register).await;
    assert_eq!(status, 200, "{answer}");

    let sel = json!({ "community": community.did, "electionId": ELECTION });
    let status_now = |at| {
        box_state
            .ballot_boxes
            .for_task(&community.did, ELECTION)
            .unwrap()
            .lock()
            .unwrap()
            .trustees_status_at(version, Caller::Did(&community.did), &sel, at)
            .unwrap()
    };
    fn target<'a>(community: &'a str, ballot_box: &'a str, trustee: &'a str) -> TrusteeTarget<'a> {
        TrusteeTarget {
            community,
            ballot_box,
            trustee,
            context: CTX,
            community_door: None,
        }
    }

    // 1. Each round, every trustee runs `step` once; three rounds form the key.
    for (round, want) in ["dealing", "confirming", "keyed"].iter().enumerate() {
        for did in &trustees {
            cmd_step(
                &client,
                target(&community.did, &box_did, did),
                ELECTION,
                false,
            )
            .await
            .unwrap_or_else(|e| panic!("round {round}, {did}: {e}"));
        }
        assert_eq!(
            status_now(SystemTime::now())["phase"],
            *want,
            "after round {round}"
        );
    }
    // Every step is on the board as its trustee's own signed request.
    let steps = box_state
        .ballot_boxes
        .for_task(&community.did, ELECTION)
        .unwrap()
        .lock()
        .unwrap()
        .board_read_at(
            version,
            Caller::Did(&community.did),
            &json!({ "community": community.did, "electionId": ELECTION, "from": 0, "limit": 100 }),
            SystemTime::now(),
        )
        .unwrap()["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["entry"]["kind"] == "trusteeStep")
        .count();
    if under == Under::Earlier {
        assert_eq!(steps, 9);
    } else {
        // Published once an hour, so not yet (VTI-VOT-054); the parties read them in the status.
        assert_eq!(steps, 0);
        let status = status_now(SystemTime::now());
        assert_eq!(status["steps"].as_array().unwrap().len(), 9);
    }

    // 2. Once voting opens, a voter casts a sealed ballot under the key the trustees formed.
    let opens = now + Duration::from_secs(26);
    tokio::time::sleep(opens.duration_since(SystemTime::now()).unwrap_or_default()).await;
    let params = reg.params(&election);
    let voter = Voter::generate(&params, &mut rng).unwrap();
    let (req, st) = voter.ticket_request(&params, &election, &mut rng).unwrap();
    let pre = reg
        .issue_ticket(&election, &voter.id(&params).unwrap(), &req, &mut rng)
        .unwrap();
    let ticket = voter.accept_ticket(&params, &election, &pre, st).unwrap();
    let ek = wire::election_key(
        &status_now(SystemTime::now())["electionKey"],
        Threshold::new(2, 3).unwrap(),
    )
    .unwrap();
    let typed: vti_specs::voting::election::register::v0_4::Manifest =
        serde_json::from_value(manifest.clone()).unwrap();
    let ballot = json!({ "electionId": ELECTION, "manifestDigest": digest_multibase(&digest),
                         "answers": [{ "question": "chair", "choice": ["ben"] }] });
    let tag = voter.tag_for(&params, &ticket, &mut rng).unwrap();
    let form = encrypted_form(&typed, &election, &ek, &ballot, &tag, &mut rng).unwrap();
    let cast = voter
        .cast_encrypted_wire(&params, &ticket, &form, &mut rng)
        .unwrap();
    let one_time = Identity::from_seed(&[0x53; 32]).unwrap();
    let cast_doc = signed(
        "ballot/cast-encrypted",
        &box_did,
        &one_time,
        json!({ "community": community.did, "electionId": ELECTION, "cast": cast }),
    )
    .await;
    let (status, receipt) = post(&url, &cast_doc).await;
    assert_eq!(status, 200, "{receipt}");
    assert_eq!(receipt["payload"]["outcome"], "counted");

    // 3. The community closes; two trustees' `step` decrypts, and the result is out.
    let close = match under {
        Under::Earlier => "election/close",
        Under::Floor10 { .. } => "election/close/0.2",
    };
    let close = signed(close, &box_did, &community, sel.clone()).await;
    let (status, answer) = post(&url, &close).await;
    assert_eq!(status, 200, "{answer}");
    if let Under::Floor10 { tickets } = under {
        let step = async || {
            cmd_step(
                &client,
                target(&community.did, &box_did, &trustees[0]),
                ELECTION,
                false,
            )
            .await
            .expect("waiting for the count, or withheld, is no error");
            assert_eq!(status_now(SystemTime::now())["decrypted"], json!([]));
        };
        // Until the community states its ticket count nothing is decrypted.
        step().await;
        let count = signed(
            "election/ticket-count/0.1",
            &box_did,
            &community,
            json!({ "community": community.did, "electionId": ELECTION,
                    "manifestDigest": digest_multibase(&digest), "ticketsIssued": tickets }),
        )
        .await;
        let (status, answer) = post(&url, &count).await;
        assert_eq!(status, 200, "{answer}");
        if tickets < 10 {
            step().await;
            server.abort();
            return;
        }
    }
    assert_eq!(status_now(SystemTime::now())["phase"], "decrypting");
    // Until the community authorizes the decryption, a trustee's step decrypts nothing.
    cmd_step(
        &client,
        target(&community.did, &box_did, &trustees[0]),
        ELECTION,
        false,
    )
    .await
    .unwrap();
    assert_eq!(status_now(SystemTime::now())["decrypted"], json!([]));
    // The community reads the closed board, computes the targets itself and authorizes them
    // (CONVENTIONS §9.7).
    let entries: Vec<Value> = box_state
        .ballot_boxes
        .for_task(&community.did, ELECTION)
        .unwrap()
        .lock()
        .unwrap()
        .board_read_at(
            version,
            Caller::Did(&community.did),
            &json!({ "community": community.did, "electionId": ELECTION, "from": 0, "limit": 1000 }),
            SystemTime::now(),
        )
        .unwrap()["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["entry"].clone())
        .collect();
    let resolver = vti_common::auth::TrustTaskVmResolver::did_key_only();
    let resolver = &resolver;
    let proven = vti_voting::steps::ProvenRequests::prove(&entries, |r| async move {
        vti_common::auth::verify_trust_task_issuer(&r, resolver)
            .await
            .ok()
    })
    .await;
    let closing =
        vti_voting::audit::decryption(&rules, &manifest, &reg.params(&election), &entries, &proven)
            .unwrap()
            .expect("the board has closed");
    let size = closing.index as usize + 1;
    let mut board = vti_voting::board::Board::new();
    for e in &entries[..size] {
        board.append(&serde_json_canonicalizer::to_vec(e).unwrap());
    }
    let values = closing.target_values();
    let authorize = signed(
        "trustees/authorize",
        &box_did,
        &community,
        json!({ "community": community.did, "electionId": ELECTION,
                "manifestDigest": digest_multibase(&digest),
                "head": { "electionId": ELECTION, "treeSize": size,
                          "rootHash": digest_multibase(&board.root(size).unwrap()),
                          "issuedAt": closing.at },
                "closedAt": closing.at,
                "targetCount": values.len(),
                "targetsDigest": vti_voting::audit::targets_digest(&values).unwrap() }),
    )
    .await;
    let (status, answer) = post(&url, &authorize).await;
    assert_eq!(status, 200, "{answer}");
    for did in &trustees[..2] {
        cmd_step(
            &client,
            target(&community.did, &box_did, did),
            ELECTION,
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("decrypt, {did}: {e}"));
    }
    let result = box_state
        .ballot_boxes
        .for_task(&community.did, ELECTION)
        .unwrap()
        .lock()
        .unwrap()
        .result_at(
            version,
            Caller::Did(&community.did),
            &sel,
            SystemTime::now(),
        )
        .unwrap();
    assert_eq!(result["result"]["ballotsCounted"], 1);
    assert_eq!(
        result["result"]["questions"][0]["choice"],
        json!({ "ana": 0, "ben": 1 })
    );
    // The third trustee finds nothing left to do.
    cmd_step(
        &client,
        target(&community.did, &box_did, &trustees[2]),
        ELECTION,
        false,
    )
    .await
    .expect("a step after the result is out is nothing to do");

    server.abort();
}
