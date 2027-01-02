//! Community elections over the signed-document door (`vtc/elections/*`, VTI-VOT-001 – 100).
//!
//! The ballot box is the real one — `vti_voting::service::BallotBox` — behind the channel the
//! community reaches ballot boxes through, so a registration the community sends is checked by
//! the same rules a deployed voting service applies, and a board it certifies is a real board.
//! The voter is the real one too: the ticket the community issues blind is unblinded and cast
//! with `vti_voting::voter::Voter`, which is what a member's VTA runs.
//!
//! The in-process ballot box can be made unreachable, made to refuse, run on a later clock, and
//! made to serve a tampered board or result — each the failure a certification must catch.

#![cfg(feature = "voting")]

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use vtc_service::clock;

use axum::http::StatusCode;
use serde_json::{Value, json};
use vtc_service::acl::VtcRole;
use vtc_service::elections::link::{BallotBoxChannel, BoxAnswer, LinkError};
use vtc_service::elections::{TrustedBallotBox, VotingConfig};
use vtc_service::test_support::{TEST_VTC_DID, TestVtc};
use vti_rooms_dtg::test_support::Party;
use vti_voting::{
    board::Board,
    election::{Election, ElectionId},
    rules::{digest_from_multibase, digest_multibase},
    scheme::VotingParams,
    service::{BallotBox, Caller, ElectionVersion, TaskVersion},
    voter::{Ticket, Voter},
};

/// Elections under a crowd floor (`create/0.6`).
mod crowd;

use crate::common::second_party::{Gesturer, decide, parked_action, show_action, step_up_request};
use crate::common::signed::{admin, call, party_with_role, payload, post, signed_to};

// The declared codes, read from the generated bindings.
use vti_specs::vtc::elections as el;
const CREATE_ERR_ELECTION_EXISTS: &str = el::create::v0_5::error_codes::ELECTION_EXISTS.code;
const CREATE_ERR_INVALID_MANIFEST: &str = el::create::v0_5::error_codes::INVALID_MANIFEST.code;
const CREATE_ERR_COMMUNITY_MISMATCH: &str = el::create::v0_5::error_codes::COMMUNITY_MISMATCH.code;
const CREATE_ERR_BALLOT_BOX_NOT_TRUSTED: &str =
    el::create::v0_5::error_codes::BALLOT_BOX_NOT_TRUSTED.code;
const CREATE_ERR_BALLOT_BOX_REFUSED: &str = el::create::v0_5::error_codes::BALLOT_BOX_REFUSED.code;
const CLOSE_ERR_ELECTION_UNKNOWN: &str = el::close::v0_1::error_codes::ELECTION_UNKNOWN.code;
const CLOSE_ERR_NOT_OPEN: &str = el::close::v0_1::error_codes::NOT_OPEN.code;
const CLOSE_ERR_EARLY_CLOSE_NOT_ALLOWED: &str =
    el::close::v0_1::error_codes::EARLY_CLOSE_NOT_ALLOWED.code;
const CLOSE_ERR_BALLOT_BOX_UNAVAILABLE: &str =
    el::close::v0_1::error_codes::BALLOT_BOX_UNAVAILABLE.code;
const CLOSE_ERR_BALLOT_BOX_REFUSED: &str = el::close::v0_1::error_codes::BALLOT_BOX_REFUSED.code;
const CANCEL_ERR_ELECTION_UNKNOWN: &str = el::cancel::v0_1::error_codes::ELECTION_UNKNOWN.code;
const CANCEL_ERR_NOT_OPEN: &str = el::cancel::v0_1::error_codes::NOT_OPEN.code;
const CANCEL_ERR_BALLOT_BOX_UNAVAILABLE: &str =
    el::cancel::v0_1::error_codes::BALLOT_BOX_UNAVAILABLE.code;
const CANCEL_ERR_BALLOT_BOX_REFUSED: &str = el::cancel::v0_1::error_codes::BALLOT_BOX_REFUSED.code;
const SHOW_ERR_ELECTION_UNKNOWN: &str = el::show::v0_7::error_codes::ELECTION_UNKNOWN.code;
const ISSUE_ERR_ELECTION_UNKNOWN: &str =
    el::tickets::issue::v0_3::error_codes::ELECTION_UNKNOWN.code;
const ISSUE_ERR_NOT_OPEN: &str = el::tickets::issue::v0_3::error_codes::NOT_OPEN.code;
const ISSUE_ERR_MANIFEST_MISMATCH: &str =
    el::tickets::issue::v0_3::error_codes::MANIFEST_MISMATCH.code;
const ISSUE_ERR_NOT_ELIGIBLE: &str = el::tickets::issue::v0_3::error_codes::NOT_ELIGIBLE.code;
const ISSUE_ERR_ALREADY_ISSUED: &str = el::tickets::issue::v0_3::error_codes::ALREADY_ISSUED.code;
const ISSUE_ERR_REQUEST_INVALID: &str = el::tickets::issue::v0_3::error_codes::REQUEST_INVALID.code;
const CERTIFY_ERR_ALREADY_CERTIFIED: &str = el::certify::v0_1::error_codes::ALREADY_CERTIFIED.code;
const CERTIFY_ERR_AUDIT_ATTESTATION_INVALID: &str =
    el::certify::v0_1::error_codes::AUDIT_ATTESTATION_INVALID.code;
const CERTIFY_ERR_BALLOT_BOX_UNAVAILABLE: &str =
    el::certify::v0_1::error_codes::BALLOT_BOX_UNAVAILABLE.code;
const CERTIFY_ERR_BOARD_INCONSISTENT: &str =
    el::certify::v0_1::error_codes::BOARD_INCONSISTENT.code;
const CERTIFY_ERR_CAST_INVALID: &str = el::certify::v0_1::error_codes::CAST_INVALID.code;
const CERTIFY_ERR_COUNT_EXCEEDS_TICKETS: &str =
    el::certify::v0_1::error_codes::COUNT_EXCEEDS_TICKETS.code;
const CERTIFY_ERR_ELECTION_UNKNOWN: &str = el::certify::v0_1::error_codes::ELECTION_UNKNOWN.code;
const CERTIFY_ERR_NOT_TALLIED: &str = el::certify::v0_1::error_codes::NOT_TALLIED.code;
const CERTIFY_ERR_RESULT_MISMATCH: &str = el::certify::v0_1::error_codes::RESULT_MISMATCH.code;

const BOX: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
const AUDITOR: &str = "did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG";
const SPEC: &str = "https://trusttasks.org/spec/";

/// A ballot box's duplicate-id record (VTI-OPS-025 … 029), in a store of its own as the
/// voting service opens one under its data directory. Hold the directory and the store for
/// as long as the ballot box runs.
fn ballot_box_accepted_ids() -> (
    tempfile::TempDir,
    vti_common::store::Store,
    vti_common::store::KeyspaceHandle,
) {
    let dir = tempfile::tempdir().expect("a store directory");
    let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
        data_dir: dir.path().to_path_buf(),
    })
    .expect("open the ballot box's store");
    let ks = store
        .keyspace(vti_voting_service::dispatch::ACCEPTED_IDS_KEYSPACE)
        .expect("the accepted-id keyspace");
    (dir, store, ks)
}

/// The version of each `vtc/elections/*` task an election without a crowd floor is run at:
/// create at 0.5 and show at 0.7 (the voting/_shared/0.4 manifest), list at 0.6, tickets/issue
/// at 0.3, the rest at 0.1.
fn uri(task: &str) -> String {
    let version = match task {
        "create" => "0.5",
        "show" => "0.7",
        "list" => "0.6",
        "tickets/issue" => "0.3",
        _ => "0.1",
    };
    format!("{SPEC}vtc/elections/{task}/{version}")
}

/// The code a refusal carries, from the framework's error document.
fn tt_error_code(doc: &Value) -> &str {
    doc.pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// What the in-process ballot box serves wrongly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tamper {
    None,
    /// A cast entry rewritten, the head left as it was.
    RewriteEntry,
    /// A cast's ballot changed and the head recomputed over it: the board hashes, the cast does
    /// not verify.
    ForgeCast,
    /// The published totals changed.
    Result,
    /// The trustees' dealings served without their proofs — as a dealing the ballot box made in
    /// a trustee's name would have to be, since it cannot sign as one.
    UnsignedStep,
    /// A committed ballot revealed as another, the head recomputed over it.
    Reveal,
}

/// The real ballot box, in process.
struct InProcessBox {
    bb: Mutex<BallotBox>,
    up: AtomicBool,
    refuse: AtomicBool,
    /// Refuse `voting/election/register` alone.
    refuse_registration: AtomicBool,
    /// Seconds the box's clock runs ahead of the test's.
    ahead: AtomicI64,
    tamper: Mutex<Tamper>,
    /// The community's signing key, where a test runs its community as a resolvable DID: a
    /// decryption authorization is kept on the board as the community signed it (CONVENTIONS
    /// §9.7), which the in-process channel otherwise never sees.
    signer: Mutex<Option<Arc<vtc_service::credentials::LocalSigner>>>,
    /// Serve `voting/election/register` at 0.2 only, as a ballot box from before 0.3 does.
    register_0_2_only: AtomicBool,
    /// The `voting/election/register` versions the community sent, in order.
    registered_at: Mutex<Vec<String>>,
    /// Answer everything but `voting/election/register`, which is lost on its way.
    lose_registration: AtomicBool,
    /// Act on `voting/election/close` and `voting/election/cancel`, and lose the answer.
    lose_end_answer: AtomicBool,
    /// Hold every `voting/election/close` that arrives until this is notified.
    hold_close: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// How many `voting/election/close` requests arrived.
    closes: AtomicI64,
    /// Every request sent, as `<slug>/<version>`, in order.
    asked: Mutex<Vec<String>>,
    /// Every `voting/election/ticket-count` document that arrived.
    counts: Mutex<Vec<Value>>,
    /// Take the ticket count, and lose the answer.
    lose_count_answer: AtomicBool,
    /// Lose the answer to every `voting/election/show`.
    lose_show: AtomicBool,
    /// Hold every request of this task that arrives until this is notified.
    hold: Mutex<Option<(&'static str, Arc<tokio::sync::Notify>)>>,
    /// The next `voting/election/show` answers only once this is notified.
    hold_show: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// How many `voting/election/show` requests arrived.
    shows: AtomicI64,
    /// Say `electionUnknown` without the task's name before it.
    bare_unknown: AtomicBool,
}

impl InProcessBox {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            bb: Mutex::new(BallotBox::new(BOX)),
            up: AtomicBool::new(true),
            refuse: AtomicBool::new(false),
            refuse_registration: AtomicBool::new(false),
            ahead: AtomicI64::new(0),
            tamper: Mutex::new(Tamper::None),
            signer: Mutex::new(None),
            register_0_2_only: AtomicBool::new(false),
            registered_at: Mutex::new(Vec::new()),
            lose_registration: AtomicBool::new(false),
            lose_end_answer: AtomicBool::new(false),
            hold_close: Mutex::new(None),
            closes: AtomicI64::new(0),
            asked: Mutex::new(Vec::new()),
            counts: Mutex::new(Vec::new()),
            lose_count_answer: AtomicBool::new(false),
            lose_show: AtomicBool::new(false),
            hold: Mutex::new(None),
            hold_show: Mutex::new(None),
            shows: AtomicI64::new(0),
            bare_unknown: AtomicBool::new(false),
        })
    }

    fn now(&self) -> SystemTime {
        clock::add_secs(SystemTime::now(), self.ahead.load(Ordering::SeqCst))
    }

    fn set_tamper(&self, t: Tamper) {
        *self.tamper.lock().unwrap() = t;
    }

    /// A voter's cast, straight to the ballot box as a member's agent sends it.
    fn cast(&self, cast: Value, election: &str) {
        let now = self.now();
        self.bb
            .lock()
            .unwrap()
            .cast(
                &json!({ "community": TEST_VTC_DID, "electionId": election, "cast": cast }),
                now,
            )
            .expect("the ballot box admits the cast");
    }

    /// How many requests of `task` (`<slug>/<version>`) arrived.
    fn asked_for(&self, task: &str) -> usize {
        let asked = self.asked.lock().unwrap();
        asked.iter().filter(|t| *t == task).count()
    }

    /// Every entry, tampered as set, and the root over them.
    fn entries(
        &self,
        bb: &mut BallotBox,
        at: TaskVersion,
        sel: &Value,
        now: SystemTime,
    ) -> Vec<Value> {
        let mut read = sel.clone();
        read["from"] = json!(0);
        read["limit"] = json!(1000);
        let all = bb
            .board_read_at(
                at,
                Caller::Did(sel["community"].as_str().unwrap_or_default()),
                &read,
                now,
            )
            .unwrap();
        let mut entries: Vec<Value> = all["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["entry"].clone())
            .collect();
        let tamper = *self.tamper.lock().unwrap();
        if matches!(tamper, Tamper::RewriteEntry | Tamper::ForgeCast)
            && let Some(cast) = entries.iter_mut().find(|e| e["kind"] == "cast")
        {
            let choice = &mut cast["cast"]["ballot"]["answers"][0]["choice"][0];
            *choice = json!(if choice == "alice" { "bob" } else { "alice" });
        }
        if tamper == Tamper::Reveal
            && let Some(e) = entries.iter_mut().find(|e| e["kind"] == "revealedCast")
        {
            let text = e.to_string().replace("alice", "bob");
            *e = serde_json::from_str(&text).unwrap();
        }
        if tamper == Tamper::UnsignedStep {
            for e in entries.iter_mut().filter(|e| {
                e["request"]["type"]
                    .as_str()
                    .is_some_and(|t| t.contains("/trustees/deal/"))
            }) {
                e["request"].as_object_mut().unwrap().remove("proof");
            }
        }
        entries
    }
}

fn root_of(entries: &[Value]) -> String {
    let mut board = Board::new();
    for e in entries {
        board.append(&serde_json_canonicalizer::to_vec(e).unwrap());
    }
    digest_multibase(&board.root(board.len()).unwrap())
}

#[async_trait::async_trait]
impl BallotBoxChannel for InProcessBox {
    async fn exchange(
        &self,
        ballot_box: &str,
        type_uri: &str,
        payload: &Value,
    ) -> Result<BoxAnswer, LinkError> {
        assert_eq!(
            ballot_box, BOX,
            "the community sends to the manifest's ballot box"
        );
        if !self.up.load(Ordering::SeqCst) {
            return Err(LinkError::Unavailable("down".into()));
        }
        let (slug, version) = type_uri
            .strip_prefix(SPEC)
            .and_then(|t| t.rsplit_once('/'))
            .expect("a voting task");
        self.asked.lock().unwrap().push(format!("{slug}/{version}"));
        if slug == "voting/election/register" {
            self.registered_at.lock().unwrap().push(version.to_string());
            if version != "0.2" && self.register_0_2_only.load(Ordering::SeqCst) {
                return Ok(BoxAnswer::Refused {
                    code: "unsupportedVersion".into(),
                    message: "this ballot box serves voting/election/register at 0.2 only".into(),
                });
            }
            if self.lose_registration.load(Ordering::SeqCst) {
                return Err(LinkError::Unavailable("lost for the test".into()));
            }
        }
        let hold = self.hold.lock().unwrap().clone();
        if let Some((task, hold)) = hold
            && task == slug
        {
            hold.notified().await;
        }
        if slug == "voting/election/show" && self.lose_show.load(Ordering::SeqCst) {
            return Err(LinkError::Unavailable("lost for the test".into()));
        }
        if slug == "voting/election/close" {
            self.closes.fetch_add(1, Ordering::SeqCst);
            let hold = self.hold_close.lock().unwrap().clone();
            if let Some(hold) = hold {
                hold.notified().await;
            }
        }
        if self.refuse.load(Ordering::SeqCst)
            || (slug == "voting/election/register"
                && self.refuse_registration.load(Ordering::SeqCst))
        {
            return Ok(BoxAnswer::Refused {
                code: format!("{slug}:refused"),
                message: "refused for the test".into(),
            });
        }
        // The community signs as itself; the ballot box authorizes on that alone.
        let signer = payload["community"].as_str().unwrap_or_default();
        // An authorization goes on the board as the community signed it.
        let authorization = if slug == "voting/trustees/authorize" {
            let key = self
                .signer
                .lock()
                .unwrap()
                .clone()
                .expect("a test authorizing a decryption sets the community's signer");
            let mut doc = json!({
                "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                "type": type_uri,
                "issuer": signer,
                "recipient": BOX,
                "issuedAt": stamp(SystemTime::now()),
                "payload": payload,
            });
            key.sign_operational_doc(&mut doc).await.unwrap();
            Some(doc)
        } else {
            None
        };
        let now = self.now();
        let tamper = *self.tamper.lock().unwrap();
        // Each task as its own version answers it (`service::TaskVersion`).
        let at = match (slug, version) {
            ("voting/board/read", "0.3") => TaskVersion::V0_5,
            ("voting/board/read", _) => TaskVersion::Earlier,
            (_, "0.2") => TaskVersion::V0_5,
            _ => TaskVersion::Earlier,
        };
        let out =
            {
                let mut bb = self.bb.lock().unwrap();
                match slug {
                    "voting/election/register" => bb.register_at(
                        match version {
                            "0.2" => ElectionVersion::V0_2,
                            "0.3" => ElectionVersion::V0_3,
                            "0.4" => ElectionVersion::V0_4,
                            _ => ElectionVersion::V0_5,
                        },
                        signer,
                        payload,
                        now,
                    ),
                    "voting/trustees/authorize" => {
                        bb.trustees_authorize(signer, authorization.as_ref().unwrap(), now)
                    }
                    "voting/election/close" => bb.close_at(at, signer, payload, now),
                    "voting/election/show" => bb.show_at(
                        match version {
                            "0.2" => ElectionVersion::V0_2,
                            "0.3" => ElectionVersion::V0_3,
                            "0.4" => ElectionVersion::V0_4,
                            _ => ElectionVersion::V0_5,
                        },
                        Caller::Did(signer),
                        payload,
                        now,
                    ),
                    "voting/election/cancel" => bb.cancel(signer, payload, now),
                    "voting/board/head" => bb
                        .board_head_at(at, Caller::Did(signer), payload, now)
                        .map(|mut h| {
                            if matches!(tamper, Tamper::ForgeCast | Tamper::Reveal) {
                                h["head"]["rootHash"] =
                                    json!(root_of(&self.entries(&mut bb, at, payload, now)));
                            }
                            h
                        }),
                    "voting/board/read" => bb
                        .board_read_at(at, Caller::Did(signer), payload, now)
                        .map(|mut r| {
                            let entries = self.entries(&mut bb, at, payload, now);
                            for page_entry in r["entries"].as_array_mut().unwrap() {
                                let i = page_entry["index"].as_u64().unwrap() as usize;
                                page_entry["entry"] = entries[i].clone();
                            }
                            r
                        }),
                    "voting/result/show" => bb
                        .result_at(at, Caller::Did(signer), payload, now)
                        .map(|mut r| {
                            if tamper == Tamper::Result {
                                r["result"]["questions"][0]["choice"]["alice"] = json!(99);
                            }
                            r
                        }),
                    other => panic!("the community sent {other}"),
                }
            };
        if matches!(slug, "voting/election/close" | "voting/election/cancel")
            && self.lose_end_answer.load(Ordering::SeqCst)
        {
            return Err(LinkError::Unavailable("no reply".into()));
        }
        if slug == "voting/election/show" {
            self.shows.fetch_add(1, Ordering::SeqCst);
            let hold = self.hold_show.lock().unwrap().take();
            if let Some(hold) = hold {
                hold.notified().await;
            }
        }
        if self.bare_unknown.load(Ordering::SeqCst)
            && matches!(&out, Err(f) if f.local == "electionUnknown")
        {
            return Ok(BoxAnswer::Refused {
                code: "electionUnknown".into(),
                message: "bare".into(),
            });
        }
        Ok(answered(slug, type_uri, out))
    }

    async fn sign(
        &self,
        ballot_box: &str,
        type_uri: &str,
        payload: &Value,
    ) -> Result<Value, LinkError> {
        let mut doc = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": type_uri,
            "issuer": payload["community"],
            "recipient": ballot_box,
            "issuedAt": stamp(SystemTime::now()),
            "payload": payload,
        });
        let key = self.signer.lock().unwrap().clone();
        if let Some(key) = key {
            key.sign_operational_doc(&mut doc).await.unwrap();
        }
        Ok(doc)
    }

    async fn send_signed(&self, ballot_box: &str, request: &Value) -> Result<BoxAnswer, LinkError> {
        assert_eq!(ballot_box, BOX);
        if !self.up.load(Ordering::SeqCst) {
            return Err(LinkError::Unavailable("down".into()));
        }
        let type_uri = request["type"].as_str().unwrap();
        assert_eq!(
            type_uri,
            format!("{SPEC}voting/election/ticket-count/0.1"),
            "only the ticket count is signed before it is sent"
        );
        self.counts.lock().unwrap().push(request.clone());
        let now = self.now();
        let out =
            self.bb
                .lock()
                .unwrap()
                .ticket_count(request["issuer"].as_str().unwrap(), request, now);
        if self.lose_count_answer.load(Ordering::SeqCst) {
            return Err(LinkError::Unavailable("no reply".into()));
        }
        Ok(answered("voting/election/ticket-count", type_uri, out))
    }
}

/// What the ballot box answered, as the link reads it.
fn answered(
    slug: &str,
    type_uri: &str,
    out: Result<Value, vti_voting::service::Failure>,
) -> BoxAnswer {
    match out {
        Ok(p) => BoxAnswer::Success {
            document: json!({ "type": format!("{type_uri}#response"), "payload": p }),
            payload: p,
        },
        Err(f) => BoxAnswer::Refused {
            code: if f.standard {
                f.local.to_string()
            } else {
                format!("{slug}:{}", f.local)
            },
            message: f.reason,
        },
    }
}

async fn community(bx: Arc<InProcessBox>) -> TestVtc {
    TestVtc::builder()
        .with_public_url("https://vtc.example.com")
        .with_signers(true)
        .with_audit(true)
        .with_elections(
            VotingConfig {
                trusted_ballot_boxes: vec![TrustedBallotBox {
                    did: BOX.into(),
                    operator: "Independent Ballots Ltd".into(),
                    same_operator: false,
                }],
                ..Default::default()
            },
            bx,
        )
        .build()
        .await
}

/// A community whose DID is a `did:key` it signs with, so that what it signs — a decryption
/// authorization on the board — verifies anywhere, certification included.
async fn keyed_community(bx: Arc<InProcessBox>) -> (TestVtc, String) {
    let p = Party::new();
    let signer = Arc::new(vtc_service::credentials::LocalSigner::new(
        p.did.clone(),
        p.secret.clone(),
    ));
    *bx.signer.lock().unwrap() = Some(signer.clone());
    let tv = TestVtc::builder()
        .vtc_did(p.did.clone())
        .with_signers(true)
        .with_credential_signer(signer)
        .with_audit(true)
        .with_elections(
            VotingConfig {
                trusted_ballot_boxes: vec![TrustedBallotBox {
                    did: BOX.into(),
                    operator: "Independent Ballots Ltd".into(),
                    same_operator: false,
                }],
                ..Default::default()
            },
            bx,
        )
        .build()
        .await;
    (tv, p.did)
}

fn stamp(t: SystemTime) -> String {
    clock::secs(t)
}

/// A manifest whose ticket issuance is open now and voting open for an hour.
fn manifest(id: &str, binding: bool) -> Value {
    let now = SystemTime::now();
    json!({
        "electionId": id,
        "community": TEST_VTC_DID,
        "title": "Annual meeting",
        "questions": [{
            "key": "chair", "type": "choice", "text": "Who should chair?",
            "options": [{ "key": "alice" }, { "key": "bob" }],
            "minSelections": 1, "maxSelections": 1, "optional": true
        }],
        "secrecy": "open",
        "roll": { "rule": "members" },
        "registrationOpensAt": stamp(now - clock::hours(1)),
        "votingOpensAt": stamp(now - clock::minutes(1)),
        "votingClosesAt": stamp(now + clock::hours(1)),
        "revote": "replace",
        "board": { "visibility": "public", "auditors": [AUDITOR] },
        "ballotBox": BOX,
        "binding": binding,
        "allowEarlyClose": true,
        "resultsBeforeClose": false,
        "textReleaseThreshold": 10
    })
}

async fn member(tv: &TestVtc) -> Party {
    let m = party_with_role(tv, VtcRole::Member, &[]).await;
    vtc_service::members::store_member(
        &tv.state.members_ks,
        &vtc_service::members::Member::fresh(m.did.clone()),
    )
    .await
    .unwrap();
    m
}

/// Members for a roll that names one other party, so that it reaches the crowd floor.
async fn as_many_as_the_floor_needs_beside_one(tv: &TestVtc) -> Vec<Party> {
    let floor = tv.state.config.read().await.voting.crowd_floor;
    let mut others = Vec::new();
    for _ in 1..floor {
        others.push(member(tv).await);
    }
    others
}

/// As many members as the crowd floor: no version creates an election for fewer.
async fn enough_members(tv: &TestVtc) {
    let floor = tv.state.config.read().await.voting.crowd_floor;
    for _ in 0..floor {
        member(tv).await;
    }
}

async fn create(tv: &TestVtc, chair: &Party, m: Value) -> (StatusCode, Value) {
    enough_members(tv).await;
    call(tv, chair, &uri("create"), json!({ "manifest": m })).await
}

/// A voter's agent: its parameters and the election, read from `show` as a member reads them.
struct Ballot {
    params: VotingParams,
    election: Election,
    digest: String,
}

async fn read_election(tv: &TestVtc, reader: &Party, id: &str) -> Ballot {
    read_election_of(tv, reader, id, TEST_VTC_DID).await
}

/// [`read_election`], for a community whose DID is `community`.
async fn read_election_of(tv: &TestVtc, reader: &Party, id: &str, community: &str) -> Ballot {
    let (status, shown) = call(tv, reader, &uri("show"), json!({ "electionId": id })).await;
    assert_eq!(status, StatusCode::OK, "{shown}");
    ballot_of(payload(&shown), id, community)
}

/// What a voter's agent needs of an election, from what `show` answered.
fn ballot_of(shown: &Value, id: &str, community: &str) -> Ballot {
    let hvk =
        vti_vetting_pcs::scheme::dec(shown["parameters"]["votingKey"].as_str().unwrap()).unwrap();
    let digest = shown["manifestDigest"].as_str().unwrap().to_string();
    Ballot {
        params: VotingParams::new(community, hvk).unwrap(),
        election: Election::new(
            community,
            ElectionId::new(id).unwrap(),
            digest_from_multibase(&digest).unwrap(),
        )
        .unwrap(),
        digest,
    }
}

/// A ticket request, as a member's VTA builds it.
fn ask(b: &Ballot, voter: &Voter, label: &str) -> (Value, vti_voting::voter::TicketState) {
    let (request, blinding) = voter
        .ticket_request(&b.params, &b.election, &mut vti_voting::rand::rngs::OsRng)
        .unwrap();
    (
        json!({
            "electionId": b.election.id().as_str(),
            "manifestDigest": b.digest,
            "request": {
                "label": label,
                "id": vti_voting::scheme::point_text(&voter.id(&b.params).unwrap()).unwrap(),
                "request": vti_vetting_pcs::issuer::request_value(&request).unwrap(),
            }
        }),
        blinding,
    )
}

/// `party` takes its ticket through the community.
async fn take_ticket(tv: &TestVtc, party: &Party, b: &Ballot) -> (Voter, Ticket) {
    let voter = Voter::generate(&b.params, &mut vti_voting::rand::rngs::OsRng).unwrap();
    let label = format!("voter/{}", b.election.id().as_str());
    let (body, blinding) = ask(b, &voter, &label);
    let (status, issued) = call(tv, party, &uri("tickets/issue"), body).await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let pre =
        vti_vetting_pcs::scheme::dec(payload(&issued)["preCredential"].as_str().unwrap()).unwrap();
    let ticket = voter
        .accept_ticket(&b.params, &b.election, &pre, blinding)
        .expect("the pre-credential unblinds into a ticket");
    (voter, ticket)
}

fn cast_for(b: &Ballot, voter: &Voter, ticket: &Ticket, choice: &str) -> Value {
    voter
        .cast_wire(
            &b.params,
            ticket,
            &json!({
                "electionId": b.election.id().as_str(),
                "manifestDigest": b.digest,
                "answers": [{ "question": "chair", "choice": [choice] }],
            }),
            &mut vti_voting::rand::rngs::OsRng,
        )
        .unwrap()
}

#[tokio::test]
async fn an_election_is_created_registered_shown_and_a_member_takes_a_ticket_blind() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;

    // Create: checked, recorded and registered with the ballot box (VTI-VOT-005).
    let (status, doc) = create(&tv, &chair, manifest("agm", false)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["state"], "registered");

    // The identifier is the community's to use once.
    let (_, doc) = create(&tv, &chair, manifest("agm", false)).await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_ELECTION_EXISTS, "{doc}");

    // A member sees it, with the parameters and disclosure it must read before a ticket, and
    // not the count of tickets issued (show items 3 – 4).
    let alice = member(&tv).await;
    let (status, list) = call(&tv, &alice, &uri("list"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(payload(&list)["elections"][0]["electionId"], "agm");
    assert_eq!(payload(&list)["elections"][0]["ticketHeld"], false);
    let (_, shown) = call(&tv, &alice, &uri("show"), json!({ "electionId": "agm" })).await;
    let shown = payload(&shown).clone();
    assert_eq!(shown["disclosure"]["sameOperator"], false);
    assert_eq!(
        shown["disclosure"]["ballotBoxOperator"],
        "Independent Ballots Ltd"
    );
    assert_eq!(shown["disclosure"]["coercionResistance"], false);
    assert!(
        shown.get("ticketsIssued").is_none(),
        "a member is not told the count"
    );

    // The ticket, as a member's VTA asks for it, unblinds under the published key.
    let b = read_election(&tv, &alice, "agm").await;
    let voter = Voter::generate(&b.params, &mut vti_voting::rand::rngs::OsRng).unwrap();
    let (body, blinding) = ask(&b, &voter, "voter/agm");
    let issue_doc = signed_to(&alice, TEST_VTC_DID, &uri("tickets/issue"), body.clone()).await;
    let (status, issued) = post(&tv, &issue_doc).await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let pre = payload(&issued)["preCredential"]
        .as_str()
        .unwrap()
        .to_string();
    voter
        .accept_ticket(
            &b.params,
            &b.election,
            &vti_vetting_pcs::scheme::dec(&pre).unwrap(),
            blinding,
        )
        .expect("the pre-credential unblinds into a ticket");

    // A resend of the same document is answered with its first answer, signing nothing again.
    let (_, again) = post(&tv, &issue_doc).await;
    assert_eq!(payload(&again)["preCredential"], pre.as_str());
    // A new request is refused: one ticket per party per election (VTI-VOT-022).
    let (_, second) = call(&tv, &alice, &uri("tickets/issue"), body.clone()).await;
    assert_eq!(tt_error_code(&second), ISSUE_ERR_ALREADY_ISSUED, "{second}");

    let (_, list) = call(&tv, &alice, &uri("list"), json!({})).await;
    assert_eq!(payload(&list)["elections"][0]["ticketHeld"], true);
    let (_, shown) = call(&tv, &chair, &uri("show"), json!({ "electionId": "agm" })).await;
    assert_eq!(
        payload(&shown)["ticketsIssued"],
        1,
        "a manager is told the count"
    );

    // A stranger learns nothing: not the election, not that it exists.
    let stranger = Party::new();
    let (_, unseen) = call(&tv, &stranger, &uri("show"), json!({ "electionId": "agm" })).await;
    assert_eq!(
        tt_error_code(&unseen),
        SHOW_ERR_ELECTION_UNKNOWN,
        "{unseen}"
    );
    let (_, unseen) = call(&tv, &stranger, &uri("tickets/issue"), body.clone()).await;
    assert_eq!(
        tt_error_code(&unseen),
        ISSUE_ERR_ELECTION_UNKNOWN,
        "{unseen}"
    );

    // A member cannot close it (VTI-VOT-080).
    let (_, denied) = call(&tv, &alice, &uri("close"), json!({ "electionId": "agm" })).await;
    assert_eq!(tt_error_code(&denied), "permissionDenied", "{denied}");

    // Close early: the ballot box closes it, then the community records it and keeps the head.
    let (status, closed) = call(
        &tv,
        &chair,
        &uri("close"),
        json!({ "electionId": "agm", "reason": "quorum" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    let (_, shown) = call(&tv, &chair, &uri("show"), json!({ "electionId": "agm" })).await;
    assert_eq!(payload(&shown)["state"], "closed");
    assert_eq!(payload(&shown)["checkpoints"].as_array().unwrap().len(), 1);
    // And no ticket after it.
    let bob = member(&tv).await;
    let (body, _) = ask(&b, &voter, "voter/agm");
    let (_, late) = call(&tv, &bob, &uri("tickets/issue"), body).await;
    assert_eq!(tt_error_code(&late), ISSUE_ERR_NOT_OPEN, "{late}");
}

/// `vtc/elections/ballot-boxes/list/0.1`: the trusted ballot boxes, exactly the list create
/// checks against, with what members are told about each — to managers only (items 1 – 4).
#[tokio::test]
async fn the_trusted_ballot_boxes_are_listed_to_managers_only() {
    let tv = community(InProcessBox::new()).await;
    let chair = admin(&tv).await;
    let (status, listed) = call(&tv, &chair, &uri("ballot-boxes/list"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(
        payload(&listed)["ballotBoxes"],
        json!([{ "did": BOX, "operator": "Independent Ballots Ltd", "sameOperator": false }])
    );
    // What is listed is what create accepts.
    let (status, created) = create(&tv, &chair, manifest("agm", false)).await;
    assert_eq!(status, StatusCode::OK, "{created}");

    // A member is refused (item 1).
    let alice = member(&tv).await;
    let (_, denied) = call(&tv, &alice, &uri("ballot-boxes/list"), json!({})).await;
    assert_eq!(tt_error_code(&denied), "permissionDenied", "{denied}");

    // A filter is out of schema: the list is every trusted ballot box.
    let (_, malformed) = call(
        &tv,
        &chair,
        &uri("ballot-boxes/list"),
        json!({ "did": BOX }),
    )
    .await;
    assert_eq!(tt_error_code(&malformed), "malformedRequest", "{malformed}");

    // None trusted: an empty list, never nothing (item 4).
    let none = TestVtc::builder()
        .with_signers(true)
        .with_elections(VotingConfig::default(), InProcessBox::new())
        .build()
        .await;
    let chair = admin(&none).await;
    let (status, listed) = call(&none, &chair, &uri("ballot-boxes/list"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(payload(&listed)["ballotBoxes"], json!([]));
}

/// SPEC §4.4.1: a request's `#request` fragment is optional, so a document typed with it routes
/// exactly as the bare form does.
#[tokio::test]
async fn a_request_typed_with_its_fragment_is_served() {
    let tv = community(InProcessBox::new()).await;
    let chair = admin(&tv).await;
    create(&tv, &chair, manifest("agm", false)).await;
    let doc = signed_to(
        &chair,
        TEST_VTC_DID,
        &format!("{}#request", uri("show")),
        json!({ "electionId": "agm" }),
    )
    .await;
    let (status, shown) = post(&tv, &doc).await;
    assert_eq!(status, StatusCode::OK, "{shown}");
    assert_eq!(payload(&shown)["manifest"]["electionId"], "agm");
}

#[tokio::test]
async fn a_creation_is_refused_for_each_rule_it_breaks() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;

    // A sealed election names its trustees.
    let mut sealed = manifest("sealed", false);
    sealed["secrecy"] = json!("sealed");
    let (_, doc) = create(&tv, &chair, sealed).await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_INVALID_MANIFEST, "{doc}");

    let mut other = manifest("other", false);
    other["community"] = json!("did:key:z6MkAnotherCommunity");
    let (_, doc) = create(&tv, &chair, other).await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_COMMUNITY_MISMATCH, "{doc}");

    let mut untrusted = manifest("untrusted", false);
    untrusted["ballotBox"] = json!("did:key:z6MkUntrustedBox");
    let (_, doc) = create(&tv, &chair, untrusted).await;
    assert_eq!(
        tt_error_code(&doc),
        CREATE_ERR_BALLOT_BOX_NOT_TRUSTED,
        "{doc}"
    );

    let mut past = manifest("past", false);
    past["votingClosesAt"] = json!(stamp(SystemTime::now() - clock::seconds(1)));
    past["votingOpensAt"] = json!(stamp(SystemTime::now() - clock::seconds(2)));
    let (_, doc) = create(&tv, &chair, past).await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_INVALID_MANIFEST, "{doc}");
    assert!(payload(&doc)["details"]["reason"].is_string(), "{doc}");

    // The ballot box refuses: its code and message are carried, and nothing is kept.
    bx.refuse_registration.store(true, Ordering::SeqCst);
    let (_, doc) = create(&tv, &chair, manifest("refused", false)).await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_BALLOT_BOX_REFUSED, "{doc}");
    assert_eq!(
        payload(&doc)["details"]["code"],
        "voting/election/register:refused"
    );

    assert!(
        vtc_service::elections::store::all(tv.state.elections.ks())
            .await
            .unwrap()
            .is_empty(),
        "nothing was recorded for any of them"
    );
}

/// VTI-VOT-065: a `textReleaseThreshold` of 1 – 9 is created under `create/0.5` and shown under
/// `show/0.6`; the versions whose voting/_shared/0.2 schema says 10 refuse it — `create/0.3` as
/// a malformed request, `show/0.2` as `unsupportedVersion` naming 0.3.
#[tokio::test]
async fn vti_vot_065_a_threshold_below_ten_is_served_only_at_the_versions_that_admit_it() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;

    let mut low = manifest("small", false);
    low["textReleaseThreshold"] = json!(1);
    let old_create = format!("{SPEC}vtc/elections/create/0.3");
    let (_, doc) = call(&tv, &chair, &old_create, json!({ "manifest": low.clone() })).await;
    assert_eq!(tt_error_code(&doc), "malformedRequest", "{doc}");

    let (status, doc) = create(&tv, &chair, low).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["state"], "registered");
    assert_eq!(*bx.registered_at.lock().unwrap(), ["0.4"]);

    let (status, shown) = call(&tv, &chair, &uri("show"), json!({ "electionId": "small" })).await;
    assert_eq!(status, StatusCode::OK, "{shown}");
    assert_eq!(payload(&shown)["manifest"]["textReleaseThreshold"], 1);

    let old_show = format!("{SPEC}vtc/elections/show/0.2");
    let (_, shown) = call(&tv, &chair, &old_show, json!({ "electionId": "small" })).await;
    assert_eq!(tt_error_code(&shown), "unsupportedVersion", "{shown}");

    // An election of 10 or more is served at every version, created under the old one too.
    let (status, doc) = call(
        &tv,
        &chair,
        &old_create,
        json!({ "manifest": manifest("usual", false) }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (status, shown) = call(&tv, &chair, &old_show, json!({ "electionId": "usual" })).await;
    assert_eq!(status, StatusCode::OK, "{shown}");
    assert_eq!(payload(&shown)["manifest"]["textReleaseThreshold"], 10);
}

/// A ballot box from before `voting/election/register/0.3` refuses it by version: an election
/// whose threshold is 10 or more is registered there at 0.2; one below 10 cannot be, and the
/// refusal stands.
#[tokio::test]
async fn a_ballot_box_serving_register_0_2_only_takes_a_threshold_of_ten_or_more() {
    let bx = InProcessBox::new();
    bx.register_0_2_only.store(true, Ordering::SeqCst);
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;

    let (status, doc) = create(&tv, &chair, manifest("usual", false)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["state"], "registered");
    assert_eq!(*bx.registered_at.lock().unwrap(), ["0.4", "0.3", "0.2"]);

    bx.registered_at.lock().unwrap().clear();
    let mut low = manifest("small", false);
    low["textReleaseThreshold"] = json!(3);
    let (_, doc) = create(&tv, &chair, low).await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_BALLOT_BOX_REFUSED, "{doc}");
    assert_eq!(payload(&doc)["details"]["code"], "unsupportedVersion");
    assert_eq!(*bx.registered_at.lock().unwrap(), ["0.4", "0.3"]);
}

#[tokio::test]
async fn a_ticket_is_refused_for_each_rule_it_breaks() {
    let tv = community(InProcessBox::new()).await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    // A roll of listed parties, so the chair — who sees every election — is not on it.
    let others = as_many_as_the_floor_needs_beside_one(&tv).await;
    let listed: Vec<_> = std::iter::once(&alice)
        .chain(&others)
        .map(|p| &p.did)
        .collect();
    let mut m = manifest("listed", false);
    m["roll"] = json!({ "rule": "listed", "listed": listed });
    let (status, doc) = create(&tv, &chair, m).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let b = read_election(&tv, &alice, "listed").await;
    let voter = Voter::generate(&b.params, &mut vti_voting::rand::rngs::OsRng).unwrap();

    let (mut body, _) = ask(&b, &voter, "voter/listed");
    body["manifestDigest"] = json!(digest_multibase(&[9u8; 32]));
    let (_, doc) = call(&tv, &alice, &uri("tickets/issue"), body).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_MANIFEST_MISMATCH, "{doc}");

    let (body, _) = ask(&b, &voter, "voter/another");
    let (_, doc) = call(&tv, &alice, &uri("tickets/issue"), body).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_REQUEST_INVALID, "{doc}");

    // A manager sees the election, so learns that the roll does not admit them.
    let (body, _) = ask(&b, &voter, "voter/listed");
    let (_, doc) = call(&tv, &chair, &uri("tickets/issue"), body).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_NOT_ELIGIBLE, "{doc}");
}

/// VTI-VOT-022 across a restore: a ticket issued after the backup is not in it, so its holder
/// would be issued a second. A restored election that could have issued in that gap issues no
/// more; one whose registration has not opened issued nothing and is left as it was.
#[tokio::test]
async fn a_restore_closes_ticket_issuance_on_an_election_that_was_issuing() {
    use vtc_service::backup::{export_backup, import_backup};
    use vtc_service::keys::seed_store::PlaintextSecretStore;
    const PW: &str = "election-restore-password";

    let tv = community(InProcessBox::new()).await;
    tv.state.config.write().await.config_path = tv.data_dir().join("config.toml");
    let secrets = PlaintextSecretStore::new(tv.data_dir());
    let chair = admin(&tv).await;
    let (alice, bob) = (member(&tv).await, member(&tv).await);
    let (status, doc) = create(&tv, &chair, manifest("agm", false)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let mut later = manifest("later", false);
    let now = SystemTime::now();
    later["registrationOpensAt"] = json!(stamp(now + clock::days(1)));
    later["votingOpensAt"] = json!(stamp(now + clock::days(2)));
    later["votingClosesAt"] = json!(stamp(now + clock::days(3)));
    let (status, doc) = create(&tv, &chair, later.clone()).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    // By this host's clock its tickets open in a minute, and the other's voting closed one ago: by
    // the clock of the host that was backed up, both may have been issuing.
    later["electionId"] = json!("soon");
    later["registrationOpensAt"] = json!(stamp(now + clock::minutes(1)));
    let (status, doc) = create(&tv, &chair, later).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (status, doc) = create(&tv, &chair, manifest("just-closed", false)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    vtc_service::elections::store::update(tv.state.elections.ks(), "just-closed", |rec| {
        rec.voting_closes = now - clock::minutes(1);
    })
    .await
    .unwrap();

    let b = read_election(&tv, &alice, "agm").await;
    take_ticket(&tv, &alice, &b).await;
    let backup = export_backup(&tv.state, &secrets, PW, false).await.unwrap();
    // Issued after the backup: the restore forgets it.
    take_ticket(&tv, &bob, &b).await;

    let result = import_backup(&tv.state, &secrets, &backup, PW, true)
        .await
        .unwrap();
    assert_eq!(result.status, "imported");

    // Bob would otherwise get a second ticket; nobody gets one now.
    let voter = Voter::generate(&b.params, &mut vti_voting::rand::rngs::OsRng).unwrap();
    for who in [&bob, &alice] {
        let (body, _) = ask(&b, &voter, "voter/agm");
        let (_, doc) = call(&tv, who, &uri("tickets/issue"), body).await;
        assert_eq!(tt_error_code(&doc), ISSUE_ERR_NOT_OPEN, "{doc}");
    }

    let ks = tv.state.elections.ks();
    let agm = vtc_service::elections::store::get(ks, "agm")
        .await
        .unwrap()
        .unwrap();
    assert!(agm.issuance_closed_by_restore.is_some());
    let soon = vtc_service::elections::store::get(ks, "soon")
        .await
        .unwrap()
        .unwrap();
    assert!(soon.issuance_closed_by_restore.is_some());
    let later = vtc_service::elections::store::get(ks, "later")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(later.issuance_closed_by_restore, None);
    for id in ["soon", "just-closed"] {
        let rec = vtc_service::elections::store::get(ks, id).await.unwrap();
        assert!(rec.unwrap().issuance_closed_by_restore.is_some(), "{id}");
    }
}

/// `who` asks for a ticket under fresh keys, as a member's agent that lost its own would.
async fn ask_again(tv: &TestVtc, who: &Party, b: &Ballot) -> (StatusCode, Value) {
    let voter = Voter::generate(&b.params, &mut vti_voting::rand::rngs::OsRng).unwrap();
    let (body, _) = ask(b, &voter, "voter/agm");
    call(tv, who, &uri("tickets/issue"), body).await
}

/// VTI-VOT-022: an import that fails once the elections are back issues no ticket and creates no
/// election until one completes, and what says so is in the store, so a restart keeps it.
#[tokio::test]
async fn no_ticket_is_issued_from_the_start_of_an_import_until_one_completes() {
    use vtc_service::backup::{export_backup, import_backup, import_in_progress};
    use vtc_service::keys::seed_store::PlaintextSecretStore;
    const PW: &str = "election-restore-password";
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let secrets = PlaintextSecretStore::new(tv.data_dir());
    let chair = admin(&tv).await;
    let bob = member(&tv).await;
    let (status, doc) = create(&tv, &chair, manifest("agm", false)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let backup = export_backup(&tv.state, &secrets, PW, false).await.unwrap();
    let b = read_election(&tv, &bob, "agm").await;
    let (voter, ticket) = take_ticket(&tv, &bob, &b).await;
    bx.cast(cast_for(&b, &voter, &ticket, "alice"), "agm");

    // A config file that cannot be written: its folder does not exist, which nothing finds out
    // before the write.
    tv.state.config.write().await.config_path = tv.data_dir().join("missing/config.toml");
    let failed = import_backup(&tv.state, &secrets, &backup, PW, true).await;
    let said = failed.unwrap_err().to_string();
    assert!(
        said.contains("run `vtc admin import-backup <FILE>`"),
        "{said}"
    );
    assert!(import_in_progress(&tv.state.config_ks).await.unwrap());
    // Marked before what failed.
    let agm = vtc_service::elections::store::get(tv.state.elections.ks(), "agm")
        .await
        .unwrap()
        .unwrap();
    assert!(agm.issuance_closed_by_restore.is_some());
    let (status, doc) = ask_again(&tv, &bob, &b).await;
    assert_ne!(status, StatusCode::OK);
    assert!(doc.to_string().contains("vtc admin import-backup"), "{doc}");
    let (status, _) = create(&tv, &chair, manifest("another", false)).await;
    assert_ne!(status, StatusCode::OK);

    // The cause fixed, the same import completes on the running service.
    tv.state.config.write().await.config_path = tv.data_dir().join("config.toml");
    import_backup(&tv.state, &secrets, &backup, PW, true)
        .await
        .unwrap();
    assert!(!import_in_progress(&tv.state.config_ks).await.unwrap());
    let (_, doc) = ask_again(&tv, &bob, &b).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_NOT_OPEN, "{doc}");
    let (status, doc) = create(&tv, &chair, manifest("another", false)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");

    // One member, one vote.
    let counted = bx
        .bb
        .lock()
        .unwrap()
        .result(
            Caller::Did(TEST_VTC_DID),
            &json!({ "community": TEST_VTC_DID, "electionId": "agm" }),
            SystemTime::now() + clock::hours(2),
        )
        .unwrap();
    assert_eq!(
        counted["result"]["questions"][0]["choice"]["alice"], 1,
        "{counted}"
    );
}

/// VTI-VOT-022: an election created after the backup, created again once it is restored, is taken
/// back without a second ticket, and a manager can cancel it.
#[tokio::test]
async fn an_election_its_ballot_box_already_holds_is_taken_back_without_tickets() {
    use vtc_service::backup::{export_backup, import_backup};
    use vtc_service::elections::store;
    use vtc_service::keys::seed_store::PlaintextSecretStore;
    const PW: &str = "election-restore-password";
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    tv.state.config.write().await.config_path = tv.data_dir().join("config.toml");
    let secrets = PlaintextSecretStore::new(tv.data_dir());
    let chair = admin(&tv).await;
    let bob = member(&tv).await;
    let backup = export_backup(&tv.state, &secrets, PW, false).await.unwrap();
    let m = manifest("agm", false);
    let mut later = manifest("later", false);
    let now = SystemTime::now();
    later["registrationOpensAt"] = json!(stamp(now + clock::days(1)));
    later["votingOpensAt"] = json!(stamp(now + clock::days(2)));
    later["votingClosesAt"] = json!(stamp(now + clock::days(3)));
    for m in [&m, &later] {
        let (status, doc) = create(&tv, &chair, m.clone()).await;
        assert_eq!(status, StatusCode::OK, "{doc}");
        assert!(payload(&doc).get("ext").is_none(), "{doc}");
    }
    let b = read_election(&tv, &bob, "agm").await;
    take_ticket(&tv, &bob, &b).await;
    import_backup(&tv.state, &secrets, &backup, PW, true)
        .await
        .unwrap();

    // A ballot box that cannot be asked, and another election under the identifier: refused, and
    // nothing is recorded.
    let ks = tv.state.elections.ks();
    bx.up.store(false, Ordering::SeqCst);
    let (status, doc) = create(&tv, &chair, m.clone()).await;
    assert_ne!(status, StatusCode::OK);
    assert!(doc.to_string().contains("nothing was created"), "{doc}");
    bx.up.store(true, Ordering::SeqCst);
    let mut other = m.clone();
    other["title"] = json!("Something else");
    let (_, doc) = create(&tv, &chair, other).await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_BALLOT_BOX_REFUSED, "{doc}");
    assert!(store::get(ks, "agm").await.unwrap().is_none());

    let (status, doc) = create(&tv, &chair, m).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(
        payload(&doc)["ext"]["org.openvtc.elections"]["alreadyAtBallotBox"],
        true
    );
    let (_, doc) = ask_again(&tv, &bob, &b).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_NOT_OPEN, "{doc}");
    let cancel = json!({ "electionId": "agm", "reason": "restored" });
    let (status, doc) = call(&tv, &chair, &uri("cancel"), cancel).await;
    assert_eq!(status, StatusCode::OK, "{doc}");

    // Nothing was issued for the one whose tickets had not opened, so it runs.
    let (status, doc) = create(&tv, &chair, later).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let later = store::get(ks, "later").await.unwrap().unwrap();
    assert!(later.issuance_closed_by_restore.is_none());
}

#[tokio::test]
async fn close_and_cancel_are_refused_for_each_rule_they_break() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    let close = |id: &str| json!({ "electionId": id, "reason": "test" });

    let (_, doc) = call(&tv, &chair, &uri("close"), close("nope")).await;
    assert_eq!(tt_error_code(&doc), CLOSE_ERR_ELECTION_UNKNOWN, "{doc}");
    let (_, doc) = call(&tv, &chair, &uri("cancel"), close("nope")).await;
    assert_eq!(tt_error_code(&doc), CANCEL_ERR_ELECTION_UNKNOWN, "{doc}");

    let mut fixed = manifest("fixed", false);
    fixed["allowEarlyClose"] = json!(false);
    create(&tv, &chair, fixed).await;
    let (_, doc) = call(&tv, &chair, &uri("close"), close("fixed")).await;
    assert_eq!(
        tt_error_code(&doc),
        CLOSE_ERR_EARLY_CLOSE_NOT_ALLOWED,
        "{doc}"
    );

    // Not yet voting.
    let mut later = manifest("later", false);
    later["votingOpensAt"] = json!(stamp(SystemTime::now() + clock::minutes(30)));
    create(&tv, &chair, later).await;
    let (_, doc) = call(&tv, &chair, &uri("close"), close("later")).await;
    assert_eq!(tt_error_code(&doc), CLOSE_ERR_NOT_OPEN, "{doc}");

    create(&tv, &chair, manifest("agm", false)).await;
    bx.up.store(false, Ordering::SeqCst);
    let (_, doc) = call(&tv, &chair, &uri("close"), close("agm")).await;
    assert_eq!(
        tt_error_code(&doc),
        CLOSE_ERR_BALLOT_BOX_UNAVAILABLE,
        "{doc}"
    );
    let (_, doc) = call(&tv, &chair, &uri("cancel"), close("agm")).await;
    assert_eq!(
        tt_error_code(&doc),
        CANCEL_ERR_BALLOT_BOX_UNAVAILABLE,
        "{doc}"
    );
    bx.up.store(true, Ordering::SeqCst);
    bx.refuse.store(true, Ordering::SeqCst);
    let (_, doc) = call(&tv, &chair, &uri("close"), close("agm")).await;
    assert_eq!(tt_error_code(&doc), CLOSE_ERR_BALLOT_BOX_REFUSED, "{doc}");
    let (_, doc) = call(&tv, &chair, &uri("cancel"), close("agm")).await;
    assert_eq!(tt_error_code(&doc), CANCEL_ERR_BALLOT_BOX_REFUSED, "{doc}");
    bx.refuse.store(false, Ordering::SeqCst);

    // Cancelled once; a second is refused.
    let (status, doc) = call(&tv, &chair, &uri("cancel"), close("agm")).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (_, doc) = call(&tv, &chair, &uri("cancel"), close("agm")).await;
    assert_eq!(tt_error_code(&doc), CANCEL_ERR_NOT_OPEN, "{doc}");
}

/// A community with one election open for voting, its chair and a member, and that member's view
/// of the election.
async fn voting_open(bx: &Arc<InProcessBox>) -> (TestVtc, Party, Party, Ballot) {
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    let (status, doc) = create(&tv, &chair, manifest("agm", false)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let bob = member(&tv).await;
    let b = read_election(&tv, &bob, "agm").await;
    (tv, chair, bob, b)
}

async fn close_agm(tv: &TestVtc, chair: &Party) -> (StatusCode, Value) {
    call(tv, chair, &uri("close"), json!({ "electionId": "agm" })).await
}

/// `party` asks for a ticket and is told the election is not open.
async fn refused_a_ticket(tv: &TestVtc, party: &Party, b: &Ballot) {
    let voter = Voter::generate(&b.params, &mut vti_voting::rand::rngs::OsRng).unwrap();
    let (body, _) = ask(b, &voter, "voter/agm");
    let (_, doc) = call(tv, party, &uri("tickets/issue"), body).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_NOT_OPEN, "{doc}");
}

/// VTI-VOT-024, close item 4: the ballot box closed and its answer was lost. Nobody is given a
/// ticket they could never use, whether or not the box can be reached; the state is on the
/// record, so the sweeper finds the close out by itself, a restart later or not.
#[tokio::test]
async fn a_close_whose_answer_was_lost_is_found_out_by_the_sweeper() {
    let bx = InProcessBox::new();
    let (tv, chair, bob, b) = voting_open(&bx).await;
    bx.lose_end_answer.store(true, Ordering::SeqCst);
    let (_, doc) = close_agm(&tv, &chair).await;
    assert_eq!(
        tt_error_code(&doc),
        CLOSE_ERR_BALLOT_BOX_UNAVAILABLE,
        "{doc}"
    );
    refused_a_ticket(&tv, &bob, &b).await;

    // Unreachable: nothing is concluded, however long it lasts.
    bx.up.store(false, Ordering::SeqCst);
    let now = SystemTime::now();
    sweep(&tv, now + clock::minutes(5)).await;
    sweep(&tv, now + clock::minutes(40)).await;
    refused_a_ticket(&tv, &bob, &b).await;
    assert!(record(&tv, "agm").await.close_in_flight);

    // Reachable again: the close is recorded, with the final head, and not sent a second time.
    bx.up.store(true, Ordering::SeqCst);
    sweep(&tv, now + clock::minutes(41)).await;
    let rec = record(&tv, "agm").await;
    assert_eq!(
        rec.standing,
        vtc_service::elections::store::Standing::Closed
    );
    assert!(!rec.close_in_flight && rec.final_checkpoint);
    assert_eq!(bx.closes.load(Ordering::SeqCst), 1);
    refused_a_ticket(&tv, &bob, &b).await;
}

/// The administrator asks again after a lost answer: the ballot box refuses the repeat
/// `notOpen`, and the community reads that it had closed and answers as the first would have.
#[tokio::test]
async fn a_repeated_close_after_a_lost_answer_records_the_close() {
    let bx = InProcessBox::new();
    let (tv, chair, _, _) = voting_open(&bx).await;
    bx.lose_end_answer.store(true, Ordering::SeqCst);
    close_agm(&tv, &chair).await;
    bx.lose_end_answer.store(false, Ordering::SeqCst);
    let (status, doc) = close_agm(&tv, &chair).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let rec = record(&tv, "agm").await;
    assert_eq!(
        rec.standing,
        vtc_service::elections::store::Standing::Closed
    );
    assert!(rec.final_checkpoint);
}

/// The close never reached the ballot box. Issuing resumes, but only once the box says voting is
/// open and the close sent to it is too old for it to accept any more.
#[tokio::test]
async fn issuing_resumes_once_an_unanswered_close_can_no_longer_take_effect() {
    let bx = InProcessBox::new();
    let (tv, chair, bob, b) = voting_open(&bx).await;
    bx.up.store(false, Ordering::SeqCst);
    close_agm(&tv, &chair).await;
    bx.up.store(true, Ordering::SeqCst);
    let now = SystemTime::now();
    sweep(&tv, now + clock::minutes(5)).await;
    refused_a_ticket(&tv, &bob, &b).await;
    sweep(&tv, now + clock::minutes(15)).await;
    assert!(!record(&tv, "agm").await.close_in_flight);
    take_ticket(&tv, &bob, &b).await;
}

/// The community cancelled after a close that was never answered, and lost that answer too: what
/// the sweeper finds is the cancellation, never a close.
#[tokio::test]
async fn a_cancellation_found_while_a_close_is_unanswered_is_recorded_as_one() {
    let bx = InProcessBox::new();
    let (tv, chair, bob, b) = voting_open(&bx).await;
    bx.up.store(false, Ordering::SeqCst);
    close_agm(&tv, &chair).await;
    bx.up.store(true, Ordering::SeqCst);
    bx.lose_end_answer.store(true, Ordering::SeqCst);
    let body = json!({ "electionId": "agm", "reason": "test" });
    let (_, doc) = call(&tv, &chair, &uri("cancel"), body).await;
    assert_eq!(
        tt_error_code(&doc),
        CANCEL_ERR_BALLOT_BOX_UNAVAILABLE,
        "{doc}"
    );
    sweep(&tv, SystemTime::now() + clock::minutes(5)).await;
    assert_eq!(
        record(&tv, "agm").await.standing,
        vtc_service::elections::store::Standing::Cancelled
    );
    refused_a_ticket(&tv, &bob, &b).await;
}

/// The ballot box refused the close and says voting is open: issuing resumes at once. While it
/// cannot be asked, it does not.
#[tokio::test]
async fn a_refused_close_resumes_issuing_only_when_voting_is_known_open() {
    let bx = InProcessBox::new();
    let (tv, chair, bob, b) = voting_open(&bx).await;
    // Refuses everything, the read of its state too.
    bx.refuse.store(true, Ordering::SeqCst);
    let (_, doc) = close_agm(&tv, &chair).await;
    assert_eq!(tt_error_code(&doc), CLOSE_ERR_BALLOT_BOX_REFUSED, "{doc}");
    refused_a_ticket(&tv, &bob, &b).await;
    bx.refuse.store(false, Ordering::SeqCst);
    sweep(&tv, SystemTime::now() + clock::minutes(15)).await;
    take_ticket(&tv, &bob, &b).await;
}

/// A close to a box this community no longer trusts is never sent, so it stops nothing.
#[tokio::test]
async fn a_close_that_was_never_sent_does_not_stop_issuing() {
    let bx = InProcessBox::new();
    let (tv, chair, bob, b) = voting_open(&bx).await;
    tv.state.config.write().await.voting = VotingConfig::default();
    let (_, doc) = close_agm(&tv, &chair).await;
    assert_eq!(
        tt_error_code(&doc),
        CLOSE_ERR_BALLOT_BOX_UNAVAILABLE,
        "{doc}"
    );
    assert_eq!(bx.closes.load(Ordering::SeqCst), 0);
    take_ticket(&tv, &bob, &b).await;
}

/// Close item 4: a close waits for a ticket being issued, so none is recorded once it is sent;
/// and it does not hold issuing up while the ballot box answers — a request is refused at once.
#[tokio::test]
async fn no_ticket_is_issued_during_a_close_and_none_waits_for_the_ballot_box() {
    let bx = InProcessBox::new();
    let (tv, chair, bob, b) = voting_open(&bx).await;
    let hold = Arc::new(tokio::sync::Notify::new());
    *bx.hold_close.lock().unwrap() = Some(hold.clone());
    // The critical section a ticket is issued in, taken as a rotation takes it.
    let issuing = tv
        .state
        .elections
        .carry_tickets("did:key:zNobody", "did:key:zNobodyElse")
        .await
        .unwrap();
    let short = std::time::Duration::from_millis(300);
    let closing = close_agm(&tv, &chair);
    tokio::pin!(closing);
    assert!(tokio::time::timeout(short, &mut closing).await.is_err());
    assert_eq!(
        bx.closes.load(Ordering::SeqCst),
        0,
        "sent while a ticket was being issued"
    );
    drop(issuing);
    for _ in 0..40 {
        assert!(tokio::time::timeout(short, &mut closing).await.is_err());
        if bx.closes.load(Ordering::SeqCst) == 1 {
            break;
        }
    }
    assert_eq!(bx.closes.load(Ordering::SeqCst), 1);
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        refused_a_ticket(&tv, &bob, &b),
    )
    .await
    .expect("answered while the ballot box is still closing");
    hold.notify_one();
    let (status, doc) = closing.await;
    assert_eq!(status, StatusCode::OK, "{doc}");
}

/// The count of tickets issued comes from the tickets: one whose count never reached the
/// election's record is counted, and one a rotation copied to a new DID is counted once — for
/// the manager who reads it and for certification (VTI-VOT-072).
#[tokio::test]
async fn vti_vot_072_every_ticket_issued_is_counted_once() {
    let bx = InProcessBox::new();
    let (tv, chair, bob, b) = voting_open(&bx).await;
    let (voter, ticket) = take_ticket(&tv, &bob, &b).await;
    bx.cast(cast_for(&b, &voter, &ticket, "alice"), "agm");
    // As a failure between the ticket's write and the count's leaves it.
    backdate(&tv, "agm", |r| r.tickets_issued = 0).await;
    let count = async || {
        payload(
            &call(&tv, &chair, &uri("show"), json!({ "electionId": "agm" }))
                .await
                .1,
        )["ticketsIssued"]
            .clone()
    };
    assert_eq!(count().await, 1);
    drop(
        tv.state
            .elections
            .carry_tickets(&bob.did, "did:key:zBobsNewDid")
            .await
            .unwrap(),
    );
    assert_eq!(count().await, 1);

    bx.ahead.store(2 * 3600, Ordering::SeqCst);
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("certify"),
        json!({ "electionId": "agm", "auditAttestations": [] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
}

#[tokio::test]
async fn a_binding_election_is_not_created_on_the_requesters_word_alone() {
    let tv = community(InProcessBox::new()).await;
    let chair = admin(&tv).await;
    let (_, doc) = create(&tv, &chair, manifest("board", true)).await;
    // The requester's bound gesture comes first, and then another holder's consent
    // (VTI-VOT-081): either way, nothing is recorded or registered yet.
    assert_ne!(doc["type"], format!("{}#response", uri("create")), "{doc}");
    assert!(
        vtc_service::elections::store::get(tv.state.elections.ks(), "board")
            .await
            .unwrap()
            .is_none()
    );
}

// ─── an approved election whose ballot box does not answer ───────────────

/// A binding election of `chair`, parked for another administrator's consent: its action's id.
async fn parked_election(tv: &TestVtc, chair: &Party, id: &str) -> String {
    enough_members(tv).await;
    let mut gesturer = Gesturer::new();
    gesturer.enrol(tv, &chair.did).await;
    let doc = signed_to(
        chair,
        TEST_VTC_DID,
        &uri("create"),
        json!({ "manifest": manifest(id, true) }),
    )
    .await;
    let (_, reply) = post(tv, &doc).await;
    assert!(step_up_request(&reply).is_some(), "{reply}");
    gesturer.gesture(tv, chair, &reply).await;
    let (_, reply) = post(tv, &doc).await;
    parked_action(&reply).unwrap_or_else(|| panic!("parked: {reply}"))
}

async fn shown_action(tv: &TestVtc, who: &Party, id: &str) -> Value {
    let (status, reply) = show_action(tv, who, id).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    payload(&reply)["action"].clone()
}

/// Change the stored action `id` as `change` does.
async fn change_action(tv: &TestVtc, id: &str, change: impl FnOnce(&mut Value)) {
    let key = format!("action:{id}");
    let ks = &tv.state.admin_actions_ks;
    let mut rec: Value = ks.get(key.clone()).await.unwrap().expect("the action");
    change(&mut rec);
    ks.insert(key, &rec).await.unwrap();
}

/// One pass of the action sweeper, with the next attempt of `id` due.
async fn next_attempt(tv: &TestVtc, id: &str) {
    change_action(tv, id, |rec| rec["ballotBoxWait"]["nextAt"] = json!(0)).await;
    vtc_service::admin_actions::sweep_once(&tv.state)
        .await
        .unwrap();
}

async fn is_created(tv: &TestVtc, id: &str) -> bool {
    vtc_service::elections::store::get(tv.state.elections.ks(), id)
        .await
        .unwrap()
        .is_some()
}

#[tokio::test]
async fn an_approved_election_waits_for_its_ballot_box_and_is_then_created_once() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let (chair, approver, other) = (admin(&tv).await, admin(&tv).await, admin(&tv).await);
    let id = parked_election(&tv, &chair, "waits").await;

    bx.up.store(false, Ordering::SeqCst);
    let (status, ack) = decide(&tv, &approver, &id, "approve").await;
    assert_eq!(status, StatusCode::OK, "{ack}");
    let ack = payload(&ack);
    assert_eq!(ack["status"], "granted", "{ack}");
    assert_eq!(
        ack["ext"]["org.openvtc"]["actionStatus"], "waiting",
        "{ack}"
    );

    // Open, with its approval and nobody left to ask.
    let shown = shown_action(&tv, &other, &id).await;
    assert_eq!(shown["status"], "open", "{shown}");
    assert_eq!(shown["approvals"].as_array().unwrap().len(), 1);
    assert_eq!(shown["approversRemaining"], 0);
    assert!(shown.get("challenge").is_none(), "{shown}");
    let waiting = &shown["ext"]["org.openvtc"]["waitingOn"];
    assert_eq!(waiting["reason"], "ballotBoxUnanswered", "{shown}");
    assert_eq!(waiting["attempts"], 1);
    assert!(!is_created(&tv, "waits").await);

    // Not asked before its time; asked when due, and it waits longer.
    bx.up.store(true, Ordering::SeqCst);
    vtc_service::admin_actions::sweep_once(&tv.state)
        .await
        .unwrap();
    assert!(!is_created(&tv, "waits").await);
    bx.up.store(false, Ordering::SeqCst);
    next_attempt(&tv, &id).await;
    let shown = shown_action(&tv, &chair, &id).await;
    assert_eq!(shown["ext"]["org.openvtc"]["waitingOn"]["attempts"], 2);

    // An attempt cut off by a restart waits again rather than closing the action.
    change_action(&tv, &id, |rec| {
        rec["status"] = json!("executing");
        rec["executionId"] = json!("exe-of-a-process-that-ended");
    })
    .await;
    let shown = shown_action(&tv, &chair, &id).await;
    assert_eq!(shown["status"], "open", "{shown}");
    assert_eq!(shown["ext"]["org.openvtc"]["waitingOn"]["attempts"], 3);

    bx.up.store(true, Ordering::SeqCst);
    next_attempt(&tv, &id).await;
    let shown = shown_action(&tv, &chair, &id).await;
    assert_eq!(shown["status"], "completed", "{shown}");
    assert_eq!(record(&tv, "waits").await.action_id.as_deref(), Some(&*id));
    let registered = bx.registered_at.lock().unwrap().len();
    vtc_service::admin_actions::sweep_once(&tv.state)
        .await
        .unwrap();
    assert_eq!(bx.registered_at.lock().unwrap().len(), registered);
}

#[tokio::test]
async fn every_election_waiting_for_an_answer_is_tried_in_one_pass() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let (chair, approver) = (admin(&tv).await, admin(&tv).await);
    let elections = ["one", "two", "three", "four", "five"];
    bx.up.store(false, Ordering::SeqCst);
    for election in elections {
        let id = parked_election(&tv, &chair, election).await;
        decide(&tv, &approver, &id, "approve").await;
        change_action(&tv, &id, |rec| rec["ballotBoxWait"]["nextAt"] = json!(0)).await;
    }
    bx.up.store(true, Ordering::SeqCst);
    vtc_service::admin_actions::sweep_once(&tv.state)
        .await
        .unwrap();
    for election in elections {
        assert!(is_created(&tv, election).await, "{election}");
    }
}

#[tokio::test]
async fn a_waiting_election_needs_its_approvals_to_count_at_each_attempt() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let (chair, approver, other) = (admin(&tv).await, admin(&tv).await, admin(&tv).await);
    let id = parked_election(&tv, &chair, "recount").await;
    bx.up.store(false, Ordering::SeqCst);
    decide(&tv, &approver, &id, "approve").await;

    vtc_service::acl::delete_acl_entry(&tv.state.acl_ks, &approver.did)
        .await
        .unwrap();
    bx.up.store(true, Ordering::SeqCst);
    next_attempt(&tv, &id).await;
    assert!(!is_created(&tv, "recount").await);
    let shown = shown_action(&tv, &other, &id).await;
    assert_eq!(shown["status"], "open", "{shown}");
    assert_eq!(shown["approversRemaining"], 1);
    assert!(
        shown["ext"]["org.openvtc"].get("waitingOn").is_none(),
        "it waits for an approver again: {shown}"
    );

    let (_, ack) = decide(&tv, &other, &id, "approve").await;
    assert_eq!(
        payload(&ack)["ext"]["org.openvtc"]["actionStatus"],
        "completed",
        "{ack}"
    );
    assert!(is_created(&tv, "recount").await);
}

/// A restore refuses the creation, whether the approval comes during it or an attempt does: the
/// action keeps its approval, and the election is created once a restore has completed.
#[tokio::test]
async fn an_election_approved_during_a_restore_is_created_after_it() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let (chair, approver) = (admin(&tv).await, admin(&tv).await);
    let id = parked_election(&tv, &chair, "restored").await;

    let restore = tv.state.elections.restore().await;
    let (_, ack) = decide(&tv, &approver, &id, "approve").await;
    let ack = payload(&ack);
    assert_eq!(
        ack["ext"]["org.openvtc"]["actionStatus"], "waiting",
        "{ack}"
    );
    // One that did not complete leaves it waiting.
    drop(restore);
    next_attempt(&tv, &id).await;
    let shown = shown_action(&tv, &chair, &id).await;
    assert_eq!(shown["status"], "open", "{shown}");
    assert_eq!(shown["approvals"].as_array().unwrap().len(), 1);
    assert!(!is_created(&tv, "restored").await);

    tv.state.elections.restore().await.completed();
    next_attempt(&tv, &id).await;
    assert_eq!(shown_action(&tv, &chair, &id).await["status"], "completed");
    assert!(is_created(&tv, "restored").await);
}

#[tokio::test]
async fn any_other_refusal_ends_a_waiting_election() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let (chair, approver) = (admin(&tv).await, admin(&tv).await);
    for (election, checked_again) in [("refused", false), ("untrusted", true)] {
        let id = parked_election(&tv, &chair, election).await;
        bx.up.store(false, Ordering::SeqCst);
        decide(&tv, &approver, &id, "approve").await;
        assert_eq!(shown_action(&tv, &chair, &id).await["status"], "open");

        bx.up.store(true, Ordering::SeqCst);
        if checked_again {
            // What the creation is checked against has changed since the approval.
            tv.state
                .config
                .write()
                .await
                .voting
                .trusted_ballot_boxes
                .clear();
        } else {
            bx.refuse.store(true, Ordering::SeqCst);
        }
        next_attempt(&tv, &id).await;
        bx.refuse.store(false, Ordering::SeqCst);
        assert_eq!(shown_action(&tv, &chair, &id).await["status"], "failed");
        assert!(!is_created(&tv, election).await);
    }
}

#[tokio::test]
async fn a_waiting_election_can_be_cancelled_and_expires() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let (chair, approver) = (admin(&tv).await, admin(&tv).await);
    for (election, closes_as) in [("cancelled", "cancelled"), ("expired", "expired")] {
        bx.up.store(true, Ordering::SeqCst);
        let id = parked_election(&tv, &chair, election).await;
        bx.up.store(false, Ordering::SeqCst);
        decide(&tv, &approver, &id, "approve").await;
        if closes_as == "expired" {
            change_action(&tv, &id, |rec| rec["expiresAt"] = json!(1)).await;
        } else {
            let (status, reply) =
                call(&tv, &chair, ACTIONS_CANCEL, json!({ "actionId": id })).await;
            assert_eq!(status, StatusCode::OK, "{reply}");
        }
        bx.up.store(true, Ordering::SeqCst);
        next_attempt(&tv, &id).await;
        assert_eq!(shown_action(&tv, &chair, &id).await["status"], closes_as);
        assert!(!is_created(&tv, election).await);
    }
}

#[tokio::test]
async fn an_unanswered_registration_is_delivered_again_until_the_ballot_box_answers() {
    let bx = InProcessBox::new();
    bx.lose_registration.store(true, Ordering::SeqCst);
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    let (status, doc) = create(&tv, &chair, manifest("later", false)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["state"], "pendingRegistration");

    // No ticket before registration (VTI-VOT-024), and a member does not see it yet.
    let alice = member(&tv).await;
    let (_, list) = call(&tv, &alice, &uri("list"), json!({})).await;
    assert_eq!(payload(&list)["elections"].as_array().unwrap().len(), 0);

    // The sweeper is the one retry owner; once the ballot box answers, it is registered.
    bx.lose_registration.store(false, Ordering::SeqCst);
    vtc_service::elections::sweeper::pass(&tv.state, SystemTime::now() + clock::hours(2))
        .await
        .unwrap();
    let (_, shown) = call(&tv, &chair, &uri("show"), json!({ "electionId": "later" })).await;
    assert_eq!(payload(&shown)["state"], "voting", "{shown}");
}

// ─── the ballot box's health ─────────────────────────────────────────────

const ACTIONS_LIST: &str = "https://trusttasks.org/spec/vtc/admin/actions/list/0.3";
const ACTIONS_CANCEL: &str = "https://trusttasks.org/spec/vtc/admin/actions/cancel/0.3";
const KIND_BALLOT_BOX_REVIEW: &str = "elections.ballotBox.review";

/// The ballot-box reviews in `view` of `who`'s action list.
async fn box_items(tv: &TestVtc, who: &Party, view: &str) -> Vec<Value> {
    let (_, r) = call(tv, who, ACTIONS_LIST, json!({ "view": view })).await;
    r["payload"]["actions"]
        .as_array()
        .unwrap_or_else(|| panic!("{r}"))
        .iter()
        .filter(|a| a["kind"] == KIND_BALLOT_BOX_REVIEW)
        .cloned()
        .collect()
}

async fn record(tv: &TestVtc, id: &str) -> vtc_service::elections::store::ElectionRecord {
    vtc_service::elections::store::get(tv.state.elections.ks(), id)
        .await
        .unwrap()
        .expect("the election's record")
}

/// Rewrite the record, as time passing would: the action list reads the wall clock.
async fn backdate(
    tv: &TestVtc,
    id: &str,
    change: impl FnOnce(&mut vtc_service::elections::store::ElectionRecord),
) {
    vtc_service::elections::store::update(tv.state.elections.ks(), id, change)
        .await
        .unwrap()
        .expect("the election's record");
}

/// The ballot box loses every election it held, as one whose journal was lost does.
fn lose_journal(bx: &InProcessBox) -> BallotBox {
    std::mem::replace(&mut *bx.bb.lock().unwrap(), BallotBox::new(BOX))
}

async fn sweep(tv: &TestVtc, at: SystemTime) {
    vtc_service::elections::sweeper::pass(&tv.state, at)
        .await
        .unwrap();
    vtc_service::admin_actions::sweep_once(&tv.state)
        .await
        .unwrap();
}

async fn action_id(item: &Value) -> String {
    item["actionId"].as_str().expect("an action id").to_string()
}

#[tokio::test]
async fn a_ballot_box_that_lost_an_election_before_voting_opens_is_sent_it_again() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    let now = SystemTime::now();
    let mut m = manifest("later-vote", false);
    m["votingOpensAt"] = json!(stamp(now + clock::hours(2)));
    m["votingClosesAt"] = json!(stamp(now + clock::hours(3)));
    let (status, doc) = create(&tv, &chair, m).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(
        record(&tv, "later-vote").await.standing,
        vtc_service::elections::store::Standing::Registered
    );

    // No head is read before voting opens: a probe finds the loss, and since nothing can have
    // been cast or kept, the registration is delivered again.
    lose_journal(&bx);
    sweep(&tv, now).await;
    assert_eq!(
        record(&tv, "later-vote").await.standing,
        vtc_service::elections::store::Standing::PendingRegistration
    );
    sweep(&tv, now).await;
    let rec = record(&tv, "later-vote").await;
    assert_eq!(
        rec.standing,
        vtc_service::elections::store::Standing::Registered
    );
    assert!(rec.box_contact.unwrap().unknown_since.is_none());
    bx.bb
        .lock()
        .unwrap()
        .board_head(
            Caller::Did(TEST_VTC_DID),
            &json!({ "community": TEST_VTC_DID, "electionId": "later-vote" }),
            SystemTime::now(),
        )
        .expect("the ballot box holds the election again");
    assert!(box_items(&tv, &chair, "waitingForMe").await.is_empty());
}

#[tokio::test]
async fn vti_vot_051_a_lost_election_with_a_head_kept_is_left_to_an_administrator() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    let (status, doc) = create(&tv, &chair, manifest("kept-head", false)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let now = SystemTime::now();
    sweep(&tv, now).await;
    assert_eq!(record(&tv, "kept-head").await.checkpoints.len(), 1);

    // A head was kept: a new board would not be the board voters cast on, so the community
    // does not register it again — an administrator is asked.
    let held = lose_journal(&bx);
    sweep(&tv, now + clock::hours(7)).await;
    let rec = record(&tv, "kept-head").await;
    assert_eq!(
        rec.standing,
        vtc_service::elections::store::Standing::Registered
    );
    assert!(rec.box_contact.unwrap().unknown_since.is_some());
    let items = box_items(&tv, &chair, "waitingForMe").await;
    assert_eq!(items.len(), 1, "{items:?}");
    let id = action_id(&items[0]).await;

    // Asking again while the box still holds nothing leaves the item open.
    crate::common::second_party::decide(&tv, &chair, &id, "approve").await;
    assert_eq!(box_items(&tv, &chair, "waitingForMe").await.len(), 1);
    sweep(&tv, now + clock::hours(7)).await;
    assert_eq!(
        box_items(&tv, &chair, "waitingForMe").await.len(),
        1,
        "one item for the one loss"
    );

    // Its journal restored, the box answers again and the item is done.
    *bx.bb.lock().unwrap() = held;
    let (status, decided) = crate::common::second_party::decide(&tv, &chair, &id, "approve").await;
    assert_eq!(status, StatusCode::OK, "{decided}");
    assert!(box_items(&tv, &chair, "waitingForMe").await.is_empty());
    assert!(
        record(&tv, "kept-head")
            .await
            .box_contact
            .unwrap()
            .unknown_since
            .is_none()
    );
}

/// `quiet-box` as `who` reads it with `task`.
async fn shown(tv: &TestVtc, who: &Party, task: &str) -> Value {
    let (status, doc) = call(tv, who, task, json!({ "electionId": "quiet-box" })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    payload(&doc).clone()
}

#[tokio::test]
async fn a_ballot_box_unanswering_for_a_day_is_shown_to_an_administrator_until_it_answers() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    let (status, doc) = create(&tv, &chair, manifest("quiet-box", false)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let now = SystemTime::now();
    sweep(&tv, now).await;

    bx.up.store(false, Ordering::SeqCst);
    sweep(&tv, now + clock::hours(7)).await;
    let contact = record(&tv, "quiet-box").await.box_contact.unwrap();
    assert!(contact.failing_since.is_some() && contact.failures >= 1);
    // Not yet a day: nobody is asked.
    assert!(box_items(&tv, &chair, "waitingForMe").await.is_empty());

    backdate(&tv, "quiet-box", |r| {
        let c = r.box_contact.as_mut().unwrap();
        c.failing_since = Some(SystemTime::now() - clock::hours(25));
    })
    .await;
    sweep(&tv, now + clock::hours(7)).await;
    let items = box_items(&tv, &chair, "waitingForMe").await;
    assert_eq!(items.len(), 1, "{items:?}");

    // show/0.7 and list/0.6 say so to a manager (items 9 – 10; list item 7), and to nobody else.
    let box_view = shown(&tv, &chair, &uri("show")).await["ballotBox"].clone();
    assert_eq!(box_view["attention"]["reason"], "unreachable", "{box_view}");
    assert!(box_view["failures"].as_u64().unwrap() >= 1);
    assert!(box_view.get("failingSince").is_some() && box_view.get("lastAnsweredAt").is_some());
    let (_, listed) = call(&tv, &chair, &uri("list"), json!({})).await;
    assert_eq!(
        payload(&listed)["elections"][0]["ballotBoxAttention"],
        "unreachable"
    );
    // show/0.6 and list/0.5 carry neither, even to a manager.
    let old = shown(&tv, &chair, &format!("{SPEC}vtc/elections/show/0.6")).await;
    assert!(old.get("ballotBox").is_none(), "{old}");
    let (_, listed) = call(
        &tv,
        &chair,
        &format!("{SPEC}vtc/elections/list/0.5"),
        json!({}),
    )
    .await;
    assert!(
        payload(&listed)["elections"][0]
            .get("ballotBoxAttention")
            .is_none()
    );
    // A member never sees it.
    let voter = member(&tv).await;
    let theirs = shown(&tv, &voter, &uri("show")).await;
    assert!(theirs.get("ballotBox").is_none() && theirs.get("ticketsIssued").is_none());
    let (_, listed) = call(&tv, &voter, &uri("list"), json!({})).await;
    assert!(
        payload(&listed)["elections"][0]
            .get("ballotBoxAttention")
            .is_none()
    );

    // The box answers again: the item closes by itself.
    bx.up.store(true, Ordering::SeqCst);
    sweep(&tv, now + clock::hours(7)).await;
    assert!(box_items(&tv, &chair, "waitingForMe").await.is_empty());
    let box_view = shown(&tv, &chair, &uri("show")).await["ballotBox"].clone();
    assert!(box_view.get("attention").is_none() && box_view.get("failingSince").is_none());
    assert!(
        record(&tv, "quiet-box")
            .await
            .box_contact
            .unwrap()
            .failing_since
            .is_none()
    );
}

#[tokio::test]
async fn a_registration_unanswered_for_a_day_is_delivered_when_an_administrator_asks() {
    let bx = InProcessBox::new();
    bx.lose_registration.store(true, Ordering::SeqCst);
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    let (status, doc) = create(&tv, &chair, manifest("never-heard", false)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["state"], "pendingRegistration");

    backdate(&tv, "never-heard", |r| {
        r.created_at = SystemTime::now() - clock::hours(25);
    })
    .await;
    vtc_service::admin_actions::sweep_once(&tv.state)
        .await
        .unwrap();
    let items = box_items(&tv, &chair, "waitingForMe").await;
    assert_eq!(items.len(), 1, "{items:?}");
    let id = action_id(&items[0]).await;

    bx.lose_registration.store(false, Ordering::SeqCst);
    let (status, decided) = crate::common::second_party::decide(&tv, &chair, &id, "approve").await;
    assert_eq!(status, StatusCode::OK, "{decided}");
    assert!(box_items(&tv, &chair, "waitingForMe").await.is_empty());
    let (_, shown) = call(
        &tv,
        &chair,
        &uri("show"),
        json!({ "electionId": "never-heard" }),
    )
    .await;
    assert_eq!(payload(&shown)["state"], "voting", "{shown}");
}

#[tokio::test]
async fn a_result_is_certified_only_from_a_board_that_holds_together() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    let certify =
        |attestations: Value| json!({ "electionId": "agm", "auditAttestations": attestations });

    let (_, doc) = call(&tv, &chair, &uri("certify"), certify(json!([]))).await;
    assert_eq!(tt_error_code(&doc), CERTIFY_ERR_ELECTION_UNKNOWN, "{doc}");

    create(&tv, &chair, manifest("agm", false)).await;
    let (alice, bob) = (member(&tv).await, member(&tv).await);
    let b = read_election(&tv, &alice, "agm").await;
    for (party, choice) in [(&alice, "alice"), (&bob, "bob")] {
        let (voter, ticket) = take_ticket(&tv, party, &b).await;
        bx.cast(cast_for(&b, &voter, &ticket, choice), "agm");
    }

    // Voting is still open: there is no result to certify.
    let (_, doc) = call(&tv, &chair, &uri("certify"), certify(json!([]))).await;
    assert_eq!(tt_error_code(&doc), CERTIFY_ERR_NOT_TALLIED, "{doc}");

    // Past the close, the ballot box tallies.
    bx.ahead.store(2 * 3600, Ordering::SeqCst);

    bx.up.store(false, Ordering::SeqCst);
    let (_, doc) = call(&tv, &chair, &uri("certify"), certify(json!([]))).await;
    assert_eq!(
        tt_error_code(&doc),
        CERTIFY_ERR_BALLOT_BOX_UNAVAILABLE,
        "{doc}"
    );
    bx.up.store(true, Ordering::SeqCst);

    // Every tampering is caught, and nothing is recorded for any of them.
    bx.set_tamper(Tamper::RewriteEntry);
    let (_, doc) = call(&tv, &chair, &uri("certify"), certify(json!([]))).await;
    assert_eq!(tt_error_code(&doc), CERTIFY_ERR_BOARD_INCONSISTENT, "{doc}");
    assert_eq!(payload(&doc)["details"]["fault"], "rootMismatch");
    bx.set_tamper(Tamper::ForgeCast);
    let (_, doc) = call(&tv, &chair, &uri("certify"), certify(json!([]))).await;
    assert_eq!(tt_error_code(&doc), CERTIFY_ERR_CAST_INVALID, "{doc}");
    bx.set_tamper(Tamper::Result);
    let (_, doc) = call(&tv, &chair, &uri("certify"), certify(json!([]))).await;
    assert_eq!(tt_error_code(&doc), CERTIFY_ERR_RESULT_MISMATCH, "{doc}");
    bx.set_tamper(Tamper::None);

    // An attestation from a party the manifest does not name as an auditor.
    let stranger = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "issuer": "did:key:z6MkNotAnAuditor",
        "credentialSubject": { "electionId": "agm", "community": TEST_VTC_DID },
    });
    let (_, doc) = call(&tv, &chair, &uri("certify"), certify(json!([stranger]))).await;
    assert_eq!(
        tt_error_code(&doc),
        CERTIFY_ERR_AUDIT_ATTESTATION_INVALID,
        "{doc}"
    );
    assert_eq!(payload(&doc)["details"]["index"], 0);

    // The community's own verification, from its own key: certified, once.
    let (status, doc) = call(&tv, &chair, &uri("certify"), certify(json!([]))).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["result"]["ballotsCounted"], 2);
    assert_eq!(
        payload(&doc)["result"]["questions"][0]["choice"],
        json!({ "alice": 1, "bob": 1 })
    );
    let (_, shown) = call(&tv, &alice, &uri("show"), json!({ "electionId": "agm" })).await;
    assert_eq!(payload(&shown)["state"], "tallied");
    assert!(payload(&shown)["certified"].is_object(), "{shown}");
    let (_, doc) = call(&tv, &chair, &uri("certify"), certify(json!([]))).await;
    assert_eq!(tt_error_code(&doc), CERTIFY_ERR_ALREADY_CERTIFIED, "{doc}");
}

#[tokio::test]
async fn a_board_with_more_ballots_than_tickets_is_not_certified() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    create(&tv, &chair, manifest("agm", false)).await;
    let alice = member(&tv).await;
    let b = read_election(&tv, &alice, "agm").await;
    let (voter, ticket) = take_ticket(&tv, &alice, &b).await;
    bx.cast(cast_for(&b, &voter, &ticket, "alice"), "agm");

    // A ticket signed under the community's key that the community has no record of issuing:
    // what a leaked key, or a registrar bypassing its own records, would produce (VTI-VOT-072).
    let reg = vtc_service::elections::ops::registrar(&tv.state)
        .await
        .unwrap();
    let ghost = Voter::generate(&b.params, &mut vti_voting::rand::rngs::OsRng).unwrap();
    let (req, st) = ghost
        .ticket_request(&b.params, &b.election, &mut vti_voting::rand::rngs::OsRng)
        .unwrap();
    let pre = reg
        .issue_ticket(
            &b.election,
            &ghost.id(&b.params).unwrap(),
            &req,
            &mut vti_voting::rand::rngs::OsRng,
        )
        .unwrap();
    let ghost_ticket = ghost
        .accept_ticket(&b.params, &b.election, &pre, st)
        .unwrap();
    bx.cast(cast_for(&b, &ghost, &ghost_ticket, "bob"), "agm");

    bx.ahead.store(2 * 3600, Ordering::SeqCst);
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("certify"),
        json!({ "electionId": "agm", "auditAttestations": [] }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        CERTIFY_ERR_COUNT_EXCEEDS_TICKETS,
        "{doc}"
    );
    assert_eq!(
        payload(&doc)["details"],
        json!({ "ballotsCounted": 2, "ticketsIssued": 1 })
    );
}

/// Trustees for a sealed election, run against the in-process box directly — the community never
/// carries their documents (CONVENTIONS §9.6). Each signs its own requests, as its VTA would, so
/// the community can verify every step on the board as that trustee's.
struct Trustees {
    parties: Vec<Party>,
    keys: Vec<vti_voting::trustees::TrusteeKey>,
}

impl Trustees {
    fn dids(&self) -> Vec<String> {
        self.parties.iter().map(|p| p.did.clone()).collect()
    }
}

/// `from`'s `voting/trustees/<task>` request, signed and addressed to the ballot box.
async fn trustee_request(from: &Party, task: &str, payload: Value) -> Value {
    signed_to(
        from,
        BOX,
        &format!("{SPEC}voting/trustees/{task}/0.1"),
        payload,
    )
    .await
}

/// The key ceremony on `bx`'s board, at the box's own clock.
async fn run_ceremony(
    bx: &InProcessBox,
    community: &str,
    parties: Vec<Party>,
    ctx: &[u8],
    id: &str,
) -> Trustees {
    use vti_voting::trustees::{
        Dealing, Threshold, TransportSecret, TrusteeKey, deal, open_share, seal_share, verify_share,
    };
    let mut rng = vti_voting::rand::rngs::OsRng;
    let sel = json!({ "community": community, "electionId": id });
    let with = |extra: Value| {
        let mut v = sel.clone();
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        v
    };
    let now = bx.now();
    let status = |did: &str| {
        bx.bb
            .lock()
            .unwrap()
            .trustees_status(Caller::Did(did), &sel, now)
            .unwrap()
    };
    let secrets: Vec<TransportSecret> = (1..=3)
        .map(|j| TransportSecret::generate(j, &mut rng))
        .collect();
    for (s, p) in secrets.iter().zip(&parties) {
        let tk = s.publish(ctx, &mut rng);
        let doc = trustee_request(
            p,
            "enrol",
            with(json!({ "transportKey": vti_voting::wire::transport_key_value(&tk) })),
        )
        .await;
        bx.bb
            .lock()
            .unwrap()
            .trustees_enrol(&p.did, &doc, now)
            .unwrap();
    }
    let th = Threshold::new(2, 3).unwrap();
    let tks: Vec<_> = status(&parties[0].did)["transportKeys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| vti_voting::wire::transport_key(v).unwrap())
        .collect();
    let mut shares: Vec<Vec<vti_voting::trustees::Share>> = vec![Vec::new(); 3];
    for i in 1..=3u32 {
        let (dealing, dealt) = deal(i, th, ctx, &mut rng).unwrap();
        let sealed = dealt
            .iter()
            .map(|s| {
                (
                    s.recipient,
                    seal_share(s, &tks[s.recipient as usize - 1], ctx, &mut rng).unwrap(),
                )
            })
            .collect();
        let sd = vti_voting::ceremony::SealedDealing {
            dealing,
            shares: sealed,
        };
        let p = &parties[i as usize - 1];
        let doc = trustee_request(
            p,
            "deal",
            with(json!({ "dealing": vti_voting::wire::dealing_value(&sd) })),
        )
        .await;
        bx.bb
            .lock()
            .unwrap()
            .trustees_deal(&p.did, &doc, now)
            .unwrap();
    }
    let dealings: Vec<_> = status(&parties[0].did)["dealings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| vti_voting::wire::dealing(v).unwrap())
        .collect();
    for (j, p) in parties.iter().enumerate() {
        for sd in &dealings {
            let s = open_share(
                &secrets[j],
                sd.dealing.dealer,
                &sd.shares[&(j as u32 + 1)],
                ctx,
            )
            .unwrap();
            verify_share(&sd.dealing, &s).unwrap();
            shares[j].push(s);
        }
        let doc = trustee_request(
            p,
            "confirm",
            with(json!({ "trustee": j + 1, "complaints": [] })),
        )
        .await;
        bx.bb
            .lock()
            .unwrap()
            .trustees_confirm(&p.did, &doc, now)
            .unwrap();
    }
    let ek = vti_voting::wire::election_key(&status(&parties[0].did)["electionKey"], th).unwrap();
    let plain: Vec<Dealing> = dealings.iter().map(|d| d.dealing.clone()).collect();
    Trustees {
        parties,
        keys: (0..3)
            .map(|j| TrusteeKey::from_shares(j as u32 + 1, &shares[j], &plain, &ek).unwrap())
            .collect(),
    }
}

/// A sealed election end to end through the community, on a **private** board: created and
/// registered, the trustees' key formed on the box's board (each trustee reading its ceremony
/// as itself), members take tickets, read the election key from `show` — they cannot read the
/// board — and cast sealed ballots, two trustees decrypt after close, and the community
/// certifies the board — the ceremony, every encrypted cast and every partial re-verified from
/// its own voting key (VTI-VOT-060 – 073; show item 6). The key the community shows is the one
/// the trustees' own signed steps form; a board whose dealings carry no trustee's proof shows
/// none (CONVENTIONS §9.6).
#[tokio::test]
async fn a_sealed_election_is_created_decrypted_by_its_trustees_and_certified() {
    let bx = InProcessBox::new();
    let (tv, cdid) = keyed_community(bx.clone()).await;
    let chair = admin(&tv).await;

    let parties: Vec<Party> = (0..3).map(|_| Party::new()).collect();
    let trustee_dids: Vec<String> = parties.iter().map(|p| p.did.clone()).collect();

    // The trustee rules are the community's to check too.
    let mut broken = manifest("sealed", false);
    broken["community"] = json!(cdid);
    broken["secrecy"] = json!("sealed");
    broken["trustees"] = json!({ "dids": trustee_dids, "threshold": 4 });
    let (_, doc) = create(&tv, &chair, broken).await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_INVALID_MANIFEST, "{doc}");

    // Voting opens a minute ago for the community; the box runs two hours behind, so the
    // trustees generate the key before its votingOpensAt.
    bx.ahead.store(-2 * 3600, Ordering::SeqCst);
    let mut m = manifest("sealed", false);
    m["community"] = json!(cdid);
    m["secrecy"] = json!("sealed");
    m["trustees"] = json!({ "dids": trustee_dids, "threshold": 2 });
    m["board"]["visibility"] = json!("private");
    let (status, doc) = create(&tv, &chair, m.clone()).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (alice, bob) = (member(&tv).await, member(&tv).await);
    let b = read_election_of(&tv, &alice, "sealed", &cdid).await;
    let ctx = b.election.trustee_context();
    let trustees = run_ceremony(&bx, &cdid, parties, &ctx, "sealed").await;
    assert_eq!(trustees.dids(), trustee_dids);

    // Voting: each member's agent seals the ballot to the election key and casts it.
    bx.ahead.store(0, Ordering::SeqCst);
    let sel = json!({ "community": cdid, "electionId": "sealed" });
    // A voter cannot read the private board; the community reads the key and shows it.
    assert!(
        bx.bb
            .lock()
            .unwrap()
            .trustees_status(Caller::Did(&alice.did), &sel, bx.now())
            .is_err()
    );
    let (_, shown) = call(&tv, &alice, &uri("show"), json!({ "electionId": "sealed" })).await;
    assert!(payload(&shown).get("electionKey").is_none(), "not read yet");
    // A key formed from dealings no trustee signed is never shown.
    bx.set_tamper(Tamper::UnsignedStep);
    vtc_service::elections::sweeper::pass(&tv.state, SystemTime::now())
        .await
        .unwrap();
    let (_, shown) = call(&tv, &alice, &uri("show"), json!({ "electionId": "sealed" })).await;
    assert!(payload(&shown).get("electionKey").is_none(), "{shown}");
    bx.set_tamper(Tamper::None);
    vtc_service::elections::sweeper::pass(&tv.state, SystemTime::now())
        .await
        .unwrap();
    let (_, shown) = call(&tv, &alice, &uri("show"), json!({ "electionId": "sealed" })).await;
    let ek = vti_voting::wire::election_key(
        &payload(&shown)["electionKey"],
        vti_voting::trustees::Threshold::new(2, 3).unwrap(),
    )
    .expect("show carries the election key once formed");
    let typed: vti_specs::voting::election::register::v0_4::Manifest =
        serde_json::from_value(m).unwrap();
    for (party, choice) in [(&alice, "alice"), (&bob, "alice")] {
        let (voter, ticket) = take_ticket(&tv, party, &b).await;
        let ballot = json!({
            "electionId": "sealed", "manifestDigest": b.digest,
            "answers": [{ "question": "chair", "choice": [choice] }],
        });
        let tag = voter
            .tag_for(&b.params, &ticket, &mut vti_voting::rand::rngs::OsRng)
            .unwrap();
        let form = vti_voting::voter::encrypted_form(
            &typed,
            &b.election,
            &ek,
            &ballot,
            &tag,
            &mut vti_voting::rand::rngs::OsRng,
        )
        .unwrap();
        let cast = voter
            .cast_encrypted_wire(
                &b.params,
                &ticket,
                &form,
                &mut vti_voting::rand::rngs::OsRng,
            )
            .unwrap();
        let now = bx.now();
        bx.bb
            .lock()
            .unwrap()
            .cast_encrypted(
                &json!({ "community": cdid, "electionId": "sealed", "cast": cast }),
                now,
            )
            .expect("the ballot box admits the sealed cast");
    }

    // Past the close nothing is tallied until the trustees decrypt.
    bx.ahead.store(2 * 3600, Ordering::SeqCst);
    let certify = json!({ "electionId": "sealed", "auditAttestations": [] });
    let (_, doc) = call(&tv, &chair, &uri("certify"), certify.clone()).await;
    assert_eq!(tt_error_code(&doc), CERTIFY_ERR_NOT_TALLIED, "{doc}");
    // No partial is taken until the community authorizes the decryption it computed itself
    // from the closed board (CONVENTIONS §9.7) — which its sweeper does.
    assert!(
        bx.bb
            .lock()
            .unwrap()
            .trustees_status(Caller::Did(&trustees.parties[0].did), &sel, bx.now())
            .unwrap()
            .get("authorization")
            .is_none()
    );
    vtc_service::elections::sweeper::pass(&tv.state, SystemTime::now() + clock::hours(2))
        .await
        .unwrap();
    assert!(
        bx.bb
            .lock()
            .unwrap()
            .trustees_status(Caller::Did(&trustees.parties[0].did), &sel, bx.now())
            .unwrap()
            .get("authorization")
            .is_some(),
        "the community authorized the decryption"
    );
    for j in [0usize, 2] {
        let now = bx.now();
        let did = trustees.parties[j].did.clone();
        let status = bx
            .bb
            .lock()
            .unwrap()
            .trustees_status(Caller::Did(&did), &sel, now)
            .unwrap();
        let partials: Vec<Value> = status["targets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tv| {
                let (target, ct) = vti_voting::wire::target(tv).unwrap();
                let p = vti_voting::trustees::partial_decrypt(
                    &trustees.keys[j],
                    &ct,
                    &ctx,
                    &mut vti_voting::rand::rngs::OsRng,
                );
                vti_voting::wire::partial_value(&target, &ct, &p)
            })
            .collect();
        let mut p = sel.clone();
        p["trustee"] = json!(j + 1);
        p["partials"] = json!(partials);
        let doc = trustee_request(&trustees.parties[j], "decrypt", p).await;
        bx.bb
            .lock()
            .unwrap()
            .trustees_decrypt(&did, &doc, now)
            .unwrap();
    }

    let (status, doc) = call(&tv, &chair, &uri("certify"), certify).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["result"]["ballotsCounted"], 2);
    assert_eq!(
        payload(&doc)["result"]["questions"][0]["choice"],
        json!({ "alice": 2, "bob": 0 })
    );
}

/// An open election end to end over a real mediator: the community's production link to a
/// ballot box (TSP, then DIDComm, signed as the community — VTI-VOT-005), and a real voting
/// service — the host session and dispatcher a deployed `vti-voting-service` runs — on the same
/// mediator. Created and registered, a member takes a ticket and casts over the ballot box's
/// HTTPS door, the community closes early, and certifies the board it reads back over the
/// mediator. Nothing here is in-process between the community and the ballot box.
#[tokio::test]
async fn an_open_election_runs_against_a_real_ballot_box_over_a_mediator() {
    use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
    use affinidi_tdk::dids::{
        DID, KeyType, OneOrMany, PeerKeyRole, PeerService, PeerServiceEndpoint,
        PeerServiceEndpointLong,
    };
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;
    use vtc_service::test_support::MockVtcTransport;
    use vti_voting_service::{
        AppState as BoxState,
        identity::Identity,
        messaging::{BallotBoxResponder, IdentitySession, Shared, supervise},
    };

    let h = MockVtcTransport::start_with_elections(VotingConfig::default()).await;
    let community = h.vtc_did().to_string();

    // The ballot box: a did:peer at the shared mediator, served by the voting service's own
    // host session and dispatcher.
    let (box_did, box_secrets) = DID::generate_did_peer_with_services(
        vec![
            (PeerKeyRole::Verification, KeyType::Ed25519),
            (PeerKeyRole::Encryption, KeyType::X25519),
        ],
        Some(vec![PeerService {
            type_: "DIDCommMessaging".into(),
            endpoint: PeerServiceEndpoint::Long(OneOrMany::One(PeerServiceEndpointLong {
                uri: h.mediator_did().to_string(),
                accept: vec![],
                routing_keys: vec![],
            })),
            id: None,
        }]),
    )
    .expect("mint the ballot box's did:peer");
    h.register_local_did(&box_did).await;
    let did_resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .expect("a DID resolver");
    let key = vta_sdk::trust_task_sign::HolderKey::new(
        box_secrets[0].id.clone(),
        box_secrets[0].get_private_keymultibase().unwrap(),
    )
    .unwrap();
    let (_box_store_dir, _box_store, box_accepted_ids) = ballot_box_accepted_ids();
    let box_state = Arc::new(BoxState::new(
        vti_voting_service::boxes::Boxes::new(&box_did),
        Identity {
            did: box_did.clone(),
            key,
        },
        vti_common::auth::TrustTaskVmResolver::new(did_resolver.clone()),
        vti_voting_service::config::CommunitiesConfig {
            allowed: vec![community.clone()],
            ..Default::default()
        },
        box_accepted_ids,
    ));
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let session = tokio::spawn(supervise(
        IdentitySession::new(
            BallotBoxResponder::new(box_state.clone()),
            h.mediator_did().to_string(),
            box_secrets,
        ),
        Arc::new(Shared {
            did_resolver,
            resolver_url: None,
            held: Default::default(),
        }),
        stopped,
    ));

    // The community trusts it.
    h.vtc.state.config.write().await.voting = VotingConfig {
        trusted_ballot_boxes: vec![TrustedBallotBox {
            did: box_did.clone(),
            operator: "E2E Ballots".into(),
            same_operator: false,
        }],
        ..Default::default()
    };
    let tv = &h.vtc;
    let chair = admin(tv).await;
    let mut m = manifest("e2e", false);
    m["community"] = json!(community);
    m["ballotBox"] = json!(box_did);
    m["board"]["auditors"] = json!([]);
    m["votingOpensAt"] = json!(stamp(SystemTime::now() + clock::seconds(4)));

    // Registered over the mediator: until the ballot box's session is up, the create stays
    // pending and the sweeper redelivers it.
    let (status, doc) = create(tv, &chair, m).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let (_, shown) = call(tv, &chair, &uri("show"), json!({ "electionId": "e2e" })).await;
        if payload(&shown)["state"] != "pendingRegistration" {
            assert_ne!(payload(&shown)["state"], "failed", "{shown}");
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "never registered: {shown}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        vtc_service::elections::sweeper::pass(&tv.state, SystemTime::now())
            .await
            .unwrap();
    }

    // A member takes a ticket from the community and casts at the ballot box's HTTPS door,
    // from a key made for the cast.
    let alice = member(tv).await;
    let b = read_election_of(tv, &alice, "e2e", &community).await;
    let (voter, ticket) = take_ticket(tv, &alice, &b).await;
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    let cast = cast_for(&b, &voter, &ticket, "alice");
    let one_time = Identity::from_seed(&[7; 32]).unwrap();
    let mut cast_doc: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": "https://trusttasks.org/spec/voting/ballot/cast/0.1",
        "issuer": one_time.did,
        "recipient": box_did,
        "issuedAt": stamp(SystemTime::now()),
        "payload": { "community": community, "electionId": "e2e", "cast": cast },
    }))
    .unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut cast_doc, &one_time.key)
        .await
        .unwrap();
    let res = vti_voting_service::router(box_state.clone())
        .oneshot(
            axum::http::Request::post("/trust-tasks")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    serde_json::to_vec(&cast_doc).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let receipt: Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["payload"]["outcome"], "counted");

    // Closed early by the community, over the mediator, and certified from the board it reads
    // back the same way.
    let (status, doc) = call(tv, &chair, &uri("close"), json!({ "electionId": "e2e" })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (status, doc) = call(
        tv,
        &chair,
        &uri("certify"),
        json!({ "electionId": "e2e", "auditAttestations": [] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["result"]["ballotsCounted"], 1);
    assert_eq!(
        payload(&doc)["result"]["questions"][0]["choice"],
        json!({ "alice": 1, "bob": 0 })
    );

    let _ = stop.send(true);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(15), session).await;
    h.shutdown().await;
}

/// The whole member path, end to end: a member votes with `pnm elections` through their own
/// VTA, against this community and a real voting service.
///
/// - The community is this VTC, served over HTTP for the member and over the harness's
///   mediator for the ballot box (registration, close and certification travel as the
///   community, VTI-VOT-005).
/// - The ballot box is the voting service's own host session on that mediator, and its
///   HTTPS door on a loopback port, both named in its DID document.
/// - The member is a key their VTA (`MockVta`) holds. `pnm`'s own `cmd_ticket` and `cmd_vote`
///   have the VTA sign the reads and the ticket request as the member, unblind the ticket,
///   build the cast under a one-time key, post it to the ballot box and keep the receipt.
///
/// Certification then re-verifies the board from the community's own key: the member's vote is
/// on it, counted once, and the community never saw it.
#[test]
fn a_member_votes_from_pnm_through_their_own_vta() {
    vote_from_pnm(Rules::Earlier);
}

/// The same, for an election held to a crowd floor: `pnm` and the VTA read it at `show/0.9`, the
/// ballot box is told how many tickets were issued over the mediator, in a request this
/// community signed, and only then is there a result to certify (VTI-VOT-066, VTI-VOT-072).
#[test]
fn vti_vot_066_a_member_votes_from_pnm_in_an_election_under_a_crowd_floor() {
    vote_from_pnm(Rules::CrowdFloor);
}

/// The same, for a small group vote of two: whoever reads it is told that it is not secret, no
/// ticket is taken until the member confirms that they accept it, and its published result says
/// what it is (VTI-VOT-067).
#[test]
fn vti_vot_067_two_members_hold_a_small_group_vote_from_pnm() {
    vote_from_pnm(Rules::SmallGroup);
}

/// One pass over the elections, as a task of its own like the service's, on a worker's stack.
async fn sweeper_pass(tv: &TestVtc) {
    let state = tv.state.clone();
    tokio::spawn(
        async move { vtc_service::elections::sweeper::pass(&state, SystemTime::now()).await },
    )
    .await
    .unwrap()
    .unwrap();
}

/// [`a_member_votes_from_pnm`], on a thread with the 8 MiB stack a program's main thread has on
/// Linux and macOS, as `pnm` has: without optimization, this test's own frames outgrow the 2 MiB of
/// a test thread. The runtime's workers keep the default, 2 MiB as in the
/// services, and the agent, the community and the ballot box answer on them.
fn vote_from_pnm(rules: Rules) {
    const STACK: usize = 8 * 1024 * 1024;
    let run = move || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap()
            .block_on(a_member_votes_from_pnm(rules));
    };
    let test = std::thread::Builder::new().stack_size(STACK);
    if let Err(panic) = test.spawn(run).unwrap().join() {
        std::panic::resume_unwind(panic);
    }
}

/// What the election of [`a_member_votes_from_pnm`] is created under.
#[derive(Clone, Copy, PartialEq)]
enum Rules {
    Earlier,
    CrowdFloor,
    SmallGroup,
}

/// One of `pnm`'s commands. Made by a function of its own and kept on the heap: the futures are
/// large, and those of several together in one test's frame outgrow its stack.
type Command<'a> =
    std::pin::Pin<Box<dyn Future<Output = Result<(), Box<dyn std::error::Error>>> + 'a>>;

fn pnm_ticket<'a>(
    client: &'a vta_sdk::client::VtaClient,
    target: vta_cli_common::commands::elections::VoteTarget<'a>,
    id: &'a str,
    confirmation: vta_cli_common::commands::elections::SmallGroupConfirmation<'a>,
) -> Command<'a> {
    use vta_cli_common::commands::elections::{Presenting, cmd_ticket_confirming};
    let none = Presenting::default();
    Box::pin(cmd_ticket_confirming(
        client,
        target,
        id,
        none,
        confirmation,
    ))
}

fn pnm_show<'a>(
    client: &'a vta_sdk::client::VtaClient,
    target: vta_cli_common::commands::elections::VoteTarget<'a>,
    id: &'a str,
) -> Command<'a> {
    Box::pin(vta_cli_common::commands::elections::cmd_show(
        client, target, id,
    ))
}

fn pnm_vote<'a>(
    client: &'a vta_sdk::client::VtaClient,
    target: vta_cli_common::commands::elections::VoteTarget<'a>,
    id: &'a str,
    answers: &'a [String],
    now: bool,
    by: vta_cli_common::commands::elections_confirm::VoteConfirmation<'a>,
) -> Command<'a> {
    use vta_cli_common::commands::elections::{SmallGroupConfirmation, cmd_vote_confirming};
    let asked = SmallGroupConfirmation::never();
    Box::pin(cmd_vote_confirming(
        client, target, id, answers, None, now, true, asked, by,
    ))
}

async fn a_member_votes_from_pnm(rules: Rules) {
    use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
    use affinidi_tdk::dids::{
        DID, KeyType, OneOrMany, PeerKeyRole, PeerService, PeerServiceEndpoint,
        PeerServiceEndpointLong,
    };
    use vta_cli_common::commands::elections::{SmallGroupConfirmation, VoteTarget};
    use vta_cli_common::commands::elections_confirm::{Ask, VoteConfirmation};
    use vta_sdk::client::{CreateContextRequest, CreateKeyRequest};
    use vta_sdk::keys::KeyType as VtaKeyType;
    use vta_test_support::MockVta;
    use vtc_service::test_support::MockVtcTransport;
    use vti_voting_service::{
        AppState as BoxState,
        identity::Identity,
        messaging::{BallotBoxResponder, IdentitySession, Shared, supervise},
    };

    const CTX: &str = "member";
    let crowd_floor = rules != Rules::Earlier;
    let small_group = rules == Rules::SmallGroup;

    // The member's VTA, holding the member's key.
    let vta = MockVta::start_provisionable().await;
    let client = vta.signing_client(0x61, "admin", Vec::new()).await;
    client
        .create_context(CreateContextRequest::new(CTX, "Membership"))
        .await
        .expect("the member's context");
    let key = client
        .create_key(CreateKeyRequest {
            key_type: VtaKeyType::Ed25519,
            derivation_path: None,
            key_id: Some("member".into()),
            mnemonic: None,
            label: None,
            context_id: Some(CTX.into()),
            internal: None,
        })
        .await
        .expect("the member's key");
    let member_did = format!("did:key:{}", key.public_key);

    // The community, served over HTTP as a member reaches it.
    let h = MockVtcTransport::start_with_elections(VotingConfig::default()).await;
    let community = h.vtc_did().to_string();
    let vtc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vtc_url = format!("http://{}/v1", vtc_listener.local_addr().unwrap());
    let vtc_router = h.vtc.router.clone();
    let vtc_server = tokio::spawn(async move {
        let _ = axum::serve(
            vtc_listener,
            vtc_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    seed_member(&h.vtc, &member_did).await;

    // The ballot box: a did:peer at the shared mediator (the community's door) that also names
    // its HTTPS door (the member's), served by the voting service's own session and router.
    let box_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let box_url = format!("http://{}", box_listener.local_addr().unwrap());
    let service = |type_: &str, uri: &str| PeerService {
        type_: type_.into(),
        endpoint: PeerServiceEndpoint::Long(OneOrMany::One(PeerServiceEndpointLong {
            uri: uri.into(),
            accept: vec![],
            routing_keys: vec![],
        })),
        id: None,
    };
    let (box_did, box_secrets) = DID::generate_did_peer_with_services(
        vec![
            (PeerKeyRole::Verification, KeyType::Ed25519),
            (PeerKeyRole::Encryption, KeyType::X25519),
        ],
        Some(vec![
            service("DIDCommMessaging", h.mediator_did()),
            service("TrustTaskHTTPS", &box_url),
        ]),
    )
    .expect("mint the ballot box's did:peer");
    h.register_local_did(&box_did).await;
    let did_resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .expect("a DID resolver");
    let box_key = vta_sdk::trust_task_sign::HolderKey::new(
        box_secrets[0].id.clone(),
        box_secrets[0].get_private_keymultibase().unwrap(),
    )
    .unwrap();
    let (_box_store_dir, _box_store, box_accepted_ids) = ballot_box_accepted_ids();
    let box_state = Arc::new(BoxState::new(
        vti_voting_service::boxes::Boxes::new(&box_did),
        Identity {
            did: box_did.clone(),
            key: box_key,
        },
        vti_common::auth::TrustTaskVmResolver::new(did_resolver.clone()),
        vti_voting_service::config::CommunitiesConfig {
            allowed: vec![community.clone()],
            ..Default::default()
        },
        box_accepted_ids,
    ));
    let box_server = tokio::spawn(
        axum::serve(box_listener, vti_voting_service::router(box_state.clone())).into_future(),
    );
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let session = tokio::spawn(supervise(
        IdentitySession::new(
            BallotBoxResponder::new(box_state.clone()),
            h.mediator_did().to_string(),
            box_secrets,
        ),
        Arc::new(Shared {
            did_resolver,
            resolver_url: None,
            held: Default::default(),
        }),
        stopped,
    ));

    // The community trusts the ballot box and creates an open poll, voting a little ahead.
    h.vtc.state.config.write().await.voting = VotingConfig {
        trusted_ballot_boxes: vec![TrustedBallotBox {
            did: box_did.clone(),
            operator: "E2E Ballots".into(),
            same_operator: false,
        }],
        ..Default::default()
    };
    let tv = &h.vtc;
    let chair = admin(tv).await;
    let mut others = Vec::new();
    if crowd_floor {
        for _ in 0..if small_group { 1 } else { 9 } {
            others.push(member(tv).await);
        }
    } else {
        enough_members(tv).await;
    }
    let task = |task: &str| match (task, crowd_floor) {
        ("create", true) => format!("{SPEC}vtc/elections/create/0.6"),
        ("show", true) => format!("{SPEC}vtc/elections/show/0.9"),
        ("certify", true) => format!("{SPEC}vtc/elections/certify/0.2"),
        _ => uri(task),
    };
    let mut m = manifest("e2e-member", false);
    m["community"] = json!(community);
    m["ballotBox"] = json!(box_did);
    m["board"]["auditors"] = json!([]);
    m["questions"][0]["options"][0]["label"] = json!("Alice");
    let opens = SystemTime::now() + clock::seconds(if crowd_floor { 15 } else { 8 });
    m["votingOpensAt"] = json!(stamp(opens));
    if small_group {
        m["smallGroup"] = json!(true);
    }
    let (status, doc) = call(tv, &chair, &task("create"), json!({ "manifest": m })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let (_, shown) = call(
            tv,
            &chair,
            &task("show"),
            json!({ "electionId": "e2e-member" }),
        )
        .await;
        if payload(&shown)["state"] != "pendingRegistration" {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "never registered: {shown}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        sweeper_pass(tv).await;
    }

    let target = || VoteTarget {
        vtc_url: &vtc_url,
        vtc_did: &community,
        member: &member_did,
        context: CTX,
    };

    if small_group {
        // Told before anything else that it is not secret, by the community...
        let read = json!({ "electionId": "e2e-member" });
        let (_, shown) = call(tv, &others[0], &task("show"), read).await;
        assert_eq!(payload(&shown)["crowdFloor"], 2, "{shown}");
        assert_eq!(payload(&shown)["disclosure"]["ballotSecrecy"], false);
        let rules = vtc_client::election_rules::ElectionRules::shown(
            payload(&shown),
            "e2e-member",
            &community,
        )
        .unwrap();
        assert!(rules.small_group());
        let warning = vtc_client::election_rules::small_group_warning(&payload(&shown)["manifest"]);
        assert!(warning[0].contains("NOT SECRET"), "{warning:?}");
        pnm_show(&client, target(), "e2e-member")
            .await
            .unwrap_or_else(|e| panic!("pnm elections show: {e}"));
        // ... and nothing is taken until they accept it.
        let never = SmallGroupConfirmation::never();
        let ticket = pnm_ticket(&client, target(), "e2e-member", never).await;
        let refused = ticket.expect_err("a ticket nobody confirmed").to_string();
        assert!(refused.contains("--confirm-small-group-vote"), "{refused}");
        assert_eq!(record(tv, "e2e-member").await.tickets_issued, 0);
    }

    // What the member read, and the same election shown later with another label.
    let ks = tv.state.elections.ks();
    let registered = vtc_service::elections::store::get(ks, "e2e-member")
        .await
        .unwrap()
        .unwrap();
    let mut relabelled = registered.clone();
    relabelled.manifest["questions"][0]["options"][0]["label"] = json!("Bob");
    // Under 0.5 the digest is taken over the manifest without its texts (VTI-VOT-014).
    let digested = if crowd_floor {
        vti_voting::rule_set::project(&relabelled.manifest).unwrap()
    } else {
        relabelled.manifest.clone()
    };
    relabelled.manifest_digest =
        digest_multibase(&vti_voting::rules::manifest_digest(&digested).unwrap());
    let mut misstated = relabelled.clone();
    misstated.manifest_digest = registered.manifest_digest.clone();
    // Only what it asks changes: the community's count of tickets and the rest stay.
    let show_as = |as_: vtc_service::elections::store::ElectionRecord| async move {
        vtc_service::elections::store::update(ks, "e2e-member", |rec| {
            rec.manifest = as_.manifest;
            rec.manifest_digest = as_.manifest_digest;
        })
        .await
        .unwrap();
    };
    let vote = |now: bool, by: VoteConfirmation<'static>| {
        let (client, target) = (&client, target());
        async move {
            let answers = ["chair=alice".to_string()];
            pnm_vote(client, target, "e2e-member", &answers, now, by)
                .await
                .map_err(|e| e.to_string())
        }
    };
    let tickets = || async {
        let shown = call(
            tv,
            &chair,
            &task("show"),
            json!({ "electionId": "e2e-member" }),
        )
        .await;
        payload(&shown.1)["ticketsIssued"].clone()
    };
    let named: &'static str = Box::leak(registered.manifest_digest.clone().into_boxed_str());
    let naming = || VoteConfirmation::new(false, Some(named), None);

    let relabelled_as: &'static str =
        Box::leak(relabelled.manifest_digest.clone().into_boxed_str());
    let naming_now = || VoteConfirmation::new(false, Some(relabelled_as), None);

    // 0. VTI-VOT-011: a script that names no digest does not vote, and with the digest `show` printed, an election shown since with another label
    //    is refused, and so is one shown under a digest that is not its manifest's.
    let e = vote(true, VoteConfirmation::new(true, None, None))
        .await
        .unwrap_err();
    assert!(e.contains("--manifest-digest"), "{e}");
    show_as(relabelled.clone()).await;
    let e = vote(true, naming()).await.unwrap_err();
    assert!(e.contains("is not what you named"), "{e}");
    show_as(misstated.clone()).await;
    let e = vote(true, naming()).await.unwrap_err();
    assert!(e.contains("not that of the manifest shown"), "{e}");
    show_as(registered.clone()).await;
    //    A voter who does not say yes takes no ticket.
    let no: Ask<'static> = Box::new(|_| Ok("no".into()));
    let e = vote(true, VoteConfirmation::new(false, None, Some(no)))
        .await
        .unwrap_err();
    assert!(e.contains("not confirmed"), "{e}");
    assert_eq!(tickets().await, 0);

    // 1. The ticket, through the member's VTA, blind.
    let confirmed = SmallGroupConfirmation::from_flag(small_group.then_some("e2e-member"));
    pnm_ticket(&client, target(), "e2e-member", confirmed)
        .await
        .unwrap_or_else(|e| panic!("pnm elections ticket: {e}"));
    let (_, listed) = call(
        tv,
        &chair,
        &task("show"),
        json!({ "electionId": "e2e-member" }),
    )
    .await;
    assert_eq!(payload(&listed)["ticketsIssued"], 1, "{listed}");
    if crowd_floor {
        let b = ballot_of(payload(&listed), "e2e-member", &community);
        for other in &others {
            take_ticket(tv, other, &b).await;
        }
    }

    // 2. Once voting opens, the vote: built in the VTA, cast at the ballot box's HTTPS door.
    let wait = clock::millis_between(opens, SystemTime::now()).max(0) as u64 + 1_000;
    tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
    //    Not in another election than the ticket was taken for, which `pnm` and the VTA hold it to
    //    even under the digest it now has; and not without a yes.
    show_as(relabelled.clone()).await;
    let e = vote(false, naming_now()).await.unwrap_err();
    assert!(e.contains("another manifest"), "{e}");
    show_as(registered.clone()).await;
    let no: Ask<'static> = Box::new(|_| Ok(String::new()));
    vote(false, VoteConfirmation::new(false, None, Some(no)))
        .await
        .unwrap_err();
    //    A script that names the digest votes; the result below counts this cast alone.
    vote(false, naming())
        .await
        .unwrap_or_else(|e| panic!("pnm elections vote: {e}"));

    // 3. Closed and certified by the community from the board it reads back: one ballot, the
    //    member's, counted.
    let (status, doc) = call(
        tv,
        &chair,
        &uri("close"),
        json!({ "electionId": "e2e-member" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    if crowd_floor {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            sweeper_pass(tv).await;
            let count = record(tv, "e2e-member").await.ticket_count;
            if count.as_ref().is_some_and(|c| c.accepted_at.is_some()) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the ballot box never took the count: {count:?}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }
    let (status, doc) = call(
        tv,
        &chair,
        &task("certify"),
        json!({ "electionId": "e2e-member", "auditAttestations": [] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["result"]["ballotsCounted"], 1, "{doc}");
    assert_eq!(
        payload(&doc)["result"]["questions"][0]["choice"],
        json!({ "alice": 1, "bob": 0 })
    );
    if small_group {
        // Certified as what it is, and read by the members with the same disclosure.
        assert_eq!(payload(&doc)["smallGroup"], true, "{doc}");
        let read = json!({ "electionId": "e2e-member" });
        let (_, shown) = call(tv, &others[0], &task("show"), read).await;
        let result = &payload(&shown)["certified"]["result"];
        assert_eq!(result["ballotsCounted"], 1, "{shown}");
        assert_eq!(payload(&shown)["manifest"]["smallGroup"], true);
        assert_eq!(payload(&shown)["disclosure"]["ballotSecrecy"], false);
    }

    let _ = stop.send(true);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(15), session).await;
    box_server.abort();
    vtc_server.abort();
    h.shutdown().await;
}

/// `did` as an active member of `tv`: an ACL row and a member record.
async fn seed_member(tv: &TestVtc, did: &str) {
    crate::common::signed::seed_role(tv, did, VtcRole::Member, &[]).await;
    vtc_service::members::store_member(
        &tv.state.members_ks,
        &vtc_service::members::Member::fresh(did.to_string()),
    )
    .await
    .unwrap();
}

// ─── credential rolls (VTI-VOT-015 – 018, 025 – 029) ─────────────────────

const ISSUE_ERR_PRESENTATION_REQUIRED: &str =
    el::tickets::issue::v0_3::error_codes::PRESENTATION_REQUIRED.code;
const ISSUE_ERR_MEMBERSHIP_NOT_PROVEN: &str =
    el::tickets::issue::v0_3::error_codes::MEMBERSHIP_NOT_PROVEN.code;
const ISSUE_ERR_MEMBERSHIP_REVOKED: &str =
    el::tickets::issue::v0_3::error_codes::MEMBERSHIP_REVOKED.code;
const ISSUE_ERR_ROLL_UNTRUSTED: &str = el::tickets::issue::v0_3::error_codes::ROLL_UNTRUSTED.code;
const CREATE_ERR_ROLL_UNTRUSTED: &str = el::create::v0_5::error_codes::ROLL_UNTRUSTED.code;

/// The community's own revocation list, as its credentials name it.
const OWN_LIST: &str = "https://vtc.example.org/status/revocation";

/// A community whose DID is a `did:key` it signs with, returned as a [`Party`] so a test can
/// issue the membership credentials it issues — and with its revocation list in place.
async fn credential_community(bx: Arc<InProcessBox>) -> (TestVtc, Party) {
    let p = Party::new();
    let signer = Arc::new(vtc_service::credentials::LocalSigner::new(
        p.did.clone(),
        p.secret.clone(),
    ));
    let tv = TestVtc::builder()
        .vtc_did(p.did.clone())
        .with_signers(true)
        .with_credential_signer(signer)
        .with_audit(true)
        .with_elections(
            VotingConfig {
                trusted_ballot_boxes: vec![TrustedBallotBox {
                    did: BOX.into(),
                    operator: "Independent Ballots Ltd".into(),
                    same_operator: false,
                }],
                ..Default::default()
            },
            bx,
        )
        .build()
        .await;
    vtc_service::status_list::ensure_initial(
        &tv.state.status_lists_ks,
        vtc_service::status_list::StatusPurpose::Revocation,
        OWN_LIST.into(),
    )
    .await
    .unwrap();
    (tv, p)
}

/// A manifest of `community`'s whose roll is the holders of a membership credential for
/// `member_of`.
fn credential_manifest(id: &str, community: &str, member_of: &str) -> Value {
    let mut m = manifest(id, false);
    m["community"] = json!(community);
    m["roll"] = json!({ "rule": "credential", "memberOf": member_of });
    m
}

/// A membership credential `issuer` issues `subject`, valid for a day, with `status` as its
/// `credentialStatus` where given.
async fn membership_credential(issuer: &Party, subject: &str, status: Option<Value>) -> Value {
    use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
    let now = SystemTime::now();
    let mut vc = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": ["VerifiableCredential", "MembershipCredential"],
        "issuer": issuer.did,
        "validFrom": stamp(now - clock::hours(1)),
        "validUntil": stamp(now + clock::days(1)),
        "credentialSubject": { "id": subject },
    });
    if let Some(s) = status {
        vc["credentialStatus"] = s;
    }
    let proof = DataIntegrityProof::sign(
        &vc,
        &issuer.secret,
        SignOptions::new().with_proof_purpose("assertionMethod"),
    )
    .await
    .expect("sign the credential");
    vc["proof"] = serde_json::to_value(proof).unwrap();
    vc
}

/// A document `from` signs to `recipient`, its payload carrying `from`'s presentation of `vc`
/// bound to the document's own `id` and the recipient (tickets/issue/0.3, show/0.6).
async fn with_presentation(
    from: &Party,
    recipient: &str,
    type_uri: &str,
    mut body: Value,
    vc: &Value,
) -> Value {
    use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
    let mut doc =
        vta_sdk::trust_task_sign::build_unsigned(type_uri, json!({}), &from.did, recipient)
            .expect("build the document");
    let mut vp = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiablePresentation"],
        "holder": from.did,
        "nonce": doc.id,
        "domain": recipient,
        "verifiableCredential": [vc],
    });
    let proof = DataIntegrityProof::sign(
        &vp,
        &from.secret,
        SignOptions::new().with_proof_purpose("authentication"),
    )
    .await
    .expect("sign the presentation");
    vp["proof"] = serde_json::to_value(proof).unwrap();
    body["presentation"] = vp;
    doc.payload = body;
    let key = vta_sdk::trust_task_sign::HolderKey::from_did_key(&from.did, &from.secret_multibase)
        .unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &key)
        .await
        .expect("sign the document");
    serde_json::to_value(doc).unwrap()
}

/// `party`'s claim of a ticket for `b`, presenting `vc` where given.
async fn claim(tv: &TestVtc, party: &Party, b: &Ballot, vc: Option<&Value>) -> (StatusCode, Value) {
    let voter = Voter::generate(&b.params, &mut vti_voting::rand::rngs::OsRng).unwrap();
    let label = format!("voter/{}", b.election.id().as_str());
    let (body, _) = ask(b, &voter, &label);
    claim_body(tv, party, body, vc).await
}

async fn claim_body(
    tv: &TestVtc,
    party: &Party,
    body: Value,
    vc: Option<&Value>,
) -> (StatusCode, Value) {
    let community = tv.state.config.read().await.vtc_did.clone().unwrap();
    match vc {
        Some(vc) => {
            let doc = with_presentation(party, &community, &uri("tickets/issue"), body, vc).await;
            post(tv, &doc).await
        }
        None => call(tv, party, &uri("tickets/issue"), body).await,
    }
}

/// A party admitted as a member of the community: its entry, its record, and a membership
/// credential the community issued it, under a slot of its own revocation list.
async fn member_party(tv: &TestVtc) -> (Party, u32) {
    let p = party_with_role(tv, VtcRole::Member, &[]).await;
    let slot = vtc_service::status_list::with_locked(
        &tv.state.status_lists_ks,
        vtc_service::status_list::StatusPurpose::Revocation,
        |row| {
            vtc_service::status_list::allocate(row)
                .ok_or_else(|| vtc_service::error::AppError::Internal("full".into()))
        },
    )
    .await
    .unwrap();
    let mut rec = vtc_service::members::Member::fresh(p.did.clone());
    rec.status_list_index = Some(slot);
    rec.current_vmc_id = Some(format!("urn:uuid:{}", uuid::Uuid::new_v4()));
    vtc_service::members::store_member(&tv.state.members_ks, &rec)
        .await
        .unwrap();
    (p, slot)
}

async fn flip_own(tv: &TestVtc, slot: u32) {
    vtc_service::status_list::with_locked(
        &tv.state.status_lists_ks,
        vtc_service::status_list::StatusPurpose::Revocation,
        move |row| {
            vtc_service::status_list::flip(row, slot, true)
                .map_err(|e| vtc_service::error::AppError::Internal(e.into()))
        },
    )
    .await
    .unwrap();
}

/// VTI-VOT-026: a credential roll names this community, one of its groups, or a party that is
/// itself an active member holding the community's membership credential — and nothing else,
/// whatever recognises it. Nothing is recorded for a refusal.
#[tokio::test]
async fn vti_vot_026_a_foreign_untrusted_did_is_refused_at_create() {
    let bx = InProcessBox::new();
    let (tv, me) = credential_community(bx.clone()).await;
    let chair = admin(&tv).await;

    let stranger = Party::new();
    let (_, doc) = create(
        &tv,
        &chair,
        credential_manifest("foreign", &me.did, &stranger.did),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_ROLL_UNTRUSTED, "{doc}");

    // A member with no membership credential of the community's is not a member party.
    let plain = member(&tv).await;
    let (_, doc) = create(
        &tv,
        &chair,
        credential_manifest("plain", &me.did, &plain.did),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_ROLL_UNTRUSTED, "{doc}");

    // Nor one whose membership credential the community has revoked.
    let (revoked, slot) = member_party(&tv).await;
    flip_own(&tv, slot).await;
    let (_, doc) = create(
        &tv,
        &chair,
        credential_manifest("revoked", &me.did, &revoked.did),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_ROLL_UNTRUSTED, "{doc}");
    assert!(
        vtc_service::elections::store::all(tv.state.elections.ks())
            .await
            .unwrap()
            .is_empty()
    );

    // The community itself, and a member party, are.
    let (status, doc) = create(&tv, &chair, credential_manifest("own", &me.did, &me.did)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (party, _) = member_party(&tv).await;
    let (status, doc) = create(
        &tv,
        &chair,
        credential_manifest("party", &me.did, &party.did),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(*bx.registered_at.lock().unwrap(), ["0.4", "0.4"]);
}

/// VTI-VOT-025, VTI-VOT-027, VTI-VOT-090: under a roll naming the community, a member who joined
/// after the election was created claims with the community's credential; without one it is
/// told a presentation is required; a second claim is refused; the disclosure names the roll.
#[tokio::test]
async fn vti_vot_025_a_late_joiner_claims_with_the_communitys_credential() {
    let (tv, me) = credential_community(InProcessBox::new()).await;
    let chair = admin(&tv).await;
    let (status, doc) = create(&tv, &chair, credential_manifest("own", &me.did, &me.did)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");

    // Joined after the election was called.
    let late = member(&tv).await;
    let (status, shown) = call(&tv, &late, &uri("show"), json!({ "electionId": "own" })).await;
    assert_eq!(status, StatusCode::OK, "{shown}");
    let rc = &payload(&shown)["disclosure"]["rollCredential"];
    assert_eq!(rc["memberOf"], me.did.as_str());
    assert_eq!(rc["memberOfKind"], "thisCommunity");
    assert_eq!(rc["presenterDisclosed"], true);

    let b = read_election_of(&tv, &late, "own", &me.did).await;
    let (_, doc) = claim(&tv, &late, &b, None).await;
    assert_eq!(
        tt_error_code(&doc),
        ISSUE_ERR_PRESENTATION_REQUIRED,
        "{doc}"
    );

    // A credential the community did not issue proves nothing here.
    let other = Party::new();
    let foreign = membership_credential(&other, &late.did, None).await;
    let (_, doc) = claim(&tv, &late, &b, Some(&foreign)).await;
    assert_eq!(
        tt_error_code(&doc),
        ISSUE_ERR_MEMBERSHIP_NOT_PROVEN,
        "{doc}"
    );
    assert_eq!(payload(&doc)["details"]["reason"], "issuer");

    // Another member's credential is not the signer's.
    let someone = member(&tv).await;
    let theirs = membership_credential(&me, &someone.did, None).await;
    let (_, doc) = claim(&tv, &late, &b, Some(&theirs)).await;
    assert_eq!(payload(&doc)["details"]["reason"], "holder", "{doc}");

    let vmc = membership_credential(&me, &late.did, None).await;
    let (status, doc) = claim(&tv, &late, &b, Some(&vmc)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    // One ticket per subject.
    let (_, doc) = claim(&tv, &late, &b, Some(&vmc)).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_ALREADY_ISSUED, "{doc}");

    // The old claim, which carries no presentation, is pointed at 0.3.
    let voter = Voter::generate(&b.params, &mut vti_voting::rand::rngs::OsRng).unwrap();
    let (body, _) = ask(&b, &voter, "voter/own");
    let (_, doc) = call(
        &tv,
        &someone,
        &format!("{SPEC}vtc/elections/tickets/issue/0.1"),
        body,
    )
    .await;
    assert_eq!(tt_error_code(&doc), "unsupportedVersion", "{doc}");
    // And an old show is too.
    let (_, doc) = call(
        &tv,
        &someone,
        &format!("{SPEC}vtc/elections/show/0.3"),
        json!({ "electionId": "own" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), "unsupportedVersion", "{doc}");

    // A removed member is refused even with a credential not yet expired: the records win.
    let mut rec = vtc_service::members::get_member(&tv.state.members_ks, &someone.did)
        .await
        .unwrap()
        .unwrap();
    rec.removed_at = Some(SystemTime::now());
    vtc_service::members::store_member(&tv.state.members_ks, &rec)
        .await
        .unwrap();
    let (_, doc) = claim(&tv, &someone, &b, Some(&theirs)).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_ELECTION_UNKNOWN, "{doc}");
}

/// VTI-VOT-025 item 4: a credential its status list shows revoked is refused.
#[tokio::test]
async fn vti_vot_025_a_revoked_credential_is_refused() {
    let (tv, me) = credential_community(InProcessBox::new()).await;
    let chair = admin(&tv).await;
    create(&tv, &chair, credential_manifest("own", &me.did, &me.did)).await;
    let alice = member(&tv).await;
    let b = read_election_of(&tv, &alice, "own", &me.did).await;
    let slot = vtc_service::status_list::with_locked(
        &tv.state.status_lists_ks,
        vtc_service::status_list::StatusPurpose::Revocation,
        |row| Ok(vtc_service::status_list::allocate(row).unwrap()),
    )
    .await
    .unwrap();
    let status = json!({
        "type": "BitstringStatusListEntry",
        "statusPurpose": "revocation",
        "statusListIndex": slot.to_string(),
        "statusListCredential": OWN_LIST,
    });
    let vmc = membership_credential(&me, &alice.did, Some(status)).await;
    flip_own(&tv, slot).await;
    let (_, doc) = claim(&tv, &alice, &b, Some(&vmc)).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_MEMBERSHIP_REVOKED, "{doc}");
}

/// VTI-VOT-015 – 017, VTI-VOT-027: an election put to a member party's members is shown and
/// claimed, by anyone but a manager or the party itself, only on a presentation that passes;
/// every other outcome is `electionUnknown`. A list shows it to nobody else, not even a stub;
/// a read's presentation is accepted once.
#[tokio::test]
async fn vti_vot_017_a_non_member_of_a_member_party_election_is_answered_election_unknown() {
    let (tv, me) = credential_community(InProcessBox::new()).await;
    let chair = admin(&tv).await;
    let (party, _) = member_party(&tv).await;
    let (status, doc) = create(
        &tv,
        &chair,
        credential_manifest("merger", &me.did, &party.did),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let b = read_election_of(&tv, &chair, "merger", &me.did).await;

    // A member of the community, who is not the party, neither lists nor reads it.
    let neighbour = member(&tv).await;
    let (_, list) = call(&tv, &neighbour, &uri("list"), json!({})).await;
    assert_eq!(payload(&list)["elections"], json!([]), "{list}");
    let (_, shown) = call(
        &tv,
        &neighbour,
        &uri("show"),
        json!({ "electionId": "merger" }),
    )
    .await;
    assert_eq!(tt_error_code(&shown), SHOW_ERR_ELECTION_UNKNOWN, "{shown}");
    // The party and managers list it.
    let (_, list) = call(&tv, &party, &uri("list"), json!({})).await;
    assert_eq!(payload(&list)["elections"][0]["electionId"], "merger");
    let (_, list) = call(&tv, &chair, &uri("list"), json!({})).await;
    assert_eq!(payload(&list)["elections"][0]["electionId"], "merger");

    // The party's member, unproven, is told nothing — whatever it sends.
    let holder = Party::new();
    let (_, doc) = claim(&tv, &holder, &b, None).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_ELECTION_UNKNOWN, "{doc}");
    let elsewhere = membership_credential(&Party::new(), &holder.did, None).await;
    let (_, doc) = claim(&tv, &holder, &b, Some(&elsewhere)).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_ELECTION_UNKNOWN, "{doc}");
    let (_, doc) = claim(&tv, &neighbour, &b, None).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_ELECTION_UNKNOWN, "{doc}");

    // The party itself sees it, so is told why.
    let (_, doc) = claim(&tv, &party, &b, None).await;
    assert_eq!(
        tt_error_code(&doc),
        ISSUE_ERR_PRESENTATION_REQUIRED,
        "{doc}"
    );

    // Proven, the member reads it — once per document — and claims one ticket.
    let vmc = membership_credential(&party, &holder.did, None).await;
    let read = with_presentation(
        &holder,
        &me.did,
        &uri("show"),
        json!({ "electionId": "merger" }),
        &vmc,
    )
    .await;
    let (status, shown) = post(&tv, &read).await;
    assert_eq!(status, StatusCode::OK, "{shown}");
    assert_eq!(
        payload(&shown)["disclosure"]["rollCredential"]["memberOfKind"],
        "memberParty"
    );
    // The presentation is bound to that read: carried in another, it proves nothing.
    let mut lifted = with_presentation(
        &holder,
        &me.did,
        &uri("show"),
        json!({ "electionId": "merger" }),
        &vmc,
    )
    .await;
    lifted["payload"]["presentation"] = read["payload"]["presentation"].clone();
    let lifted = {
        let mut doc: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(lifted).unwrap();
        doc.proof = None;
        let key = vta_sdk::trust_task_sign::HolderKey::from_did_key(
            &holder.did,
            &holder.secret_multibase,
        )
        .unwrap();
        vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &key)
            .await
            .unwrap();
        serde_json::to_value(doc).unwrap()
    };
    let (_, replayed) = post(&tv, &lifted).await;
    assert_eq!(
        tt_error_code(&replayed),
        SHOW_ERR_ELECTION_UNKNOWN,
        "{replayed}"
    );

    let (status, doc) = claim(&tv, &holder, &b, Some(&vmc)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (_, doc) = claim(&tv, &holder, &b, Some(&vmc)).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_ALREADY_ISSUED, "{doc}");

    // Once the party's own membership is revoked, its members are told nothing, and a manager
    // is told the roll is no longer trusted.
    let slot = vtc_service::members::get_member(&tv.state.members_ks, &party.did)
        .await
        .unwrap()
        .unwrap()
        .status_list_index
        .unwrap();
    flip_own(&tv, slot).await;
    let other = Party::new();
    let theirs = membership_credential(&party, &other.did, None).await;
    let (_, doc) = claim(&tv, &other, &b, Some(&theirs)).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_ELECTION_UNKNOWN, "{doc}");
    let chairs = membership_credential(&party, &chair.did, None).await;
    let (_, doc) = claim(&tv, &chair, &b, Some(&chairs)).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_ROLL_UNTRUSTED, "{doc}");
}

/// VTI-VOT-018: a presentation whose status list cannot be read is the framework's
/// `indeterminate`, retryable, identically whether the election exists, and whatever its roll;
/// nothing is recorded.
#[tokio::test]
async fn vti_vot_018_an_outage_is_the_same_indeterminate_for_an_existing_and_a_missing_election() {
    let (tv, me) = credential_community(InProcessBox::new()).await;
    let chair = admin(&tv).await;
    let (party, _) = member_party(&tv).await;
    create(
        &tv,
        &chair,
        credential_manifest("merger", &me.did, &party.did),
    )
    .await;
    let b = read_election_of(&tv, &chair, "merger", &me.did).await;
    let holder = Party::new();
    let unreachable = json!({
        "type": "BitstringStatusListEntry",
        "statusPurpose": "revocation",
        "statusListIndex": "7",
        "statusListCredential": "https://status.invalid/list",
    });
    let vmc = membership_credential(&party, &holder.did, Some(unreachable)).await;

    let voter = Voter::generate(&b.params, &mut vti_voting::rand::rngs::OsRng).unwrap();
    let (body, _) = ask(&b, &voter, "voter/merger");
    let mut missing = body.clone();
    missing["electionId"] = json!("no-such-election");
    let mut answers = Vec::new();
    for body in [body, missing] {
        let (status, doc) = claim_body(&tv, &holder, body, Some(&vmc)).await;
        assert_eq!(tt_error_code(&doc), "indeterminate", "{doc}");
        assert_eq!(payload(&doc)["retryable"], true, "{doc}");
        answers.push((status, payload(&doc)["details"].clone()));
    }
    assert_eq!(answers[0], answers[1]);
    for id in ["merger", "no-such-election"] {
        let read = with_presentation(
            &holder,
            &me.did,
            &uri("show"),
            json!({ "electionId": id }),
            &vmc,
        )
        .await;
        let (_, doc) = post(&tv, &read).await;
        assert_eq!(tt_error_code(&doc), "indeterminate", "{id}: {doc}");
    }
    assert!(
        vtc_service::elections::store::ticket(tv.state.elections.ks(), "merger", &holder.did)
            .await
            .unwrap()
            .is_none()
    );
}

/// A group of the community's, which issues credentials and has `members`.
async fn group_of(tv: &TestVtc, members: &[&Party]) -> Party {
    let ks = tv.state.directory.ks();
    let group = Party::new();
    let slot = vtc_service::status_list::with_locked(
        &tv.state.status_lists_ks,
        vtc_service::status_list::StatusPurpose::Revocation,
        |row| Ok(vtc_service::status_list::allocate(row).unwrap()),
    )
    .await
    .unwrap();
    let now = SystemTime::now();
    let g: vtc_service::groups::Group = serde_json::from_value(json!({
        "groupId": "grp_eng",
        "groupDid": group.did,
        "signingKeyId": "k",
        "name": "Engineering",
        "joinPolicy": "closed",
        "visibility": "members",
        "showMembers": "members",
        "issuesCredentials": true,
        "authority": { "credentialId": "urn:uuid:a", "validUntil": clock::rfc3339(now + clock::days(30)),
                       "statusListIndex": slot },
        "createdAt": vtc_service::clock::rfc3339(now),
        "updatedAt": vtc_service::clock::rfc3339(now),
    }))
    .unwrap();
    vtc_service::groups::put(ks, &g).await.unwrap();
    for m in members {
        let card = vtc_service::directory::cards::ensure(
            ks,
            &m.did,
            &vtc_service::directory::model::Settings::default(),
            None,
        )
        .await
        .unwrap();
        vtc_service::groups::put_membership(
            ks,
            &vtc_service::groups::Membership {
                group_id: "grp_eng".into(),
                entry_id: card.entry_id.clone(),
                source: "added".into(),
                since: now,
                state: "active".into(),
                credential_id: None,
                credential_valid_until: None,
            },
        )
        .await
        .unwrap();
    }
    group
}

/// VTI-VOT-029: a roll naming a group the community has since deleted is shown only to
/// managers, and every claim is refused — `rollUntrusted` to a manager, `electionUnknown` to
/// anyone else. The group's DID is never read as a party outside the community.
#[tokio::test]
async fn vti_vot_029_a_deleted_groups_election_is_shown_to_managers_only() {
    let (tv, me) = credential_community(InProcessBox::new()).await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let ks = tv.state.directory.ks();
    let others = as_many_as_the_floor_needs_beside_one(&tv).await;
    let group = group_of(
        &tv,
        &std::iter::once(&alice).chain(&others).collect::<Vec<_>>(),
    )
    .await;
    let (status, doc) = create(
        &tv,
        &chair,
        credential_manifest("offsite", &me.did, &group.did),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (_, shown) = call(
        &tv,
        &alice,
        &uri("show"),
        json!({ "electionId": "offsite" }),
    )
    .await;
    let rc = &payload(&shown)["disclosure"]["rollCredential"];
    assert_eq!(rc["memberOfKind"], "communityGroup", "{shown}");
    assert_eq!(rc["memberOfName"], "Engineering");
    let b = read_election_of(&tv, &chair, "offsite", &me.did).await;
    let gmc = membership_credential(&group, &alice.did, None).await;

    // A member outside the group does not see it.
    let bob = member(&tv).await;
    let (_, list) = call(&tv, &bob, &uri("list"), json!({})).await;
    assert_eq!(payload(&list)["elections"], json!([]));

    vtc_service::groups::remove(ks, "grp_eng").await.unwrap();
    let (_, shown) = call(
        &tv,
        &alice,
        &uri("show"),
        json!({ "electionId": "offsite" }),
    )
    .await;
    assert_eq!(tt_error_code(&shown), SHOW_ERR_ELECTION_UNKNOWN, "{shown}");
    let (_, doc) = claim(&tv, &alice, &b, Some(&gmc)).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_ELECTION_UNKNOWN, "{doc}");
    // Presenting the old group's credential does not reach the member-party path.
    let read = with_presentation(
        &alice,
        &me.did,
        &uri("show"),
        json!({ "electionId": "offsite" }),
        &gmc,
    )
    .await;
    let (_, shown) = post(&tv, &read).await;
    assert_eq!(tt_error_code(&shown), SHOW_ERR_ELECTION_UNKNOWN, "{shown}");

    let (status, shown) = call(
        &tv,
        &chair,
        &uri("show"),
        json!({ "electionId": "offsite" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{shown}");
    let chair_gmc = membership_credential(&group, &chair.did, None).await;
    let (_, doc) = claim(&tv, &chair, &b, Some(&chair_gmc)).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_ROLL_UNTRUSTED, "{doc}");
}

/// Two backups of the open election `tv` holds: one, and one with many rows on either side of
/// the elections in the order they are restored, so that importing it takes a while.
async fn small_and_big_backup(
    tv: &TestVtc,
    secrets: &vtc_service::keys::seed_store::PlaintextSecretStore,
) -> [vtc_service::backup::BackupEnvelope; 2] {
    use vtc_service::backup::export_backup;
    let small = export_backup(&tv.state, secrets, RESTORE_PW, false)
        .await
        .unwrap();
    for i in 0..4000 {
        for ks in [&tv.state.join_requests_ks, &tv.state.invitations_ks] {
            ks.insert_raw(format!("bulk:{i}").into_bytes(), vec![b'x'; 64])
                .await
                .unwrap();
        }
    }
    let big = export_backup(&tv.state, secrets, RESTORE_PW, false)
        .await
        .unwrap();
    [small, big]
}

const RESTORE_PW: &str = "election-restore-password";

/// VTI-VOT-022: while one import runs another is refused, so it cannot take down the marker the
/// first needs. One that dies midway leaves its marker, and no ticket is issued until an import
/// completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_import_is_refused_while_one_runs() {
    use vtc_service::backup::{import_backup, import_in_progress};
    use vtc_service::keys::seed_store::PlaintextSecretStore;
    let bx = InProcessBox::new();
    let tv = Arc::new(community(bx.clone()).await);
    tv.state.config.write().await.config_path = tv.data_dir().join("config.toml");
    let chair = admin(&tv).await;
    let bob = member(&tv).await;
    let (status, doc) = create(&tv, &chair, manifest("agm", false)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let secrets = PlaintextSecretStore::new(tv.data_dir());
    let [small, big] = small_and_big_backup(&tv, &secrets).await;
    let b = read_election(&tv, &bob, "agm").await;
    take_ticket(&tv, &bob, &b).await;

    let slow = tokio::spawn({
        let tv = tv.clone();
        async move {
            let secrets = PlaintextSecretStore::new(tv.data_dir());
            import_backup(&tv.state, &secrets, &big, RESTORE_PW, true).await
        }
    });
    while !import_in_progress(&tv.state.config_ks).await.unwrap() {
        tokio::task::yield_now().await;
    }
    let refused = import_backup(&tv.state, &secrets, &small, RESTORE_PW, true)
        .await
        .unwrap_err()
        .to_string();
    assert!(refused.contains("already being imported"), "{refused}");
    // The process dies here.
    assert!(!slow.is_finished());
    slow.abort();
    let _ = slow.await;
    assert!(import_in_progress(&tv.state.config_ks).await.unwrap());
    let (status, _) = ask_again(&tv, &bob, &b).await;
    assert_ne!(status, StatusCode::OK);

    import_backup(&tv.state, &secrets, &small, RESTORE_PW, true)
        .await
        .unwrap();
    assert!(!import_in_progress(&tv.state.config_ks).await.unwrap());
    let (_, doc) = ask_again(&tv, &bob, &b).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_NOT_OPEN, "{doc}");
}

/// An import takes down its own marker only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_election_import_leaves_a_marker_it_did_not_set() {
    use vtc_service::backup::{
        import_backup, import_in_progress, stamp_import_in_progress_for_test,
    };
    use vtc_service::keys::seed_store::PlaintextSecretStore;
    let tv = Arc::new(community(InProcessBox::new()).await);
    tv.state.config.write().await.config_path = tv.data_dir().join("config.toml");
    let secrets = PlaintextSecretStore::new(tv.data_dir());
    let [_, big] = small_and_big_backup(&tv, &secrets).await;
    let slow = tokio::spawn({
        let tv = tv.clone();
        async move {
            let secrets = PlaintextSecretStore::new(tv.data_dir());
            import_backup(&tv.state, &secrets, &big, RESTORE_PW, true).await
        }
    });
    while !import_in_progress(&tv.state.config_ks).await.unwrap() {
        tokio::task::yield_now().await;
    }
    stamp_import_in_progress_for_test(&tv.state.config_ks, SystemTime::now() + clock::days(1))
        .await
        .unwrap();
    assert!(!slow.is_finished());
    assert!(slow.await.unwrap().is_err());
    assert!(import_in_progress(&tv.state.config_ks).await.unwrap());
}

/// VTI-VOT-022: a restore waits for a creation that is asking its ballot box, and lets nothing new
/// start meanwhile. The same election was created since and a ticket taken, which the restore
/// forgets: the creation that waited creates nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_waits_for_an_election_creation_under_way() {
    use vtc_service::backup::{export_backup, import_backup};
    use vtc_service::elections::store;
    use vtc_service::keys::seed_store::PlaintextSecretStore;
    let bx = InProcessBox::new();
    let tv = Arc::new(community(bx.clone()).await);
    tv.state.config.write().await.config_path = tv.data_dir().join("config.toml");
    let chair = Arc::new(admin(&tv).await);
    let bob = member(&tv).await;
    let secrets = PlaintextSecretStore::new(tv.data_dir());
    let backup = export_backup(&tv.state, &secrets, RESTORE_PW, false)
        .await
        .unwrap();
    let m = manifest("agm", false);
    let (first, hold) = creation_under_way(&bx, &tv, &chair, m.clone()).await;
    let (status, doc) = create(&tv, &chair, m.clone()).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let b = read_election(&tv, &bob, "agm").await;
    take_ticket(&tv, &bob, &b).await;
    let restore = tokio::spawn({
        let tv = tv.clone();
        async move {
            let secrets = PlaintextSecretStore::new(tv.data_dir());
            import_backup(&tv.state, &secrets, &backup, RESTORE_PW, true).await
        }
    });
    while !tv.state.elections.restore_pending() {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let (status, doc) = ask_again(&tv, &bob, &b).await;
    assert_ne!(status, StatusCode::OK);
    assert!(doc.to_string().contains("restored from a backup"), "{doc}");
    assert!(!restore.is_finished());
    hold.notify_one();
    let (_, doc) = first.await.unwrap();
    assert_eq!(tt_error_code(&doc), CREATE_ERR_ELECTION_EXISTS, "{doc}");
    restore.await.unwrap().unwrap();
    let ks = tv.state.elections.ks();
    assert!(store::get(ks, "agm").await.unwrap().is_none());

    // Asked again, the ballot box says that it holds it: no ticket.
    let (status, doc) = create(&tv, &chair, m).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (_, doc) = ask_again(&tv, &bob, &b).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_NOT_OPEN, "{doc}");
}

/// A creation of `agm` that waits for its ballot box, and what lets it go on.
async fn creation_under_way(
    bx: &InProcessBox,
    tv: &Arc<TestVtc>,
    chair: &Arc<Party>,
    m: Value,
) -> (
    tokio::task::JoinHandle<(StatusCode, Value)>,
    Arc<tokio::sync::Notify>,
) {
    let hold = Arc::new(tokio::sync::Notify::new());
    *bx.hold_show.lock().unwrap() = Some(hold.clone());
    let creating = tokio::spawn({
        let (tv, chair) = (tv.clone(), chair.clone());
        async move { create(&tv, &chair, m).await }
    });
    while bx.shows.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    (creating, hold)
}

/// VTI-VOT-022: a creation is one act. One a restore waits for is registered and answered as
/// created, and only then does the restore clear it. Asked for again, it is taken back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_creation_under_way_is_finished_before_a_restore_begins() {
    use vtc_service::backup::{export_backup, import_backup};
    use vtc_service::elections::store;
    use vtc_service::keys::seed_store::PlaintextSecretStore;
    let bx = InProcessBox::new();
    let tv = Arc::new(community(bx.clone()).await);
    tv.state.config.write().await.config_path = tv.data_dir().join("config.toml");
    let chair = Arc::new(admin(&tv).await);
    let bob = member(&tv).await;
    let secrets = PlaintextSecretStore::new(tv.data_dir());
    let backup = export_backup(&tv.state, &secrets, RESTORE_PW, false)
        .await
        .unwrap();
    let m = manifest("agm", false);
    let (creating, hold) = creation_under_way(&bx, &tv, &chair, m.clone()).await;
    let restore = tokio::spawn({
        let tv = tv.clone();
        async move {
            let secrets = PlaintextSecretStore::new(tv.data_dir());
            import_backup(&tv.state, &secrets, &backup, RESTORE_PW, true).await
        }
    });
    while !tv.state.elections.restore_pending() {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    hold.notify_one();
    let (status, doc) = creating.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(doc["payload"]["state"], "registered", "{doc}");
    assert_eq!(bx.registered_at.lock().unwrap().len(), 1);
    restore.await.unwrap().unwrap();
    let ks = tv.state.elections.ks();
    assert!(store::get(ks, "agm").await.unwrap().is_none());

    let (status, doc) = create(&tv, &chair, m).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let b = read_election(&tv, &bob, "agm").await;
    refused_a_ticket(&tv, &bob, &b).await;
}

/// An import given up while it waits changes nothing: the creation it waited for stands, and
/// tickets are issued.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_import_given_up_while_it_waits_leaves_a_creation_whole() {
    use vtc_service::backup::{export_backup, import_backup, import_in_progress};
    use vtc_service::keys::seed_store::PlaintextSecretStore;
    let bx = InProcessBox::new();
    let tv = Arc::new(community(bx.clone()).await);
    tv.state.config.write().await.config_path = tv.data_dir().join("config.toml");
    let chair = Arc::new(admin(&tv).await);
    let bob = member(&tv).await;
    let secrets = PlaintextSecretStore::new(tv.data_dir());
    let backup = export_backup(&tv.state, &secrets, RESTORE_PW, false)
        .await
        .unwrap();
    let (creating, hold) = creation_under_way(&bx, &tv, &chair, manifest("agm", false)).await;
    {
        let restore = import_backup(&tv.state, &secrets, &backup, RESTORE_PW, true);
        tokio::pin!(restore);
        while !tv.state.elections.restore_pending() {
            let short = std::time::Duration::from_millis(5);
            assert!(tokio::time::timeout(short, &mut restore).await.is_err());
        }
    }
    assert!(!import_in_progress(&tv.state.config_ks).await.unwrap());
    hold.notify_one();
    let (status, doc) = creating.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{doc}");
    let b = read_election(&tv, &bob, "agm").await;
    take_ticket(&tv, &bob, &b).await;
}

/// A close is one act too: the final head is kept although a restore began to wait meanwhile.
#[tokio::test]
async fn a_close_under_way_keeps_the_final_head_before_a_restore_begins() {
    let bx = InProcessBox::new();
    let (tv, chair, _bob, _b) = voting_open(&bx).await;
    let hold = Arc::new(tokio::sync::Notify::new());
    *bx.hold_close.lock().unwrap() = Some(hold.clone());
    let short = std::time::Duration::from_millis(50);
    let mut closing = Box::pin(close_agm(&tv, &chair));
    while bx.closes.load(Ordering::SeqCst) == 0 {
        assert!(tokio::time::timeout(short, &mut closing).await.is_err());
    }
    let mut restore = Box::pin(tv.state.elections.restore());
    assert!(tokio::time::timeout(short, &mut restore).await.is_err());
    hold.notify_one();
    let (status, doc) = closing.await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let restore = restore.await;
    restore.nothing_replaced();
    drop(restore);
    assert!(record(&tv, "agm").await.final_checkpoint);
}

/// The service signs with the keys it started with. Restored with others, it registers no pending
/// election and creates none until it is restarted.
#[tokio::test]
async fn after_a_restore_with_other_keys_nothing_is_registered_before_the_restart() {
    use vtc_service::backup::{export_backup, import_backup, import_in_progress};
    use vtc_service::keys::seed_store::{PlaintextSecretStore, SecretStore};
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    tv.state.config.write().await.config_path = tv.data_dir().join("config.toml");
    let chair = admin(&tv).await;
    let secrets = PlaintextSecretStore::new(tv.data_dir());
    secrets.set(b"the keys of the backup").await.unwrap();
    bx.lose_registration.store(true, Ordering::SeqCst);
    let (status, doc) = create(&tv, &chair, manifest("agm", false)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let backup = export_backup(&tv.state, &secrets, RESTORE_PW, false)
        .await
        .unwrap();
    secrets.set(b"the keys of the service").await.unwrap();
    bx.lose_registration.store(false, Ordering::SeqCst);
    let sent = bx.registered_at.lock().unwrap().len();

    import_backup(&tv.state, &secrets, &backup, RESTORE_PW, true)
        .await
        .unwrap();
    assert!(!import_in_progress(&tv.state.config_ks).await.unwrap());
    sweep(&tv, SystemTime::now() + clock::minutes(2)).await;
    assert_eq!(bx.registered_at.lock().unwrap().len(), sent);
    let (status, doc) = create(&tv, &chair, manifest("another", false)).await;
    assert_ne!(status, StatusCode::OK);
    assert!(
        doc.to_string().contains("until the service is restarted"),
        "{doc}"
    );
}

/// A ballot box may answer `electionUnknown` with or without the task's name.
#[tokio::test]
async fn an_election_is_created_where_its_ballot_box_says_the_bare_election_unknown() {
    let bx = InProcessBox::new();
    bx.bare_unknown.store(true, Ordering::SeqCst);
    let tv = community(bx).await;
    let chair = admin(&tv).await;
    let (status, doc) = create(&tv, &chair, manifest("agm", false)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
}

/// The `vtc` binary over `config`, with nothing of this process's own configuration.
fn vtc(config: &std::path::Path, args: &[&str]) -> std::process::Command {
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_vtc"));
    c.arg("--config").arg(config).args(args);
    for (k, _) in std::env::vars().filter(|(k, _)| k.starts_with("VTC_") || k == "RUST_LOG") {
        c.env_remove(k);
    }
    c.stdin(std::process::Stdio::null());
    c
}

/// What `cmd` said, and whether it succeeded.
fn said(mut cmd: std::process::Command) -> (bool, String) {
    let out = cmd.output().expect("run vtc");
    let text = [out.stdout, out.stderr].map(|b| String::from_utf8_lossy(&b).into_owned());
    (out.status.success(), text.concat())
}

/// What the secret store of the community `did` holds.
fn key_bundle(did: &str) -> Vec<u8> {
    vtc_service::setup::bundle::bundle_from_raw(did, &[0x11; 32], &[0x22; 32])
        .to_secret_store_bytes()
        .unwrap()
}

/// The host of the community `did`, holding `keys`, where an import stopped midway: its
/// `config.toml`, and its store under `data`.
async fn host_of_an_interrupted_import(did: &str, keys: &[u8]) -> tempfile::TempDir {
    use vtc_service::keys::seed_store::{PlaintextSecretStore, SecretStore};
    use vtc_service::store::keyspaces;
    let host = tempfile::tempdir().unwrap();
    let at = |name: &str| host.path().join(name);
    std::fs::create_dir(at("data")).unwrap();
    // The name the service gives its own file.
    PlaintextSecretStore::with_filename(&at("data"), "secret.plaintext")
        .set(keys)
        .await
        .unwrap();
    std::fs::write(
        at("config.toml"),
        format!(
            "vtc_did = \"{did}\"\npublic_url = \"https://vtc.example.com\"\n[server]\nhost = \"127.0.0.1\"\nport = 0\n[store]\n\
             data_dir = {:?}\n[secrets]\nbackend = \"plaintext\"\n",
            at("data")
        ),
    )
    .unwrap();
    let store_config = vti_common::config::StoreConfig {
        data_dir: at("data"),
    };
    {
        let store = vti_common::store::Store::open(&store_config).unwrap();
        let config_ks = store.keyspace(keyspaces::CONFIG).unwrap();
        vtc_service::backup::stamp_import_in_progress_for_test(&config_ks, SystemTime::now())
            .await
            .unwrap();
        // A row cut short, which nothing could read.
        let acl = store.keyspace(keyspaces::ACL).unwrap();
        acl.insert_raw(b"acl:did:key:zHalf".to_vec(), b"{".to_vec())
            .await
            .unwrap();
        store.persist().await.unwrap();
    }
    host
}

/// What the refusal to start says to do without the backup: the community is emptied, and a link
/// for a first administrator is minted, before it starts.
#[tokio::test]
async fn an_interrupted_import_without_its_election_backup_is_discarded_and_invites_an_admin() {
    let did = Party::new().did;
    let host = host_of_an_interrupted_import(&did, &key_bundle(&did)).await;
    let config = host.path().join("config.toml");
    let (ok, text) = said(vtc(
        &config,
        &["admin", "discard-interrupted-import", "--yes"],
    ));
    assert!(ok && text.contains("vtc admin invite"), "{text}");
    let (ok, text) = said(vtc(&config, &["admin", "invite"]));
    assert!(ok && text.contains("https://vtc.example.com/"), "{text}");
}

/// The recovery an interrupted import prints, followed on the host with the shipped binary: the
/// service refuses to start and says how, the import completes, the service starts, and the
/// restored election issues no second ticket (VTI-VOT-022).
#[tokio::test]
async fn the_printed_recovery_of_an_interrupted_import_restores_the_election() {
    use std::io::BufRead;
    use vtc_service::backup::{export_backup, import_in_progress};
    use vtc_service::keys::seed_store::{PlaintextSecretStore, SecretStore};
    use vtc_service::store::keyspaces;
    let (tv, did) = keyed_community(InProcessBox::new()).await;
    let keys = key_bundle(&did);
    let secrets = PlaintextSecretStore::new(tv.data_dir());
    secrets.set(&keys).await.unwrap();
    let chair = admin(&tv).await;
    let mut m = manifest("agm", false);
    m["community"] = json!(did);
    let (status, doc) = create(&tv, &chair, m).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let backup = export_backup(&tv.state, &secrets, RESTORE_PW, false)
        .await
        .unwrap();

    let host = host_of_an_interrupted_import(&did, &keys).await;
    let at = |name: &str| host.path().join(name);
    let config = at("config.toml");
    std::fs::write(at("backup"), serde_json::to_vec(&backup).unwrap()).unwrap();
    std::fs::write(at("password"), format!("{RESTORE_PW}\n")).unwrap();

    let (ok, text) = said(vtc(&config, &[]));
    assert!(!ok, "{text}");
    assert!(
        text.contains("vtc admin import-backup <FILE>") && !text.contains("cnm "),
        "{text}"
    );

    // Stopped while it wrote the configuration file: neither the service nor the import goes on
    // with what is left of it, cut at the end of a line, where it still parses, or empty. Both
    // say how to put it back.
    let whole = std::fs::read_to_string(&config).unwrap();
    let file = at("backup");
    let again = ["admin", "import-backup", file.to_str().unwrap(), "--yes"];
    for left in [whole.lines().next().unwrap(), "vtc_did = \"did", ""] {
        std::fs::write(at("config.toml.before-import"), &whole).unwrap();
        std::fs::write(&config, left).unwrap();
        for args in [&[][..], &again[..]] {
            let (ok, text) = said(vtc(&config, args));
            assert!(!ok && text.contains("is damaged"), "{left:?}: {text}");
            let at = text.find("`cp ").expect(&text) + 1;
            let command = text[at..].split('`').next().unwrap();
            assert_eq!(std::fs::read_to_string(&config).unwrap(), left);
            if args.is_empty() {
                continue;
            }
            let put_back = std::process::Command::new("sh")
                .args(["-c", command])
                .status()
                .unwrap();
            assert!(put_back.success());
        }
        assert_eq!(std::fs::read_to_string(&config).unwrap(), whole);
    }

    // Step 1. A wrong password changes nothing; without a terminal it does not go ahead unasked.
    let (file, password) = (at("backup"), at("password"));
    let (file, password) = (file.to_str().unwrap(), password.to_str().unwrap());
    let import = ["admin", "import-backup", file, "--password-file"];
    std::fs::write(at("wrong"), "not-the-password-at-all").unwrap();
    let wrong = at("wrong");
    let (ok, text) = said(vtc(
        &config,
        &[&import[..], &[wrong.to_str().unwrap(), "--yes"]].concat(),
    ));
    assert!(!ok, "{text}");
    let (ok, text) = said(vtc(&config, &[&import[..], &[password]].concat()));
    assert!(!ok, "{text}");
    let (ok, text) = said(vtc(&config, &[&import[..], &[password, "--yes"]].concat()));
    assert!(ok && text.contains("Import complete"), "{text}");
    assert!(!text.contains(RESTORE_PW));
    let names = std::fs::read_dir(host.path()).unwrap();
    let left = names
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .find(|name| name.contains("before-import"));
    assert_eq!(left, None, "the copy goes with the completed import");

    // Step 2.
    let mut running = vtc(&config, &[])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut log = String::new();
    let started = std::io::BufReader::new(running.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .any(|l| {
            log.push_str(&l);
            log.push('\n');
            l.contains("DIDComm thread started")
        });
    running.kill().unwrap();
    running.wait().unwrap();
    assert!(started, "{log}");

    let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
        data_dir: at("data"),
    })
    .unwrap();
    assert!(
        !import_in_progress(&store.keyspace(keyspaces::CONFIG).unwrap())
            .await
            .unwrap()
    );
    let config = vtc_service::config::AppConfig::load(Some(config)).unwrap();
    let store = vtc_service::store::at_rest::AtRestStore::offline_from_config(store, &config)
        .await
        .unwrap();
    let agm =
        vtc_service::elections::store::get(&store.keyspace(keyspaces::ELECTIONS).unwrap(), "agm")
            .await
            .unwrap()
            .unwrap();
    assert!(agm.issuance_closed_by_restore.is_some());
    let audit = store
        .keyspace(keyspaces::AUDIT)
        .unwrap()
        .prefix_iter_raw(Vec::<u8>::new())
        .await
        .unwrap();
    for event in ["BackupImported", "issuanceClosedByRestore"] {
        assert!(
            audit
                .iter()
                .any(|(_, v)| String::from_utf8_lossy(v).contains(event)),
            "{event}"
        );
    }

    // VTI-VTC-023: the import that completed, and no refused one, is raised once for the
    // restored administrators. It names the community and none of its members.
    let raised: Vec<Value> = store
        .keyspace(keyspaces::ADMIN_ACTIONS)
        .unwrap()
        .prefix_iter_raw(Vec::<u8>::new())
        .await
        .unwrap()
        .iter()
        .filter_map(|(_, v)| serde_json::from_slice(v).ok())
        .filter(|r: &Value| r["payload"]["command"] == "importBackup")
        .collect();
    assert_eq!(raised.len(), 1, "{raised:?}");
    assert_eq!(raised[0]["category"], "acknowledge");
    assert_eq!(raised[0]["payload"]["dids"], json!([did]));
    assert!(!raised[0].to_string().contains(&chair.did));
}
