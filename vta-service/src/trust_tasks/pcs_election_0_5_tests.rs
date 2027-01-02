//! Elections registered under `voting/election/register/0.5`, whole, through the VTA's own dispatch
//! and against a real ballot box: committed and revealed, withheld, among a small group, and
//! encrypted with trustees who hold the community's ticket count to the crowd floor themselves
//! (CONVENTIONS §10, VTI-VOT-061, 065 – 067). Then every cross of a task version made with
//! `voting/_shared/0.5` and an earlier one with an election of either kind, and the records
//! written before either was known.

use super::*;
use crate::operations::persona::test_fixture::did_key_persona;
use crate::test_support::build_signing_test_app_state;
use std::time::{Duration, SystemTime};
use trust_tasks_rs::TypeUri;
use vta_sdk::trust_task_sign::HolderKey;
use vta_sdk::trust_tasks as uris;
use vti_voting::{
    audit::{self, Evidence, HeadRef, Outcome},
    board::{self, Board},
    commitment,
    election::{Election, ElectionId},
    rand::{SeedableRng, rngs::StdRng},
    registrar::Registrar,
    rule_set::{self, CrowdRules, RuleSet},
    rules::digest_multibase,
    service::{
        BallotBox, Caller as BoxCaller, ElectionVersion, Failure, TaskVersion as BoxVersion,
    },
    steps::ProvenRequests,
    voter::Voter,
};

const CTX: &str = "member";
const ID: &str = "agm-2027";
/// What a digest that is no election's looks like.
const NO_DIGEST: &str = "zQmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";

fn key_of(seed: u8) -> (String, HolderKey) {
    let public = ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes();
    let did = format!(
        "did:key:{}",
        vta_sdk::did_key::ed25519_multibase_pubkey(&public)
    );
    let secret = multibase::encode(multibase::Base::Base58Btc, [seed; 32]);
    (did.clone(), HolderKey::from_did_key(&did, secret).unwrap())
}

/// `payload` as the document `uri` names, signed by `key` as `issuer`.
async fn signed(uri: &str, (issuer, key): &(String, HolderKey), to: &str, payload: Value) -> Value {
    let mut d: TrustTask<Value> = serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": format!("https://trusttasks.org/spec/voting/{uri}"),
        "issuer": issuer,
        "recipient": to,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "payload": payload,
    }))
    .unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut d, key)
        .await
        .unwrap();
    serde_json::to_value(&d).unwrap()
}

/// The signer a trustee document proves, required to be its issuer.
async fn proven(document: &Value) -> String {
    let resolver = vti_common::auth::TrustTaskVmResolver::did_key_only();
    let signer = vti_common::auth::verify_trust_task_issuer(document, &resolver)
        .await
        .expect("signed");
    assert_eq!(document["issuer"], signer.as_str());
    signer
}

async fn prove(entries: &[Value]) -> ProvenRequests {
    let resolver = &vti_common::auth::TrustTaskVmResolver::did_key_only();
    ProvenRequests::prove(entries, |r| async move {
        vti_common::auth::verify_trust_task_issuer(&r, resolver)
            .await
            .ok()
    })
    .await
}

fn ok(out: &TrustTaskOutcome) -> Value {
    let b: Value = serde_json::from_slice(&out.body).expect("JSON");
    assert!(out.status.is_success(), "expected success, got {b}");
    b["payload"].clone()
}

/// The refusal's code.
fn code(out: &TrustTaskOutcome) -> String {
    let b: Value = serde_json::from_slice(&out.body).expect("JSON");
    let code = b.pointer("/payload/code").and_then(Value::as_str);
    code.unwrap_or_else(|| panic!("expected a refusal, got {b}"))
        .to_string()
}

fn message(out: &TrustTaskOutcome) -> String {
    String::from_utf8_lossy(&out.body).into_owned()
}

/// The VTA, called through the dispatch every client's document goes through.
struct Vta {
    state: AppState,
    auth: AuthClaims,
    did: String,
    _dir: tempfile::TempDir,
}

impl Vta {
    async fn new() -> Self {
        let (state, dir) = build_signing_test_app_state().await;
        crate::contexts::create_context(&state.contexts_ks, CTX, CTX)
            .await
            .unwrap();
        let did = state.config.read().await.vta_did.clone().unwrap();
        Self {
            state,
            auth: crate::test_support::super_admin_claims(),
            did,
            _dir: dir,
        }
    }

    async fn send(&self, uri: &str, payload: Value) -> TrustTaskOutcome {
        let ty: TypeUri = uri.parse().unwrap();
        let mut d = TrustTask::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()), ty, payload);
        d.issuer = Some(self.auth.did.clone());
        d.recipient = Some(self.did.clone());
        d.issued_at = Some(vta_sdk::tt_time::stamp(crate::clock::now()));
        d.extra.insert("idempotencyKey".into(), json!(d.id));
        crate::test_support::sign_as_test_admin(&mut d);
        super::super::dispatch_trust_task_core(
            &self.state,
            &self.auth,
            &serde_json::to_vec(&d).unwrap(),
            super::super::transport::TransportConfidentiality::EndToEnd,
        )
        .await
    }

    async fn persona(&self, label: &str) -> String {
        let s = &self.state;
        did_key_persona(
            &s.keys_ks,
            &s.internal_ks,
            &s.contexts_ks,
            &s.acl_ks,
            &s.key_engine,
            &s.audit_sink,
            CTX,
            label,
        )
        .await
        .did
    }

    /// The one record of kind `prefix`, as it is on disk.
    async fn stored(&self, prefix: &str) -> (String, Value) {
        let rows = self.state.pcs_engine_ks.prefix_iter_raw(prefix).await;
        let (k, v) = rows.unwrap().into_iter().next().expect("a record");
        (
            String::from_utf8(k.to_vec()).unwrap(),
            serde_json::from_slice(&v).unwrap(),
        )
    }
}

/// An election and the ballot box it runs on.
struct Vote {
    community: (String, HolderKey),
    ballot_box: (String, HolderKey),
    manifest: Value,
    rules: RuleSet,
    digest: [u8; 32],
    reg: Registrar,
    bb: BallotBox,
    rng: StdRng,
}

/// An open manifest, with a title, which only its projection's digest leaves out.
fn open() -> Value {
    let now = crate::clock::now();
    let t = |d: SystemTime| crate::clock::rfc3339_secs(d);
    json!({
        "electionId": ID, "community": key_of(43).0,
        "title": "Annual general meeting",
        "questions": [{ "key": "budget", "type": "choice", "text": "Approve the budget?",
            "options": [{ "key": "yes", "label": "Yes" }, { "key": "no", "label": "No" }],
            "minSelections": 1, "maxSelections": 1, "optional": false }],
        "secrecy": "open", "roll": { "rule": "members" },
        "registrationOpensAt": t(now - crate::clock::days(2)),
        "votingOpensAt": t(now - Duration::from_hours(1)),
        "votingClosesAt": t(now + crate::clock::days(1)),
        "revote": "replace",
        "board": { "visibility": "public", "auditors": [] },
        "ballotBox": key_of(41).0,
        "binding": false, "allowEarlyClose": true, "resultsBeforeClose": false,
        "textReleaseThreshold": 10,
    })
}

/// The same without any text: its projection is itself.
fn textless() -> Value {
    let mut m = open();
    m.as_object_mut().unwrap().remove("title");
    m["questions"] = json!([{ "key": "budget", "type": "choice",
        "options": [{ "key": "yes" }, { "key": "no" }],
        "minSelections": 1, "maxSelections": 1, "optional": false }]);
    m
}

fn small(mut m: Value) -> Value {
    m["smallGroup"] = json!(true);
    m
}

fn sealed(mut m: Value, trustees: &[String]) -> Value {
    m["secrecy"] = json!("sealed");
    m["trustees"] = json!({ "dids": trustees, "threshold": 2 });
    m
}

impl Vote {
    /// Registered under 0.5 with `floor`, or before it with none.
    fn new(manifest: Value, floor: Option<u64>) -> Self {
        let rules = match floor {
            Some(f) => RuleSet::V0_5(CrowdRules::registered(&manifest, f).unwrap()),
            None => RuleSet::Earlier,
        };
        let digest = rule_set::election_digest(&rules, &manifest).unwrap();
        let ballot_box = key_of(41);
        let mut rng = StdRng::seed_from_u64(0xE5);
        let mut v = Self {
            community: key_of(43),
            manifest,
            rules,
            digest,
            reg: Registrar::generate(&key_of(43).0, &mut rng).unwrap(),
            bb: BallotBox::new(&ballot_box.0),
            ballot_box,
            rng,
        };
        let mut p = json!({ "community": v.community.0, "manifest": v.manifest,
            "manifestDigest": digest_multibase(&digest), "parameters": v.params() });
        let version = match floor {
            Some(f) => {
                p["crowdFloor"] = json!(f);
                ElectionVersion::V0_5
            }
            None => ElectionVersion::V0_4,
        };
        v.bb.register_at(version, &v.community.0, &p, before())
            .unwrap();
        v
    }

    fn election(&self) -> Election {
        Election::new(&self.community.0, ElectionId::new(ID).unwrap(), self.digest).unwrap()
    }

    fn params(&self) -> Value {
        let key = self.reg.public_text(&self.election()).unwrap();
        json!({ "suite": "ps-ddh-bls12381", "votingKey": key })
    }

    fn sel(&self, extra: Value) -> Value {
        let mut p = json!({ "community": self.community.0, "electionId": ID });
        p.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        p
    }

    /// A voter's request to the VTA.
    fn ask(&self, extra: Value) -> Value {
        let mut p = json!({ "contextId": CTX, "community": self.community.0 });
        p.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        p
    }

    fn register(&self, extra: Value) -> Value {
        let mut p = self.ask(json!({ "parameters": self.params(), "manifest": self.manifest }));
        p.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        p
    }

    fn ballot(&self, choice: &str) -> Value {
        json!({ "electionId": ID, "manifestDigest": digest_multibase(&self.digest),
                "answers": [{ "question": "budget", "choice": [choice] }] })
    }

    fn vote(&self, choice: &str) -> Value {
        self.register(json!({ "ballot": self.ballot(choice) }))
    }

    /// The community answers the VTA's ticket request, and the VTA takes the ticket.
    async fn ticket(&mut self, vta: &Vta, registered: &Value) {
        assert_eq!(
            registered["manifestDigest"],
            digest_multibase(&self.digest),
            "registered under the election's own digest"
        );
        let id = registered["request"]["id"].as_str().unwrap();
        let id = vti_vetting_pcs::scheme::point_from_text(id).unwrap();
        let request = &registered["request"]["request"];
        let request = vti_vetting_pcs::issuer::request_from_value(request).unwrap();
        let e = self.election();
        let pre = self.reg.issue_ticket(&e, &id, &request, &mut self.rng);
        let pre = vti_vetting_pcs::scheme::enc(&pre.unwrap()).unwrap();
        let accept = self.ask(json!({ "electionId": ID, "parameters": self.params(),
            "response": { "electionId": ID, "label": format!("voter/{ID}"), "preCredential": pre } }));
        ok(&vta.send(uris::TASK_VTA_PCS_VOTER_ACCEPT_0_1, accept).await);
    }

    /// Someone else's cast, by a voter of another VTA.
    fn other_voter(&mut self, choice: &str) {
        let (params, e) = (self.reg.params(&self.election()), self.election());
        let voter = Voter::generate(&params, &mut self.rng).unwrap();
        let (req, state) = voter.ticket_request(&params, &e, &mut self.rng).unwrap();
        let id = voter.id(&params).unwrap();
        let pre = self.reg.issue_ticket(&e, &id, &req, &mut self.rng).unwrap();
        let ticket = voter.accept_ticket(&params, &e, &pre, state).unwrap();
        let cast = voter
            .cast_wire(&params, &ticket, &self.ballot(choice), &mut self.rng)
            .unwrap();
        let p = self.sel(json!({ "cast": cast }));
        self.bb
            .cast_at(BoxVersion::V0_5, &p, None, crate::clock::now())
            .unwrap();
    }

    /// Post a cast document as the ballot box takes it, by the version it names; its signed answer.
    async fn cast(&mut self, document: &Value) -> Value {
        let now = crate::clock::now();
        let p = &document["payload"];
        let ty = document["type"].as_str().unwrap();
        let (uri, answer) = if ty.ends_with("ballot/cast/0.2#request") {
            let a = self.bb.cast_at(BoxVersion::V0_5, p, None, now);
            ("ballot/cast/0.2#response", a)
        } else if ty.ends_with("ballot/cast/0.1#request") {
            ("ballot/cast/0.1#response", self.bb.cast(p, now))
        } else {
            assert!(ty.contains("ballot/cast-encrypted/0.1"), "{ty}");
            let a = self.bb.cast_encrypted(p, now);
            ("ballot/cast-encrypted/0.1#response", a)
        };
        let to = document["issuer"].as_str().unwrap();
        signed(uri, &self.ballot_box, to, answer.unwrap()).await
    }

    fn close(&mut self) {
        let p = self.sel(json!({}));
        self.bb
            .close_at(BoxVersion::V0_5, &self.community.0, &p, crate::clock::now())
            .unwrap();
    }

    /// The community's signed count, as `ticketsIssued` says.
    async fn count_of(&self, tickets: u64) -> Value {
        let p = self.sel(json!({ "manifestDigest": digest_multibase(&self.digest),
                                 "ticketsIssued": tickets }));
        signed(
            "election/ticket-count/0.1",
            &self.community,
            &self.ballot_box.0,
            p,
        )
        .await
    }

    async fn count(&mut self, tickets: u64) -> Value {
        let request = self.count_of(tickets).await;
        let now = crate::clock::now();
        self.bb
            .ticket_count(&self.community.0, &request, now)
            .unwrap();
        request
    }

    fn entries(&mut self) -> Vec<Value> {
        let q = self.sel(json!({ "from": 0, "limit": 1000 }));
        let who = BoxCaller::Did(&self.community.0);
        let now = crate::clock::now();
        let read = self.bb.board_read_at(BoxVersion::V0_5, who, &q, now);
        let read = read.unwrap();
        let entries = read["entries"].as_array().unwrap().iter();
        entries.map(|e| e["entry"].clone()).collect()
    }

    fn result(&mut self) -> Result<Value, Failure> {
        let q = self.sel(json!({}));
        let now = crate::clock::now();
        let r = self
            .bb
            .result_at(BoxVersion::V0_5, BoxCaller::Anonymous, &q, now)?;
        Ok(r["result"].clone())
    }

    /// What `vti_voting`'s audit makes of the published board.
    async fn audited(&mut self, tickets: u64) -> Outcome {
        let entries = self.entries();
        let board = board_of(&entries);
        let result = self.result().ok();
        audit::outcome(Evidence {
            rules: self.rules,
            manifest: &self.manifest,
            params: &self.reg.params(&self.election()),
            entries: &entries,
            head: HeadRef {
                tree_size: entries.len() as u64,
                root: board.root(entries.len()).unwrap(),
            },
            checkpoints: &[],
            result: result.as_ref(),
            tickets_issued: Some(tickets),
            proven: &prove(&entries).await,
        })
        .expect("the board holds")
    }

    /// A head of `entries` as the ballot box signs one, whatever they are.
    async fn head_of(&self, entries: &[Value]) -> Value {
        let root = board_of(entries).root(entries.len()).unwrap();
        let p = json!({ "head": { "electionId": ID, "treeSize": entries.len(),
            "rootHash": digest_multibase(&root), "issuedAt": vta_sdk::tt_time::now_rfc3339_secs() } });
        signed(
            "board/head/0.2#response",
            &self.ballot_box,
            &self.community.0,
            p,
        )
        .await
    }

    /// Ask the VTA to check `receipt` against the board `entries` make, with the committed entry
    /// at its position and, if there is one, the reveal of it.
    async fn check(&self, vta: &Vta, receipt: &Value, entries: &[Value]) -> TrustTaskOutcome {
        let at = receipt["payload"]["leafIndex"].as_u64().unwrap() as usize;
        let mut p = self.ask(json!({ "electionId": ID, "receipt": receipt,
            "checkpoint": self.head_of(entries).await, "inclusion": path(entries, at) }));
        if entries[at]["kind"] == "committedCast" {
            p["entry"] = entries[at].clone();
        }
        let of = |e: &Value| e["kind"] == "revealedCast" && e["leafIndex"] == at;
        if let Some(r) = entries.iter().position(of) {
            p["reveal"] = entries[r].clone();
            p["revealInclusion"] = path(entries, r);
        }
        vta.send(uris::TASK_VTA_PCS_VOTER_RECEIPT_0_2, p).await
    }
}

fn before() -> SystemTime {
    crate::clock::now() - Duration::from_hours(2)
}

fn canonical(e: &Value) -> Vec<u8> {
    serde_json_canonicalizer::to_vec(e).unwrap()
}

fn board_of(entries: &[Value]) -> Board {
    let mut b = Board::new();
    for e in entries {
        b.append(&canonical(e));
    }
    b
}

/// The audit path of entry `at`, as `voting/board/inclusion` answers it.
fn path(entries: &[Value], at: usize) -> Value {
    let hash = |h: &[u8; 32]| json!(digest_multibase(h));
    let p = board_of(entries)
        .inclusion_proof(at, entries.len())
        .unwrap();
    json!({ "leafIndex": at, "treeSize": entries.len(),
            "entryHash": hash(&board::leaf_hash(&canonical(&entries[at]))),
            "path": p.iter().map(hash).collect::<Vec<_>>() })
}

fn choices(result: &Value) -> Value {
    result["questions"][0]["choice"].clone()
}

// ---------------------------------------------------------------------------------------------
// A voter
// ---------------------------------------------------------------------------------------------

/// VTI-VOT-061: every cast this voter's VTA built can be checked, committed and revealed, the one
/// counted and the one it replaced, and one whose answer was lost.
#[tokio::test]
async fn an_open_election_is_cast_committed_revealed_and_checked_through_the_vta() {
    let vta = Vta::new().await;
    let mut v = Vote::new(open(), Some(10));
    let registered = ok(&vta
        .send(uris::TASK_VTA_PCS_VOTER_REGISTER_0_6, v.register(json!({})))
        .await);
    v.ticket(&vta, &registered).await;

    // Three casts are built. The second answer is lost: the voter asks again and sends the third.
    let mut casts = Vec::new();
    for choice in ["no", "yes", "yes"] {
        let a = ok(&vta.send(uris::TASK_VTA_PCS_VOTE_0_6, v.vote(choice)).await);
        assert_eq!(
            a["castDocument"]["type"],
            "https://trusttasks.org/spec/voting/ballot/cast/0.2#request"
        );
        casts.push(a["castDocument"].clone());
    }
    let first = v.cast(&casts[0]).await;
    let last = v.cast(&casts[2]).await;
    assert_eq!(last["payload"]["outcome"], "replaced");
    // The lost one reaches the ballot box after all, late, and is the one that counts.
    let late = v.cast(&casts[1]).await;
    for _ in 0..8 {
        v.other_voter("no");
    }

    // The receipt alone says nothing the VTA can recognise; with the entry it does.
    let keep = |receipt: &Value, entry: Option<&Value>| {
        let mut p = v.ask(json!({ "electionId": ID, "receipt": receipt }));
        if let Some(e) = entry {
            p["entry"] = e.clone();
        }
        p
    };
    let bare = vta
        .send(uris::TASK_VTA_PCS_VOTER_RECEIPT_0_2, keep(&first, None))
        .await;
    assert_eq!(code(&bare), "vta/pcs/voter/receipt:receiptInvalid");
    assert!(message(&bare).contains("`entry`"), "says what is missing");
    let kept = vta
        .send(
            uris::TASK_VTA_PCS_VOTER_RECEIPT_0_2,
            keep(&first, Some(&first["payload"]["entry"])),
        )
        .await;
    assert_eq!(ok(&kept)["status"], "kept");
    // Another voter's entry, though the ballot box holds it at another place, is not this one's.
    v.close();
    let entries = v.entries();
    let theirs = entries.len() - 2;
    assert_eq!(entries[theirs]["kind"], "committedCast");
    let mut p = first["payload"].clone();
    p["leafIndex"] = json!(theirs);
    p["entryHash"] = path(&entries, theirs)["entryHash"].clone();
    p["entry"] = entries[theirs].clone();
    let stranger = signed(
        "ballot/cast/0.2#response",
        &v.ballot_box,
        "did:key:z6MkX",
        p,
    )
    .await;
    let mut ask = v.ask(json!({ "electionId": ID, "receipt": stranger }));
    ask["entry"] = entries[theirs].clone();
    let out = vta.send(uris::TASK_VTA_PCS_VOTER_RECEIPT_0_2, ask).await;
    assert_eq!(code(&out), "vta/pcs/voter/receipt:receiptInvalid");

    // Nor does this voter's own entry speak for a receipt that names another.
    let mut ask = v.ask(json!({ "electionId": ID, "receipt": stranger }));
    ask["entry"] = entries[1].clone();
    let out = vta.send(uris::TASK_VTA_PCS_VOTER_RECEIPT_0_2, ask).await;
    assert_eq!(code(&out), "vta/pcs/voter/receipt:receiptInvalid");

    // Closed and not yet counted: included, and nothing revealed.
    for r in [&first, &last, &late] {
        assert_eq!(ok(&v.check(&vta, r, &entries).await)["status"], "included");
    }
    assert!(!entries.iter().any(|e| e["kind"] == "revealedCast"));

    v.count(12).await;
    let entries = v.entries();
    for r in [&first, &last, &late] {
        assert_eq!(ok(&v.check(&vta, r, &entries).await)["status"], "revealed");
    }
    assert_eq!(choices(&v.result().unwrap()), json!({ "yes": 1, "no": 8 }));
    assert!(matches!(v.audited(12).await, Outcome::Tallied(t) if t.ballots_counted == 9));

    // Every receipt is kept, for the check against the community's head (VTI-VOT-053).
    let list = v.ask(json!({ "electionId": ID }));
    let list = ok(&vta
        .send(uris::TASK_VTA_PCS_VOTER_RECEIPTS_LIST_0_1, list)
        .await);
    assert_eq!(list["receipts"], json!([first, last, late]));
}

/// receipt/0.2 item 8: a cast revealed as another is `revealMismatch`, with what shows it kept; one
/// the head does not show revealed is `notIncluded`. A ballot box signs all of these heads.
#[tokio::test]
async fn a_dishonest_reveal_is_found_and_kept() {
    let vta = Vta::new().await;
    let mut v = Vote::new(open(), Some(10));
    let registered = ok(&vta
        .send(uris::TASK_VTA_PCS_VOTER_REGISTER_0_6, v.register(json!({})))
        .await);
    v.ticket(&vta, &registered).await;
    let voted = ok(&vta.send(uris::TASK_VTA_PCS_VOTE_0_6, v.vote("yes")).await);
    let receipt = v.cast(&voted["castDocument"]).await;
    v.other_voter("no");
    v.close();
    v.count(10).await;
    let honest = v.entries();
    let of = |i: u64| {
        let same = |e: &Value| e["kind"] == "revealedCast" && e["leafIndex"] == i;
        honest.iter().position(same).unwrap()
    };
    let (mine, theirs) = (of(1), of(2));

    // Another ballot in the reveal, another nonce, and another voter's whole cast.
    let mut ballot = honest.clone();
    ballot[mine]["cast"]["ballot"]["answers"][0]["choice"] = json!(["no"]);
    let mut nonce = honest.clone();
    nonce[mine]["nonce"] = honest[theirs]["nonce"].clone();
    let mut swapped = honest.clone();
    swapped[mine]["cast"] = honest[theirs]["cast"].clone();
    for (what, wrong) in [("ballot", ballot), ("nonce", nonce), ("cast", swapped)] {
        let out = v.check(&vta, &receipt, &wrong).await;
        assert_eq!(ok(&out)["status"], "revealMismatch", "{what}");
    }
    let shown = kept(&vta, &v).await;
    assert_eq!(shown.len(), 3);
    for o in &shown {
        assert_eq!(o["entry"], honest[1], "the commitment it signed for");
        assert_eq!(o["reveal"]["kind"], "revealedCast");
        assert!(o.get("revealInclusion").is_some() && o.get("checkpoint").is_some());
    }
    // A cast that opens the commitment and is another than was built: the ballot box replaced the
    // cast as it took it, and signed for its own under this voter's tag.
    let mut own = honest.clone();
    own[mine]["cast"]["ballot"]["answers"][0]["choice"] = json!(["no"]);
    let nonce = commitment::Nonce::from_text(own[mine]["nonce"].as_str().unwrap()).unwrap();
    own[1]["commitment"] = json!(commitment::commit(&own[mine]["cast"], &nonce).unwrap());
    commitment::check_reveal(1, &own[1], &own[mine]).expect("it does open");
    let mut p = receipt["payload"].clone();
    p["entryHash"] = path(&own, 1)["entryHash"].clone();
    p["entry"] = own[1].clone();
    let to = voted["castDocument"]["issuer"].as_str().unwrap();
    let lying = signed("ballot/cast/0.2#response", &v.ballot_box, to, p).await;
    assert_eq!(
        ok(&v.check(&vta, &lying, &own).await)["status"],
        "revealMismatch"
    );

    // However many heads omit the cast after that, what shows the mismatches stays.
    let max = crate::operations::pcs_voter::MAX_OMISSIONS_PER_CAST;
    for _ in 0..=max {
        let p = v.ask(
            json!({ "electionId": ID, "receipt": receipt, "entry": honest[1],
            "checkpoint": v.head_of(&honest[..1]).await, "inclusion": path(&honest, 1) }),
        );
        let out = vta.send(uris::TASK_VTA_PCS_VOTER_RECEIPT_0_2, p).await;
        assert_eq!(ok(&out)["status"], "notIncluded");
    }
    let mine_kept: Vec<_> = kept(&vta, &v)
        .await
        .into_iter()
        .filter(|o| o["entry"] == honest[1])
        .collect();
    let mismatches = mine_kept.iter().filter(|o| o["mismatch"] == true).count();
    assert_eq!((mismatches, mine_kept.len()), (3, 3 + max));

    // The reveal shown is not in the head the ballot box signed.
    let at = 1;
    let ask = |head: Value, reveal: &Value, proof: Value| {
        v.ask(
            json!({ "electionId": ID, "receipt": receipt, "entry": honest[at],
            "checkpoint": head, "inclusion": path(&honest, at),
            "reveal": reveal, "revealInclusion": proof }),
        )
    };
    let mut absent = honest[mine].clone();
    absent["nonce"] = honest[theirs]["nonce"].clone();
    let p = ask(v.head_of(&honest).await, &absent, path(&honest, mine));
    let out = vta.send(uris::TASK_VTA_PCS_VOTER_RECEIPT_0_2, p).await;
    assert_eq!(ok(&out)["status"], "notIncluded");
    // A path for another board, and an entry that is no reveal, prove nothing either way.
    for (reveal, proof) in [
        (&honest[mine], path(&honest[..=mine], mine)),
        (&honest[0], path(&honest, 0)),
    ] {
        let p = ask(v.head_of(&honest).await, reveal, proof);
        let out = vta.send(uris::TASK_VTA_PCS_VOTER_RECEIPT_0_2, p).await;
        assert_eq!(code(&out), "vta/pcs/voter/receipt:evidenceInvalid");
    }
    // A reveal without what it is checked by.
    let mut p = ask(v.head_of(&honest).await, &honest[mine], path(&honest, mine));
    p.as_object_mut().unwrap().remove("entry");
    let out = vta.send(uris::TASK_VTA_PCS_VOTER_RECEIPT_0_2, p).await;
    assert_eq!(code(&out), "malformedRequest");
    // And the honest board holds.
    let out = v.check(&vta, &receipt, &honest).await;
    assert_eq!(ok(&out)["status"], "revealed");
}

/// A ballot box that drops a revote and answers it with the first cast's place on the board has not
/// counted it: `revealMismatch` where the board commits, `notIncluded` where it holds the cast. One
/// that answers a second cast of the same ballot, or the same cast again, so is honest.
#[tokio::test]
async fn a_revote_answered_with_the_cast_before_it_is_not_called_counted() {
    for (floor, included, says) in [
        (Some(10), "included", "revealMismatch"),
        (None, "notIncluded", "notIncluded"),
    ] {
        let vta = Vta::new().await;
        let mut v = Vote::new(open(), floor);
        let named = json!({ "manifestDigest": digest_multibase(&v.digest) });
        let registered = ok(&vta
            .send(uris::TASK_VTA_PCS_VOTER_REGISTER_0_6, v.register(named))
            .await);
        v.ticket(&vta, &registered).await;
        let mut casts = Vec::new();
        for choice in ["no", "no", "yes"] {
            let a = ok(&vta.send(uris::TASK_VTA_PCS_VOTE_0_6, v.vote(choice)).await);
            casts.push(a["castDocument"].clone());
        }
        let first = v.cast(&casts[0]).await;
        let resent = v.cast(&casts[0]).await;
        let same = v.cast(&casts[1]).await;
        for r in [&resent, &same] {
            assert_eq!(r["payload"]["outcome"], "alreadyCounted");
            assert_eq!(r["payload"]["entryHash"], first["payload"]["entryHash"]);
        }
        // The third never reaches the board.
        let uri = "ballot/cast/0.2#response";
        let answer = first["payload"].clone();
        let to = casts[2]["issuer"].as_str().unwrap();
        let dropped = signed(uri, &v.ballot_box, to, answer.clone()).await;
        let nobodys = signed(uri, &v.ballot_box, "did:key:z6MkX", answer).await;
        for _ in 0..9 {
            v.other_voter("no");
        }
        v.close();
        let entries = v.entries();
        // Until it is revealed, a commitment does not say which cast it is of.
        let out = v.check(&vta, &dropped, &entries).await;
        assert_eq!(ok(&out)["status"], included);
        if floor.is_some() {
            v.count(12).await;
        }
        let entries = v.entries();
        let honest = if floor.is_some() {
            "revealed"
        } else {
            "included"
        };
        for r in [&first, &resent, &same] {
            assert_eq!(ok(&v.check(&vta, r, &entries).await)["status"], honest);
        }
        let before = kept(&vta, &v).await.len();
        assert_eq!(ok(&v.check(&vta, &dropped, &entries).await)["status"], says);
        let kept = kept(&vta, &v).await;
        assert!(kept.len() > before);
        assert_eq!(kept.last().unwrap()["recipient"], to, "says whose it was");
        let out = v.check(&vta, &nobodys, &entries).await;
        assert_eq!(code(&out), "vta/pcs/voter/receipt:receiptInvalid");
        assert_eq!(choices(&v.result().unwrap()), json!({ "yes": 0, "no": 10 }));
    }
}

async fn kept(vta: &Vta, v: &Vote) -> Vec<Value> {
    let casts =
        crate::operations::pcs_voter::casts_as_stored(&vta.state, CTX, &v.community.0, ID).await;
    casts["omissions"].as_array().cloned().unwrap_or_default()
}

/// VTI-VOT-066: below the floor nothing is revealed, and the voter can still show their cast was
/// taken.
#[tokio::test]
async fn a_withheld_election_still_answers_the_voters_receipt() {
    let vta = Vta::new().await;
    let mut v = Vote::new(open(), Some(10));
    let registered = ok(&vta
        .send(uris::TASK_VTA_PCS_VOTER_REGISTER_0_6, v.register(json!({})))
        .await);
    v.ticket(&vta, &registered).await;
    let voted = ok(&vta.send(uris::TASK_VTA_PCS_VOTE_0_6, v.vote("yes")).await);
    let receipt = v.cast(&voted["castDocument"]).await;
    v.close();
    v.count(9).await;
    assert_eq!(v.result().unwrap_err().local, "notTallied");
    let entries = v.entries();
    assert!(!entries.iter().any(|e| e["kind"] == "revealedCast"));
    let out = v.check(&vta, &receipt, &entries).await;
    assert_eq!(ok(&out)["status"], "included");
    assert!(matches!(v.audited(9).await, Outcome::WithheldForGood(_)));
    assert!(kept(&vta, &v).await.is_empty());
}

/// VTI-VOT-067: no small group vote is registered for without the member's own confirmation, at any
/// version, and nothing is kept of an attempt.
#[tokio::test]
async fn a_small_group_vote_needs_the_members_confirmation() {
    let vta = Vta::new().await;
    let mut v = Vote::new(small(open()), Some(2));
    let register = uris::TASK_VTA_PCS_VOTER_REGISTER_0_6;
    let digest = digest_multibase(&v.digest);
    for not_confirmed in [
        json!({}),
        json!({ "smallGroupConfirmed": false }),
        json!({ "manifestDigest": digest }),
    ] {
        for uri in [register, uris::TASK_VTA_PCS_VOTER_REGISTER_0_7] {
            let out = vta.send(uri, v.register(not_confirmed.clone())).await;
            assert_eq!(code(&out), "vta/pcs/voter/register:smallGroupNotConfirmed");
        }
    }
    for older in [
        uris::TASK_VTA_PCS_VOTER_REGISTER_0_5,
        uris::TASK_VTA_PCS_VOTER_REGISTER_0_3,
        uris::TASK_VTA_PCS_VOTER_REGISTER_0_2,
    ] {
        let out = vta.send(older, v.register(json!({}))).await;
        assert_eq!(code(&out), "malformedRequest", "{older}");
    }
    let rows = vta.state.pcs_engine_ks.prefix_iter_raw("voter:").await;
    assert!(rows.unwrap().is_empty(), "nothing was registered for");
    let out = vta.send(uris::TASK_VTA_PCS_VOTE_0_6, v.vote("yes")).await;
    assert_eq!(code(&out), "vta/pcs/vote:notFound");

    let yes = v.register(json!({ "smallGroupConfirmed": true }));
    let registered = ok(&vta.send(register, yes).await);
    // Not even a repeat takes the confirmation as given.
    let out = vta.send(register, v.register(json!({}))).await;
    assert_eq!(code(&out), "vta/pcs/voter/register:smallGroupNotConfirmed");
    v.ticket(&vta, &registered).await;
    // A ticket asked for at 0.6 is voted with at 0.7.
    let voted = ok(&vta.send(uris::TASK_VTA_PCS_VOTE_0_7, v.vote("yes")).await);
    let receipt = v.cast(&voted["castDocument"]).await;
    v.close();
    v.count(2).await;
    let entries = v.entries();
    let out = v.check(&vta, &receipt, &entries).await;
    assert_eq!(ok(&out)["status"], "revealed");
    assert_eq!(choices(&v.result().unwrap()), json!({ "yes": 1, "no": 0 }));
}

/// What the member was shown is kept with the ticket, for checking the vote against it.
#[tokio::test]
async fn the_election_a_ticket_was_taken_for_is_kept_with_its_floor() {
    let vta = Vta::new().await;
    let mut v = Vote::new(open(), Some(10));
    let register = uris::TASK_VTA_PCS_VOTER_REGISTER_0_6;
    let with = |floor: u64| {
        v.register(json!({ "ext": { "org.openvtc.elections": { "crowdFloor": floor } } }))
    };
    // A floor the manifest cannot have is not kept.
    let out = vta.send(register, with(2)).await;
    assert!(String::from_utf8_lossy(&out.body).contains("crowdFloor"));
    // One said later is kept while the ticket is not; another than the one kept is refused.
    ok(&vta.send(register, v.register(json!({}))).await);
    let registered = ok(&vta.send(register, with(25)).await);
    assert_eq!(
        code(&vta.send(register, with(10)).await),
        "vta/pcs/voter/register:electionChanged"
    );
    v.ticket(&vta, &registered).await;
    let list = v.ask(json!({ "electionId": ID }));
    let kept = ok(&vta
        .send(uris::TASK_VTA_PCS_VOTER_RECEIPTS_LIST_0_1, list)
        .await);
    let ext = kept["ext"]["org.openvtc.elections"].as_object().unwrap();
    assert_eq!(ext["manifestDigest"], digest_multibase(&v.digest));
    assert_eq!(ext["crowdFloor"], 25);
    // With them only what a check needs to know of the close (VTI-VOT-053).
    let named: Vec<_> = ext.keys().map(String::as_str).collect();
    assert_eq!(
        named,
        [
            "allowEarlyClose",
            "crowdFloor",
            "manifestDigest",
            "votingClosesAt"
        ]
    );
}

/// The rules come from the manifest at registration and from nowhere else (voter/register/0.6
/// item 4): a digest of neither form is refused, and a vote is held to the one recorded.
#[tokio::test]
async fn the_rules_recorded_at_registration_are_the_ones_a_vote_is_held_to() {
    held_to_the_rules_recorded(
        uris::TASK_VTA_PCS_VOTER_REGISTER_0_6,
        uris::TASK_VTA_PCS_VOTE_0_6,
    )
    .await;
}

#[tokio::test]
async fn the_rules_recorded_are_the_same_at_0_7() {
    held_to_the_rules_recorded(
        uris::TASK_VTA_PCS_VOTER_REGISTER_0_7,
        uris::TASK_VTA_PCS_VOTE_0_7,
    )
    .await;
}

async fn held_to_the_rules_recorded(register: &str, vote: &str) {
    let vta = Vta::new().await;
    let mut v = Vote::new(open(), Some(10));
    let out = vta
        .send(register, v.register(json!({ "manifestDigest": NO_DIGEST })))
        .await;
    assert_eq!(code(&out), "vta/pcs/voter/register:manifestMismatch");
    let named = json!({ "manifestDigest": digest_multibase(&v.digest) });
    let registered = ok(&vta.send(register, v.register(named)).await);
    let (_, record) = vta.stored("voter:").await;
    assert_eq!(record["rules"], serde_json::to_value(v.rules).unwrap());
    // Before a ticket: from 0.6 that is named first.
    assert_eq!(
        code(&vta.send(vote, v.vote("yes")).await),
        "vta/pcs/vote:notFound"
    );
    let mut elsewhere = v.vote("yes");
    elsewhere["manifest"]["questions"][0]["options"][1]["key"] = json!("never");
    assert_eq!(
        code(&vta.send(vote, elsewhere.clone()).await),
        "vta/pcs/vote:notFound"
    );
    let list = v.ask(json!({ "electionId": ID }));
    let list = vta
        .send(uris::TASK_VTA_PCS_VOTER_RECEIPTS_LIST_0_1, list)
        .await;
    assert_eq!(code(&list), "vta/pcs/voter/receipts/list:notFound");
    v.ticket(&vta, &registered).await;
    // Another question is another election. The projection has the manifest's digest and says
    // nothing of what is asked, so it is refused; so is a digest beside the text it is of.
    let with = |m: Value| {
        let mut p = v.vote("yes");
        p["manifest"] = m;
        p
    };
    let projection = rule_set::project(&v.manifest).unwrap();
    let mut beside = v.manifest.clone();
    beside["titleDigest"] = projection["titleDigest"].clone();
    for m in [projection, beside] {
        let out = vta.send(vote, with(m.clone())).await;
        assert_eq!(code(&out), "malformedRequest");
        let mut asked = v.register(json!({ "manifestDigest": digest_multibase(&v.digest) }));
        asked["manifest"] = m;
        let out = vta.send(register, asked).await;
        assert_eq!(code(&out), "malformedRequest");
    }
    let mut other = v.manifest.clone();
    other["questions"][0]["options"][1]["key"] = json!("never");
    assert_eq!(
        code(&vta.send(vote, with(other)).await),
        "vta/pcs/vote:manifestMismatch"
    );
    // A changed manifest and a ballot that agrees with it are still not the election registered.
    let changed = rule_set::election_digest(&v.rules, &elsewhere["manifest"]).unwrap();
    elsewhere["ballot"]["manifestDigest"] = json!(digest_multibase(&changed));
    assert_eq!(
        code(&vta.send(vote, elsewhere).await),
        "vta/pcs/vote:manifestMismatch"
    );
    // The digest over the whole manifest is another election's, in the ballot as in the manifest.
    let mut p = v.vote("yes");
    let whole = vti_voting::rules::manifest_digest(&v.manifest).unwrap();
    p["ballot"]["manifestDigest"] = json!(digest_multibase(&whole));
    assert_eq!(
        code(&vta.send(vote, p).await),
        "vta/pcs/vote:manifestMismatch"
    );
    let mut p = v.vote("yes");
    p["ballot"]["answers"][0]["choice"] = json!(["perhaps"]);
    assert_eq!(code(&vta.send(vote, p).await), "vta/pcs/vote:ballotInvalid");
    // Held: registering again is refused as that, whatever else is wrong with it.
    let out = vta.send(register, v.register(json!({}))).await;
    assert_eq!(code(&out), "vta/pcs/voter/register:ticketHeld");
}

/// An older vote or receipt version with a 0.5 election. With text, its digest is one the older
/// version cannot take, and it refuses. Without, it votes as it always has; its receipt is checked
/// by receipt/0.2 with the board's entry, and refused by 0.1, never called included.
#[tokio::test]
async fn an_older_version_votes_in_a_0_5_election_only_where_it_can() {
    let vta = Vta::new().await;
    let mut v = Vote::new(open(), Some(10));
    let registered = ok(&vta
        .send(uris::TASK_VTA_PCS_VOTER_REGISTER_0_6, v.register(json!({})))
        .await);
    v.ticket(&vta, &registered).await;
    for older in [
        uris::TASK_VTA_PCS_VOTE_0_4,
        uris::TASK_VTA_PCS_VOTE_0_3,
        uris::TASK_VTA_PCS_VOTE_0_2,
    ] {
        let out = vta.send(older, v.vote("yes")).await;
        assert_eq!(code(&out), "vta/pcs/vote:manifestMismatch", "{older}");
    }

    for register in [
        uris::TASK_VTA_PCS_VOTER_REGISTER_0_5,
        uris::TASK_VTA_PCS_VOTER_REGISTER_0_6,
    ] {
        let vta = Vta::new().await;
        let mut v = Vote::new(textless(), Some(10));
        let registered = ok(&vta.send(register, v.register(json!({}))).await);
        v.ticket(&vta, &registered).await;
        let old = ok(&vta.send(uris::TASK_VTA_PCS_VOTE_0_4, v.vote("no")).await);
        assert_eq!(
            old["castDocument"]["type"],
            "https://trusttasks.org/spec/voting/ballot/cast/0.1#request"
        );
        let old = v.cast(&old["castDocument"]).await;
        assert!(old["payload"].get("entry").is_none());
        let new = ok(&vta.send(uris::TASK_VTA_PCS_VOTE_0_6, v.vote("yes")).await);
        let new = v.cast(&new["castDocument"]).await;
        v.close();
        v.count(10).await;
        let entries = v.entries();
        for r in [&old, &new] {
            let mut p = v.ask(json!({ "electionId": ID, "receipt": r }));
            for uri in [
                uris::TASK_VTA_PCS_VOTER_RECEIPT_0_1,
                uris::TASK_VTA_PCS_VOTER_RECEIPT_0_2,
            ] {
                let out = vta.send(uri, p.clone()).await;
                assert_eq!(code(&out), "vta/pcs/voter/receipt:receiptInvalid", "{uri}");
            }
            // What 0.1 has no place for, its schema refuses.
            p["entry"] = entries[1].clone();
            let out = vta.send(uris::TASK_VTA_PCS_VOTER_RECEIPT_0_1, p).await;
            assert_eq!(code(&out), "malformedRequest");
            let out = v.check(&vta, r, &entries).await;
            assert_eq!(ok(&out)["status"], "revealed", "{register}");
        }
    }
}

/// The new versions with an election registered before 0.5: named by its whole digest, and voted in
/// and checked as before.
#[tokio::test]
async fn the_new_versions_vote_in_an_earlier_election() {
    let vta = Vta::new().await;
    let mut v = Vote::new(open(), None);
    // Without its digest it is taken for one registered under 0.5: then the vote cannot pass.
    let named = json!({ "manifestDigest": digest_multibase(&v.digest) });
    let registered = ok(&vta
        .send(uris::TASK_VTA_PCS_VOTER_REGISTER_0_7, v.register(named))
        .await);
    let (_, record) = vta.stored("voter:").await;
    assert!(record.get("rules").is_none(), "as every record before");
    v.ticket(&vta, &registered).await;
    let mut receipts = Vec::new();
    for uri in [
        uris::TASK_VTA_PCS_VOTE_0_6,
        uris::TASK_VTA_PCS_VOTE_0_4,
        uris::TASK_VTA_PCS_VOTE_0_7,
    ] {
        let voted = ok(&vta.send(uri, v.vote("yes")).await);
        receipts.push(v.cast(&voted["castDocument"]).await);
    }
    v.close();
    let entries = v.entries();
    for r in &receipts {
        let out = v.check(&vta, r, &entries).await;
        assert_eq!(ok(&out)["status"], "included");
    }
    let p = v.ask(json!({ "electionId": ID, "receipt": receipts[1],
        "checkpoint": signed("board/head/0.1#response", &v.ballot_box, &v.community.0,
            v.head_of(&entries).await["payload"].clone()).await,
        "inclusion": path(&entries, receipts[1]["payload"]["leafIndex"].as_u64().unwrap() as usize) }));
    let out = vta.send(uris::TASK_VTA_PCS_VOTER_RECEIPT_0_1, p).await;
    assert_eq!(ok(&out)["status"], "included");
    assert_eq!(choices(&v.result().unwrap()), json!({ "yes": 1, "no": 0 }));
}

/// Records exactly as the version before this wrote them: a voter who took the ticket and cast
/// with that build votes again, and checks both, with this one.
#[tokio::test]
async fn a_voters_records_from_before_0_5_still_serve() {
    let vta = Vta::new().await;
    let mut v = Vote::new(textless(), None);
    let registered = ok(&vta
        .send(uris::TASK_VTA_PCS_VOTER_REGISTER_0_5, v.register(json!({})))
        .await);
    v.ticket(&vta, &registered).await;
    // The row the older build wrote, spelled out: this build writes the same and one member more.
    let (key, mut now) = vta.stored("voter:").await;
    let added = now.as_object_mut().unwrap().remove("allowEarlyClose");
    assert_eq!(added, Some(json!(true)));
    let old: Value = serde_json::from_str(&format!(
        r#"{{"contextId":"member","community":"{}","electionId":"agm-2027","manifestDigest":"{}",
            "votingKey":"{}","ballotBox":"{}","votingCloses":{},"suite":"ps-ddh-bls12381",
            "path":{},"seedId":{},"id":{},"request":null,"ticketHeld":true,"createdAt":{}}}"#,
        v.community.0,
        digest_multibase(&v.digest),
        v.params()["votingKey"].as_str().unwrap(),
        v.ballot_box.0,
        now["votingCloses"],
        now["path"],
        now["seedId"],
        now["id"],
        now["createdAt"],
    ))
    .unwrap();
    assert_eq!(now, old);
    vta.state.pcs_engine_ks.insert(key, &old).await.unwrap();

    let voted = ok(&vta.send(uris::TASK_VTA_PCS_VOTE_0_4, v.vote("no")).await);
    let first = v.cast(&voted["castDocument"]).await;
    // And its casts, by their leaves alone.
    let leaf = first["payload"]["entryHash"].as_str().unwrap();
    let old: Value =
        serde_json::from_str(&format!(r#"{{"leaves":["{leaf}"],"receipts":[]}}"#)).unwrap();
    crate::operations::pcs_voter::store_casts(&vta.state, CTX, &v.community.0, ID, &old).await;

    let voted = ok(&vta.send(uris::TASK_VTA_PCS_VOTE_0_6, v.vote("yes")).await);
    let second = v.cast(&voted["castDocument"]).await;
    v.close();
    let entries = v.entries();
    for r in [&first, &second] {
        let out = v.check(&vta, r, &entries).await;
        assert_eq!(ok(&out)["status"], "included");
    }
}

/// A cast an older build made in a 0.5 election is known by its leaf alone. Its receipt says
/// nothing this build can recognise, so it is refused rather than called included; once another
/// cast under the ticket is made its tag is known, and its reveal is recognised by the leaf.
#[tokio::test]
async fn a_cast_from_before_tags_were_kept_is_never_called_included_unchecked() {
    let vta = Vta::new().await;
    let mut v = Vote::new(textless(), Some(10));
    let registered = ok(&vta
        .send(uris::TASK_VTA_PCS_VOTER_REGISTER_0_5, v.register(json!({})))
        .await);
    v.ticket(&vta, &registered).await;
    let voted = ok(&vta.send(uris::TASK_VTA_PCS_VOTE_0_4, v.vote("no")).await);
    let first = v.cast(&voted["castDocument"]).await;
    let stored =
        crate::operations::pcs_voter::casts_as_stored(&vta.state, CTX, &v.community.0, ID).await;
    let old = json!({ "leaves": stored["leaves"], "receipts": [] });
    crate::operations::pcs_voter::store_casts(&vta.state, CTX, &v.community.0, ID, &old).await;
    v.close();
    v.count(10).await;
    let entries = v.entries();
    let out = v.check(&vta, &first, &entries).await;
    assert_eq!(code(&out), "vta/pcs/voter/receipt:receiptInvalid");
    ok(&vta.send(uris::TASK_VTA_PCS_VOTE_0_6, v.vote("yes")).await);
    let out = v.check(&vta, &first, &entries).await;
    assert_eq!(ok(&out)["status"], "revealed");
}

/// voter/read/0.9, 0.8 and 0.7 sign the `show` their own version names.
#[tokio::test]
async fn each_read_version_signs_its_own_documents() {
    let vta = Vta::new().await;
    let member = vta.persona("member-key").await;
    let community = key_of(43).0;
    for (uri, show) in [
        (uris::TASK_VTA_PCS_VOTER_READ_0_9, "vtc/elections/show/0.9"),
        (uris::TASK_VTA_PCS_VOTER_READ_0_8, "vtc/elections/show/0.8"),
        (uris::TASK_VTA_PCS_VOTER_READ_0_7, "vtc/elections/show/0.6"),
        (uris::TASK_VTA_PCS_VOTER_READ_0_6, "vtc/elections/show/0.6"),
        (uris::TASK_VTA_PCS_VOTER_READ_0_3, "vtc/elections/show/0.3"),
        (uris::TASK_VTA_PCS_VOTER_READ_0_2, "vtc/elections/show/0.2"),
    ] {
        let p = json!({ "contextId": CTX, "community": community, "member": member,
                        "read": "show", "payload": { "electionId": ID } });
        let d = ok(&vta.send(uri, p).await)["document"].clone();
        let ty = d["type"].as_str().unwrap();
        assert!(
            ty.trim_end_matches("#request").ends_with(show),
            "{uri}: {ty}"
        );
        assert_eq!(proven(&d).await, member);
    }
    for (uri, election, status) in [
        (
            uris::TASK_VTA_PCS_TRUSTEE_READ_0_5,
            "show/0.5",
            "status/0.2",
        ),
        (
            uris::TASK_VTA_PCS_TRUSTEE_READ_0_4,
            "show/0.4",
            "status/0.1",
        ),
        (
            uris::TASK_VTA_PCS_TRUSTEE_READ_0_3,
            "show/0.3",
            "status/0.1",
        ),
        (
            uris::TASK_VTA_PCS_TRUSTEE_READ_0_2,
            "show/0.2",
            "status/0.1",
        ),
    ] {
        for (read, want) in [("election", election), ("status", status)] {
            let p = json!({ "contextId": CTX, "community": community, "electionId": ID,
                "trustee": member, "ballotBox": key_of(41).0, "read": read });
            let d = ok(&vta.send(uri, p).await)["document"].clone();
            let ty = d["type"].as_str().unwrap();
            assert!(
                ty.trim_end_matches("#request").ends_with(want),
                "{uri}: {ty}"
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Trustees
// ---------------------------------------------------------------------------------------------

/// The trustee task versions a test drives.
#[derive(Clone, Copy)]
struct Tasks {
    enrol: &'static str,
    deal: &'static str,
    keys: &'static str,
}

const NEW: Tasks = Tasks {
    enrol: uris::TASK_VTA_PCS_TRUSTEE_ENROL_0_5,
    deal: uris::TASK_VTA_PCS_TRUSTEE_DEAL_0_6,
    keys: uris::TASK_VTA_PCS_TRUSTEE_KEYS_0_6,
};
const OLD: Tasks = Tasks {
    enrol: uris::TASK_VTA_PCS_TRUSTEE_ENROL_0_4,
    deal: uris::TASK_VTA_PCS_TRUSTEE_DEAL_0_5,
    keys: uris::TASK_VTA_PCS_TRUSTEE_KEYS_0_5,
};
const DECRYPT: &str = uris::TASK_VTA_PCS_TRUSTEE_DECRYPT_0_3;
const DECRYPT_0_2: &str = uris::TASK_VTA_PCS_TRUSTEE_DECRYPT_0_2;

struct Trustees {
    vta: Vta,
    dids: Vec<String>,
    v: Vote,
}

impl Trustees {
    /// Three trustees in one VTA, and a sealed election of `manifest` registered with `floor`.
    async fn new(manifest: Value, floor: Option<u64>) -> Self {
        let vta = Vta::new().await;
        let mut dids = Vec::new();
        for label in ["trustee-1", "trustee-2", "trustee-3"] {
            dids.push(vta.persona(label).await);
        }
        let v = Vote::new(sealed(manifest, &dids), floor);
        Self { vta, dids, v }
    }

    fn ask(&self, i: usize, extra: Value) -> Value {
        let mut p = self
            .v
            .ask(json!({ "electionId": ID, "trustee": self.dids[i] }));
        p.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        p
    }

    async fn enrol(&self, uri: &str, i: usize, extra: Value) -> TrustTaskOutcome {
        let mut p = self.ask(i, json!({ "manifest": self.v.manifest }));
        p.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        self.vta.send(uri, p).await
    }

    fn status(&mut self, now: SystemTime) -> Value {
        let q = self.v.sel(json!({}));
        let who = BoxCaller::Did(&self.dids[0]);
        self.v
            .bb
            .trustees_status_at(BoxVersion::V0_5, who, &q, now)
            .unwrap()
    }

    /// All three trustees enrolled with the ballot box, `extra` said to the VTA.
    async fn all_enrolled(&mut self, tasks: Tasks, extra: Value) {
        for i in 0..3 {
            let d = ok(&self.enrol(tasks.enrol, i, extra.clone()).await)["document"].clone();
            self.v
                .bb
                .trustees_enrol(&proven(&d).await, &d, before())
                .unwrap();
        }
    }

    /// The whole key ceremony, `extra` said at enrolment.
    async fn ceremony(&mut self, tasks: Tasks, extra: Value) {
        self.all_enrolled(tasks, extra).await;
        for (uri, phase) in [(tasks.deal, "dealing"), (tasks.keys, "confirming")] {
            let steps = self.status(before())["steps"].clone();
            for i in 0..3 {
                let p = self.ask(i, json!({ "manifest": self.v.manifest, "ceremony": steps }));
                let d = ok(&self.vta.send(uri, p).await)["document"].clone();
                let signer = proven(&d).await;
                let bb = &mut self.v.bb;
                if phase == "dealing" {
                    bb.trustees_deal(&signer, &d, before()).unwrap();
                } else {
                    bb.trustees_confirm(&signer, &d, before()).unwrap();
                }
            }
        }
        let status = self.status(before());
        assert_eq!(status["phase"], "keyed");
        for i in 0..3 {
            let p = self.ask(
                i,
                json!({ "manifest": self.v.manifest, "ceremony": status["steps"] }),
            );
            assert_eq!(ok(&self.vta.send(tasks.keys, p).await)["keyHeld"], true);
        }
    }

    async fn decrypt(&self, uri: &str, i: usize, with: Value) -> TrustTaskOutcome {
        self.vta.send(uri, self.ask(i, with)).await
    }

    /// The community authorizes `targets`, whatever they are, as voting closed now.
    async fn authorization(&self, targets: &Value) -> Value {
        let targets = targets.as_array().unwrap();
        let at = vta_sdk::tt_time::now_rfc3339_secs();
        let p = self.v.sel(json!({
            "manifestDigest": digest_multibase(&self.v.digest),
            "head": { "electionId": ID, "treeSize": 1,
                      "rootHash": NO_DIGEST, "issuedAt": at },
            "closedAt": at,
            "targetCount": targets.len(),
            "targetsDigest": audit::targets_digest(targets).unwrap(),
        }));
        signed(
            "trustees/authorize/0.1",
            &self.v.community,
            &self.v.ballot_box.0,
            p,
        )
        .await
    }

    /// The decryption the closed and counted board calls for, authorized with the ballot box.
    async fn authorize(&mut self) {
        let entries = self.v.entries();
        let closing = audit::decryption(
            &self.v.rules,
            &self.v.manifest,
            &self.v.reg.params(&self.v.election()),
            &entries,
            &prove(&entries).await,
        )
        .unwrap()
        .expect("it may be decrypted");
        let size = closing.index as usize + 1;
        let values = closing.target_values();
        let p = self.v.sel(json!({
            "manifestDigest": digest_multibase(&self.v.digest),
            "head": { "electionId": ID, "treeSize": size,
                "rootHash": digest_multibase(&board_of(&entries).root(size).unwrap()),
                "issuedAt": closing.at },
            "closedAt": closing.at,
            "targetCount": values.len(),
            "targetsDigest": audit::targets_digest(&values).unwrap(),
        }));
        let d = signed(
            "trustees/authorize/0.1",
            &self.v.community,
            &self.v.ballot_box.0,
            p,
        )
        .await;
        self.v
            .bb
            .trustees_authorize(&self.v.community.0, &d, crate::clock::now())
            .unwrap();
    }

    /// `n` targets a trustee could decrypt: any two points of the group make one.
    fn made_up(&mut self, n: usize) -> Value {
        let k = self.status(before())["electionKey"]["key"].clone();
        let one = |i| json!({ "leafIndex": i, "ciphertext": { "a": k, "b": k } });
        json!((1..=n).map(one).collect::<Vec<_>>())
    }
}

/// A sealed 0.5 election, whole: the trustees decrypt once the community's count reaches the floor,
/// and each of them holds it to that itself.
#[tokio::test]
async fn trustees_decrypt_a_sealed_election_once_the_count_reaches_the_floor() {
    let mut t = Trustees::new(open(), Some(12)).await;
    let digest = digest_multibase(&t.v.digest);
    t.ceremony(NEW, json!({ "manifestDigest": digest, "crowdFloor": 12 }))
        .await;

    let registered = ok(&t
        .vta
        .send(
            uris::TASK_VTA_PCS_VOTER_REGISTER_0_6,
            t.v.register(json!({})),
        )
        .await);
    t.v.ticket(&t.vta, &registered).await;
    let steps = t.status(before())["steps"].clone();
    let vote = |v: &Vote, choice: &str| {
        let mut p = v.vote(choice);
        p["ceremony"] = steps.clone();
        p
    };
    // 0.5 and before cannot read this election's digest; from 0.6 the wrong manifest has its own
    // code.
    let sealed_vote = uris::TASK_VTA_PCS_VOTE_ENCRYPTED_0_7;
    let sealed_vote_0_6 = uris::TASK_VTA_PCS_VOTE_ENCRYPTED_0_6;
    let old = uris::TASK_VTA_PCS_VOTE_ENCRYPTED_0_5;
    let out = t.vta.send(old, vote(&t.v, "yes")).await;
    assert_eq!(code(&out), "vta/pcs/vote-encrypted:ballotInvalid");
    let mut other = vote(&t.v, "yes");
    other["manifest"]["questions"][0]["options"][1]["key"] = json!("never");
    for uri in [sealed_vote, sealed_vote_0_6] {
        let out = t.vta.send(uri, other.clone()).await;
        assert_eq!(code(&out), "vta/pcs/vote-encrypted:manifestMismatch");
    }
    // At 0.7 a manifest with a digest in place of any of its texts, or beside one, is refused before
    // its own digest is asked, which the texts are no part of (VTI-VOT-014).
    let mut whole = t.v.manifest.clone();
    whole["description"] = json!("Held online");
    let projection = rule_set::project(&whole).unwrap();
    let at = |p: &str| projection.pointer(p).unwrap().clone();
    let question = "/questions/0";
    let option = "/questions/0/options/0";
    let without = |parent: &str, text: &str, digest: &str| {
        let mut m = whole.clone();
        let o = m.pointer_mut(parent).unwrap().as_object_mut().unwrap();
        o.remove(text).unwrap();
        o.insert(digest.into(), at(&format!("{parent}/{digest}")));
        m
    };
    let mut beside = whole.clone();
    beside["titleDigest"] = at("/titleDigest");
    for m in [
        projection.clone(),
        without("", "title", "titleDigest"),
        without("", "description", "descriptionDigest"),
        without(question, "text", "textDigest"),
        without(option, "label", "labelDigest"),
        beside,
    ] {
        let mut p = vote(&t.v, "yes");
        p["manifest"] = m;
        let out = t.vta.send(sealed_vote, p.clone()).await;
        assert_eq!(code(&out), "malformedRequest", "{}", p["manifest"]);
    }
    // Voting parameters that do not decode, and those of another key than the ticket's.
    let mut undecodable = vote(&t.v, "yes");
    undecodable["parameters"]["votingKey"] = json!("z3ZeMb8yW1fRq2Rr5b6tHn7Kx9Lp2Vd");
    let mut another = vote(&t.v, "yes");
    let other_key = Registrar::generate(&t.v.community.0, &mut t.v.rng).unwrap();
    another["parameters"]["votingKey"] = json!(other_key.public_text(&t.v.election()).unwrap());
    for request in [undecodable, another] {
        let out = t.vta.send(sealed_vote, request).await;
        assert_eq!(code(&out), "vta/pcs/vote-encrypted:parametersInvalid");
    }
    let mut receipts = Vec::new();
    // A ticket serves both versions: the first cast is made at 0.6, its replacement at 0.7.
    for (uri, choice) in [(sealed_vote_0_6, "no"), (sealed_vote, "yes")] {
        let voted = ok(&t.vta.send(uri, vote(&t.v, choice)).await);
        assert_eq!(
            voted["castDocument"]["type"],
            "https://trusttasks.org/spec/voting/ballot/cast-encrypted/0.1"
        );
        receipts.push(t.v.cast(&voted["castDocument"]).await);
    }
    t.v.close();
    let entries = t.v.entries();
    for r in &receipts {
        let out = t.v.check(&t.vta, r, &entries).await;
        assert_eq!(ok(&out)["status"], "included");
    }

    let count = t.v.count(12).await;
    t.authorize().await;
    let status = t.status(crate::clock::now());
    assert_eq!(status["phase"], "decrypting");
    assert_eq!(status["ticketCount"], count, "status/0.2 hands it over");
    let with = |count: Option<&Value>| {
        let mut p =
            json!({ "targets": status["targets"], "authorization": status["authorization"] });
        if let Some(c) = count {
            p["ticketCount"] = c.clone();
        }
        p
    };

    // Everything short of the community's own count of at least the floor, for this election.
    let mut changed = t.v.count_of(11).await;
    changed["payload"]["ticketsIssued"] = json!(500);
    let of = |payload: Value| async {
        signed(
            "election/ticket-count/0.1",
            &t.v.community,
            &t.v.ballot_box.0,
            payload,
        )
        .await
    };
    let mut elsewhere = count["payload"].clone();
    elsewhere["electionId"] = json!("agm-2028");
    let mut other_manifest = count["payload"].clone();
    other_manifest["manifestDigest"] = json!(NO_DIGEST);
    let mut other_community = count["payload"].clone();
    other_community["community"] = json!(t.v.ballot_box.0);
    let by_box = signed(
        "election/ticket-count/0.1",
        &t.v.ballot_box,
        &t.v.ballot_box.0,
        count["payload"].clone(),
    )
    .await;
    let mut unsigned = count.clone();
    unsigned.as_object_mut().unwrap().remove("proof");
    let mut renamed = by_box.clone();
    renamed["issuer"] = count["issuer"].clone();
    let another_task = signed(
        "trustees/authorize/0.1",
        &t.v.community,
        &t.v.ballot_box.0,
        count["payload"].clone(),
    )
    .await;
    for (what, c) in [
        ("absent", None),
        ("below the floor", Some(t.v.count_of(11).await)),
        ("at the least floor", Some(t.v.count_of(10).await)),
        ("changed", Some(changed)),
        ("another election's", Some(of(elsewhere).await)),
        ("another manifest's", Some(of(other_manifest).await)),
        ("another community's", Some(of(other_community).await)),
        ("the ballot box's", Some(by_box)),
        ("issued as the community by the ballot box", Some(renamed)),
        ("another task's", Some(another_task)),
        ("unsigned", Some(unsigned)),
    ] {
        let out = t.decrypt(DECRYPT, 0, with(c.as_ref())).await;
        assert_eq!(
            code(&out),
            "vta/pcs/trustee/decrypt:belowCrowdFloor",
            "{what}"
        );
    }
    // The older version is no way around it.
    let out = t.decrypt(DECRYPT_0_2, 0, with(None)).await;
    assert_eq!(code(&out), "permissionDenied");
    let (_, record) = t.vta.stored("trustee:").await;
    assert!(record.get("decrypted").is_none_or(Value::is_null));

    // The authorization is asked first, and the count with one that does not hold is not enough.
    let mut forged = with(Some(&count));
    forged["authorization"]["payload"]["targetCount"] = json!(2);
    let out = t.decrypt(DECRYPT, 0, forged).await;
    assert_eq!(code(&out), "vta/pcs/trustee/decrypt:authorizationInvalid");

    for i in 0..2 {
        let d = ok(&t.decrypt(DECRYPT, i, with(Some(&count))).await)["document"].clone();
        let signer = proven(&d).await;
        t.v.bb
            .trustees_decrypt_at(BoxVersion::V0_5, &signer, &d, crate::clock::now())
            .unwrap();
    }
    assert_eq!(
        choices(&t.v.result().unwrap()),
        json!({ "yes": 1, "no": 0 })
    );
    assert!(matches!(t.v.audited(12).await, Outcome::Tallied(_)));

    // Once: the same set again, and no other, whatever the community signs.
    ok(&t.decrypt(DECRYPT, 0, with(Some(&count))).await);
    let targets = t.made_up(1);
    let p = json!({ "authorization": t.authorization(&targets).await, "targets": targets,
                    "ticketCount": count });
    assert_eq!(
        code(&t.decrypt(DECRYPT, 0, p).await),
        "vta/pcs/trustee/decrypt:alreadyDecrypted"
    );
    // And a count below the floor is refused still.
    let low = t.v.count_of(11).await;
    let out = t.decrypt(DECRYPT, 0, with(Some(&low))).await;
    assert_eq!(code(&out), "vta/pcs/trustee/decrypt:belowCrowdFloor");
}

/// VTI-VOT-065: with a text question, an authorization that pins fewer casts than the threshold is
/// refused, however many tickets there are and whoever signed it.
#[tokio::test]
async fn trustees_hold_text_to_its_threshold() {
    let mut m = open();
    m["questions"].as_array_mut().unwrap().push(json!({
        "key": "why", "type": "text", "text": "Why?", "maxLength": 200, "optional": true }));
    m["textReleaseThreshold"] = json!(11);
    let mut t = Trustees::new(m, Some(10)).await;
    t.ceremony(NEW, json!({ "crowdFloor": 10 })).await;
    let count = t.v.count_of(500).await;
    for (casts, want) in [(1, false), (10, false), (11, true)] {
        let targets = t.made_up(casts);
        let p = json!({ "authorization": t.authorization(&targets).await, "targets": targets,
                        "ticketCount": count });
        let out = t.decrypt(DECRYPT, 1, p).await;
        if want {
            ok(&out);
        } else {
            assert_eq!(
                code(&out),
                "vta/pcs/trustee/decrypt:belowTextThreshold",
                "{casts}"
            );
        }
    }
    // The floor is asked before it.
    let targets = t.made_up(1);
    let p = json!({ "authorization": t.authorization(&targets).await, "targets": targets,
                    "ticketCount": t.v.count_of(9).await });
    assert_eq!(
        code(&t.decrypt(DECRYPT, 2, p).await),
        "vta/pcs/trustee/decrypt:belowCrowdFloor"
    );
}

/// VTI-VOT-067: the lower floor is only a small group vote's, as the manifest said at enrolment.
#[tokio::test]
async fn trustees_hold_a_small_group_vote_to_its_own_floor() {
    let mut t = Trustees::new(small(open()), Some(2)).await;
    t.ceremony(NEW, json!({ "crowdFloor": 2 })).await;
    // justify/0.6 item 4, once there is a dealing to justify a share of.
    let mut other = t.v.manifest.clone();
    other["smallGroup"] = json!(false);
    let steps = t.status(before())["steps"].clone();
    let p = json!({ "manifest": other, "ceremony": steps, "recipient": 2 });
    let out = t
        .vta
        .send(uris::TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_6, t.ask(0, p))
        .await;
    assert_eq!(code(&out), "vta/pcs/trustee/justify:manifestMismatch");
    let p = json!({ "manifest": t.v.manifest, "ceremony": steps, "recipient": 2 });
    let out = t
        .vta
        .send(uris::TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_6, t.ask(0, p))
        .await;
    assert_eq!(code(&out), "vta/pcs/trustee/justify:noComplaint");

    let targets = t.made_up(1);
    let with = |authorization: Value, count: Value| json!({ "authorization": authorization, "targets": targets, "ticketCount": count });
    let a = t.authorization(&targets).await;
    let one = with(a.clone(), t.v.count_of(1).await);
    assert_eq!(
        code(&t.decrypt(DECRYPT, 0, one).await),
        "vta/pcs/trustee/decrypt:belowCrowdFloor"
    );
    let two = with(a, t.v.count_of(2).await);
    ok(&t.decrypt(DECRYPT, 0, two).await);

    // No election that is not one is enrolled in below ten.
    let t = Trustees::new(open(), Some(10)).await;
    for floor in [2, 9] {
        let out = t.enrol(NEW.enrol, 0, json!({ "crowdFloor": floor })).await;
        assert_eq!(
            code(&out),
            "vta/pcs/trustee/enrol:manifestMismatch",
            "{floor}"
        );
    }
}

/// enrol/0.5 item 4: the rules are the registered election's, recorded once, and only ever made
/// stricter.
#[tokio::test]
async fn a_trustee_enrols_under_the_rules_the_election_was_registered_with() {
    let t = Trustees::new(textless(), Some(15)).await;
    let digest = digest_multibase(&t.v.digest);
    let floor = async || {
        let (_, record) = t.vta.stored("trustee:").await;
        serde_json::from_value::<RuleSet>(record["rules"].clone()).map_or(0, |r| match r {
            RuleSet::V0_5(c) => c.crowd_floor(),
            _ => 0,
        })
    };
    // Whole and projected, this manifest is the same: only the floor says which rules it runs by.
    for silent in [json!({}), json!({ "manifestDigest": digest })] {
        let out = t.enrol(NEW.enrol, 0, silent).await;
        assert_eq!(code(&out), "vta/pcs/trustee/enrol:rulesNotStated");
    }
    let out = t
        .enrol(
            NEW.enrol,
            0,
            json!({ "manifestDigest": NO_DIGEST, "crowdFloor": 15 }),
        )
        .await;
    assert_eq!(code(&out), "vta/pcs/trustee/enrol:manifestMismatch");
    let mut other = t.ask(0, json!({ "manifest": t.v.manifest, "crowdFloor": 15 }));
    other["electionId"] = json!("agm-2028");
    let out = t.vta.send(NEW.enrol, other).await;
    assert_eq!(code(&out), "vta/pcs/trustee/enrol:manifestMismatch");
    let rows = t.vta.state.pcs_engine_ks.prefix_iter_raw("trustee:").await;
    assert!(rows.unwrap().is_empty(), "nothing was enrolled in");

    // An older version cannot say; the first enrolment that does sets the floor.
    ok(&t.enrol(OLD.enrol, 0, json!({})).await);
    let (_, record) = t.vta.stored("trustee:").await;
    assert!(record.get("rules").is_none());
    ok(&t.enrol(NEW.enrol, 0, json!({ "crowdFloor": 11 })).await);
    assert_eq!(floor().await, 11);
    ok(&t.enrol(NEW.enrol, 0, json!({ "crowdFloor": 15 })).await);
    assert_eq!(floor().await, 15);
    let out = t.enrol(NEW.enrol, 0, json!({ "crowdFloor": 11 })).await;
    assert_eq!(code(&out), "vta/pcs/trustee/enrol:manifestMismatch");
    // Nor does the older version take it away.
    ok(&t.enrol(OLD.enrol, 0, json!({})).await);
    assert_eq!(floor().await, 15);

    // With text the projection's digest says it, and the floor is the least there is.
    let t = Trustees::new(open(), Some(10)).await;
    ok(&t.enrol(NEW.enrol, 0, json!({})).await);
    let (_, record) = t.vta.stored("trustee:").await;
    assert_eq!(
        serde_json::from_value::<RuleSet>(record["rules"].clone()).unwrap(),
        t.v.rules
    );
    let whole = digest_multibase(&vti_voting::rules::manifest_digest(&t.v.manifest).unwrap());
    let out = t
        .enrol(
            NEW.enrol,
            1,
            json!({ "manifestDigest": whole, "crowdFloor": 10 }),
        )
        .await;
    assert_eq!(
        code(&out),
        "vta/pcs/trustee/enrol:manifestMismatch",
        "an earlier one has no floor"
    );
}

/// Every cross of the ceremony and decryption versions with an election of either kind.
#[tokio::test]
async fn trustee_versions_cross_without_going_below_the_floor() {
    // Text and 0.5: the older versions cannot take its digest.
    let mut t = Trustees::new(open(), Some(10)).await;
    t.all_enrolled(NEW, json!({ "crowdFloor": 10 })).await;
    let steps = t.status(before())["steps"].clone();
    let with = |m: &Value| t.ask(0, json!({ "manifest": m, "ceremony": steps }));
    let out = t.vta.send(OLD.deal, with(&t.v.manifest)).await;
    assert_eq!(code(&out), "vta/pcs/trustee/deal:notEnrolled");
    let out = t.vta.send(OLD.keys, with(&t.v.manifest)).await;
    assert_eq!(code(&out), "vta/pcs/trustee/keys:notEnrolled");
    let mut other = t.v.manifest.clone();
    other["questions"][0]["options"][1]["key"] = json!("never");
    let out = t.vta.send(NEW.deal, with(&other)).await;
    assert_eq!(code(&out), "vta/pcs/trustee/deal:manifestMismatch");
    let out = t.vta.send(NEW.keys, with(&other)).await;
    assert_eq!(code(&out), "vta/pcs/trustee/keys:manifestMismatch");

    // Without text the older ceremony works on a 0.5 election. Enrolled in as an earlier one, no
    // floor is known: 0.3 refuses it, until it is enrolled in naming the floor, and then 0.2 does.
    let mut t = Trustees::new(textless(), Some(10)).await;
    t.ceremony(OLD, json!({})).await;
    let targets = t.made_up(1);
    let a = t.authorization(&targets).await;
    let without = json!({ "authorization": a, "targets": targets });
    let mut with = without.clone();
    with["ticketCount"] = t.v.count_of(500).await;
    let out = t.decrypt(DECRYPT, 0, with.clone()).await;
    assert_eq!(code(&out), "vta/pcs/trustee/decrypt:belowCrowdFloor");
    assert!(message(&out).contains("crowdFloor"), "says what to do");
    ok(&t.enrol(NEW.enrol, 0, json!({ "crowdFloor": 10 })).await);
    let out = t.decrypt(DECRYPT_0_2, 0, without.clone()).await;
    assert_eq!(code(&out), "permissionDenied");
    ok(&t.decrypt(DECRYPT, 0, with).await);

    // An election from before 0.5, by the new ceremony and by its whole digest: 0.2 decrypts it as
    // ever, and 0.3 nothing.
    let mut t = Trustees::new(open(), None).await;
    let digest = digest_multibase(&t.v.digest);
    t.ceremony(NEW, json!({ "manifestDigest": digest })).await;
    let targets = t.made_up(1);
    let a = t.authorization(&targets).await;
    let without = json!({ "authorization": a, "targets": targets });
    let mut with = without.clone();
    with["ticketCount"] = t.v.count_of(500).await;
    assert_eq!(
        code(&t.decrypt(DECRYPT, 0, with).await),
        "vta/pcs/trustee/decrypt:belowCrowdFloor"
    );
    ok(&t.decrypt(DECRYPT_0_2, 0, without).await);
}

/// A trustee's record exactly as the version before this wrote it still takes part and decrypts.
#[tokio::test]
async fn a_trustees_record_from_before_0_5_still_serves() {
    let mut t = Trustees::new(textless(), None).await;
    t.ceremony(OLD, json!({})).await;
    for (key, value) in t
        .vta
        .state
        .pcs_engine_ks
        .prefix_iter_raw("trustee:")
        .await
        .unwrap()
    {
        let now: Value = serde_json::from_slice(&value).unwrap();
        let old: Value = serde_json::from_str(&format!(
            r#"{{"contextId":"member","community":"{}","electionId":"agm-2027","trustee":{},
                "index":{},"threshold":2,"trustees":3,"manifestDigest":"{}","ballotBox":"{}",
                "votingCloses":{},"votingOpens":{},"path":{},"seedId":{},"transportKey":{},
                "dealt":true,"keyHeld":true,"createdAt":{},"dealtTo":{}}}"#,
            t.v.community.0,
            now["trustee"],
            now["index"],
            digest_multibase(&t.v.digest),
            t.v.ballot_box.0,
            now["votingCloses"],
            now["votingOpens"],
            now["path"],
            now["seedId"],
            now["transportKey"],
            now["createdAt"],
            now["dealtTo"],
        ))
        .unwrap();
        assert_eq!(now, old);
        let key = String::from_utf8(key.to_vec()).unwrap();
        t.vta.state.pcs_engine_ks.insert(key, &old).await.unwrap();
    }
    let targets = t.made_up(1);
    let p = json!({ "authorization": t.authorization(&targets).await, "targets": targets });
    ok(&t.decrypt(DECRYPT_0_2, 0, p).await);
}
