//! Elections registered under `voting/election/register/0.5` over HTTP, from registration to an
//! audited result or to a board withheld for good (CONVENTIONS §10; VTI-VOT-054, 061, 065 – 067).
//! The service is restarted from its journal between steps. What each rule refuses in detail is
//! tested in `vti-voting`; here, that every version served runs the election by its own rules.

use std::{
    collections::BTreeSet,
    io::Write,
    path::PathBuf,
    sync::{
        Arc, LazyLock, Mutex, Once,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use trust_tasks_rs::TrustTask;
use uuid::Uuid;
use vti_voting::{
    audit::{Evidence, HeadRef, Outcome, audit, outcome},
    disclosure::Withheld,
    election::{Election, ElectionId},
    rand::{SeedableRng, rngs::OsRng, rngs::StdRng},
    registrar::Registrar,
    rule_set::{CrowdRules, RuleSet, project},
    rules::{digest_multibase, manifest_digest},
    service::{Batch, CastSecret, Journal, StoredElection},
    steps::ProvenRequests,
    trustees::{
        Dealing, Share, Threshold, TransportSecret, TrusteeKey, deal, open_share, partial_decrypt,
        seal_share, verify_share,
    },
    voter::{Voter, encrypted_form},
    wire,
};
use vti_voting_service::{
    AppState, boxes::Boxes, config::CommunitiesConfig, identity::Identity, journal::FileJournal,
    router,
};

const ID: &str = "agm";
const COUNT: &str = "election/ticket-count";
/// What a voter wrote, which no log and no withheld election shows.
const WROTE: &str = "the kiln smokes";

fn resolver() -> vti_common::auth::TrustTaskVmResolver {
    vti_common::auth::TrustTaskVmResolver::did_key_only()
}

/// Everything any test here has made the service log, at every level.
static LOG: LazyLock<Arc<Mutex<Vec<u8>>>> = LazyLock::new(Arc::default);

struct Tap;

impl Write for Tap {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        LOG.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn logged() -> String {
    String::from_utf8_lossy(&LOG.lock().unwrap()).into_owned()
}

/// A journal on disk whose writes can be made to fail.
struct Disk {
    file: FileJournal,
    full: Arc<AtomicBool>,
}

impl Disk {
    fn check(&self) -> Result<(), String> {
        if self.full.load(Ordering::SeqCst) {
            return Err("the disk is full".into());
        }
        Ok(())
    }
}

impl Journal for Disk {
    fn election(&self, c: &str, id: &str, e: &StoredElection) -> Result<(), String> {
        self.check()?;
        self.file.election(c, id, e)
    }
    fn entry(&self, c: &str, id: &str, i: u64, b: &[u8]) -> Result<(), String> {
        self.check()?;
        self.file.entry(c, id, i, b)
    }
    fn entries(&self, c: &str, id: &str, i: u64, b: &[Vec<u8>]) -> Result<(), String> {
        self.check()?;
        self.file.entries(c, id, i, b)
    }
    fn receipt(&self, c: &str, id: &str, i: u64, token: &str) -> Result<(), String> {
        self.check()?;
        self.file.receipt(c, id, i, token)
    }
    fn batch(&self, c: &str, id: &str, b: Batch) -> Result<(), String> {
        self.check()?;
        self.file.batch(c, id, b)
    }
    fn secret(&self, c: &str, id: &str, i: u64, s: &CastSecret) -> Result<(), String> {
        self.check()?;
        self.file.secret(c, id, i, s)
    }
    fn forget_secrets(&self, c: &str, id: &str) -> Result<(), String> {
        self.check()?;
        self.file.forget_secrets(c, id)
    }
}

/// One service, one community and its election.
struct Poll {
    dir: PathBuf,
    store: vti_common::store::Store,
    svc: Arc<AppState>,
    full: Arc<AtomicBool>,
    community: Identity,
    box_did: String,
    reg: Registrar,
    manifest: Value,
    digest: [u8; 32],
    floor: u64,
}

impl Drop for Poll {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn stamp(at: SystemTime) -> String {
    affinidi_time::format_rfc3339_secs(at).unwrap()
}

impl Poll {
    /// A service with nothing registered: the election is `edit`ed from one open question.
    fn new(floor: u64, edit: impl FnOnce(&mut Value)) -> Self {
        static TAP: Once = Once::new();
        TAP.call_once(|| {
            tracing_subscriber::fmt()
                .with_max_level(tracing_subscriber::filter::LevelFilter::TRACE)
                .with_ansi(false)
                .with_writer(|| Tap)
                .init();
        });
        let dir = std::env::temp_dir().join(format!("vti-voting-crowd-{}", Uuid::new_v4()));
        let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.join("store"),
        })
        .unwrap();
        let full = Arc::new(AtomicBool::new(false));
        let svc = serve(&dir, &store, &full);
        let community = Identity::from_seed(
            Uuid::new_v4().as_bytes().repeat(2)[..32]
                .try_into()
                .unwrap(),
        )
        .unwrap();
        let box_did = svc.identity.did.clone();
        let now = SystemTime::now();
        let mut manifest = json!({
            "electionId": ID,
            "community": community.did,
            "questions": [{ "key": "chair", "type": "choice",
                "options": [{ "key": "ana" }, { "key": "bo" }],
                "minSelections": 1, "maxSelections": 1, "optional": false }],
            "secrecy": "open",
            "roll": { "rule": "members" },
            "registrationOpensAt": stamp(now - Duration::from_secs(2 * 86_400)),
            "votingOpensAt": stamp(now - Duration::from_secs(3600)),
            "votingClosesAt": stamp(now + Duration::from_secs(86_400)),
            "revote": "replace",
            "board": { "visibility": "public", "auditors": [] },
            "ballotBox": box_did,
            "binding": false,
            "allowEarlyClose": true,
            "resultsBeforeClose": false,
            "textReleaseThreshold": 10
        });
        edit(&mut manifest);
        let digest = manifest_digest(&project(&manifest).unwrap()).unwrap();
        let reg = Registrar::generate(&community.did, &mut StdRng::seed_from_u64(1)).unwrap();
        Self {
            dir,
            store,
            svc,
            full,
            community,
            box_did,
            reg,
            manifest,
            digest,
            floor,
        }
    }

    /// The service stopped, and started again over what it kept.
    fn restart(&mut self) {
        self.svc = serve(&self.dir, &self.store, &self.full);
    }

    fn election(&self) -> Election {
        Election::new(
            &self.community.did,
            ElectionId::new(ID).unwrap(),
            self.digest,
        )
        .unwrap()
    }

    fn sel(&self, extra: Value) -> Value {
        let mut v = json!({ "community": self.community.did, "electionId": ID });
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        v
    }

    fn registration(&self) -> Value {
        json!({
            "community": self.community.did,
            "manifest": self.manifest,
            "manifestDigest": digest_multibase(&self.digest),
            "parameters": { "suite": "ps-ddh-bls12381",
                            "votingKey": self.reg.public_text(&self.election()).unwrap() },
        })
    }

    /// Register it at `version`, which decides the rules it runs under for good.
    async fn register(&self, version: &str) -> Value {
        let mut p = self.registration();
        if version == "0.5" {
            p["crowdFloor"] = json!(self.floor);
        }
        self.ok("election/register", version, p).await
    }

    /// `payload` sent as the community, and what the box answers to it. Every answer is signed by
    /// the box, in the name of the version asked.
    async fn ask(&self, task: &str, version: &str, payload: Value) -> Value {
        self.ask_as(Some(&self.community), task, version, payload)
            .await
    }

    async fn ask_as(
        &self,
        signer: Option<&Identity>,
        task: &str,
        version: &str,
        payload: Value,
    ) -> Value {
        let d = document(task, version, &self.box_did, signer, payload).await;
        self.send(&d).await.1["payload"].clone()
    }

    async fn ok(&self, task: &str, version: &str, payload: Value) -> Value {
        let a = self.ask(task, version, payload).await;
        assert!(a.get("code").is_none(), "{task}/{version}: {a}");
        a
    }

    async fn refused(&self, task: &str, version: &str, payload: Value) -> String {
        code(&self.ask(task, version, payload).await)
    }

    async fn send(&self, d: &Value) -> (StatusCode, Value) {
        let mut request = Request::post("/trust-tasks")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(d).unwrap()))
            .unwrap();
        request.extensions_mut().insert(axum::extract::ConnectInfo(
            "192.0.2.1:4000".parse::<std::net::SocketAddr>().unwrap(),
        ));
        let res = router(self.svc.clone()).oneshot(request).await.unwrap();
        let status = res.status();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        let answer: Value = serde_json::from_slice(&body).unwrap();
        let by = vti_common::auth::verify_trust_task_proof_value(&answer, &resolver())
            .await
            .expect("every answer is signed");
        assert_eq!(by, self.box_did);
        if status == StatusCode::OK {
            let want = d["type"].as_str().unwrap().replace("#request", "#response");
            assert_eq!(answer["type"], json!(want));
        }
        (status, answer)
    }

    /// Voter `n`'s cast: the same tag each time, and never the same bytes.
    fn vote(&self, n: u64, answers: Value) -> Value {
        let (params, e) = (self.reg.params(&self.election()), self.election());
        let mut r = StdRng::seed_from_u64(100 + n);
        let voter = Voter::generate(&params, &mut r).unwrap();
        let (req, state) = voter.ticket_request(&params, &e, &mut r).unwrap();
        let id = voter.id(&params).unwrap();
        let pre = self.reg.issue_ticket(&e, &id, &req, &mut r).unwrap();
        let ticket = voter.accept_ticket(&params, &e, &pre, state).unwrap();
        let ballot = json!({ "electionId": ID, "manifestDigest": digest_multibase(&self.digest),
                             "answers": answers });
        let cast = voter
            .cast_wire(&params, &ticket, &ballot, &mut OsRng)
            .unwrap();
        self.sel(json!({ "cast": cast }))
    }

    /// Cast as a voter does: signed by a key made for it alone (VTI-VOT-003).
    async fn cast(&self, version: &str, payload: &Value) -> Value {
        let a = self
            .ask_as(Some(&one_time()), "ballot/cast", version, payload.clone())
            .await;
        assert!(a.get("code").is_none(), "{a}");
        a
    }

    async fn count_request(&self, tickets: u64) -> Value {
        let p = self.count_payload(tickets);
        document(COUNT, "0.1", &self.box_did, Some(&self.community), p).await
    }

    fn count_payload(&self, tickets: u64) -> Value {
        self.sel(json!({ "manifestDigest": digest_multibase(&self.digest),
                         "ticketsIssued": tickets }))
    }

    async fn count(&self, tickets: u64) -> Value {
        self.ok(COUNT, "0.1", self.count_payload(tickets)).await
    }

    async fn entries(&self) -> Vec<Value> {
        let page = self.sel(json!({ "from": 0, "limit": 1000 }));
        let a = self.ok("board/read", "0.3", page).await;
        let entries = a["entries"].as_array().unwrap();
        entries.iter().map(|e| e["entry"].clone()).collect()
    }

    async fn kinds(&self) -> Vec<String> {
        let entries = self.entries().await;
        entries
            .iter()
            .map(|e| e["kind"].as_str().unwrap().to_string())
            .collect()
    }

    /// The board as the community audits it: read from the service, with every request on it
    /// proven by its own signature. Whoever certifies is told the same.
    async fn audited(&self, tickets: u64) -> Outcome {
        let entries = self.entries().await;
        let resolver = &resolver();
        let proven = ProvenRequests::prove(&entries, |r| async move {
            vti_common::auth::verify_trust_task_proof_value(&r, resolver)
                .await
                .ok()
        })
        .await;
        let head = self.ok("board/head", "0.2", self.sel(json!({}))).await;
        let shown = self.ask("result/show", "0.2", self.sel(json!({}))).await;
        let params = self.reg.params(&self.election());
        let evidence = || Evidence {
            rules: RuleSet::V0_5(CrowdRules::registered(&self.manifest, self.floor).unwrap()),
            manifest: &self.manifest,
            params: &params,
            entries: &entries,
            head: HeadRef::from_wire(&head["head"]).unwrap(),
            checkpoints: &[],
            result: shown.get("result"),
            tickets_issued: Some(tickets),
            proven: &proven,
        };
        let is = outcome(evidence()).unwrap();
        assert_eq!(
            audit(evidence()).is_ok(),
            matches!(is, Outcome::Tallied(_)),
            "{is:?}"
        );
        is
    }

    /// Every answer of every read version, and of the tasks that repeat the election's summary.
    async fn everything_read(&self, receipt: &Value) -> Vec<(String, Value)> {
        let mut seen = Vec::new();
        for (task, versions, extra) in [
            (
                "election/show",
                &["0.2", "0.3", "0.4", "0.5"][..],
                json!({}),
            ),
            ("board/head", &["0.1", "0.2"], json!({})),
            (
                "board/read",
                &["0.2", "0.3"],
                json!({ "from": 0, "limit": 1000 }),
            ),
            (
                "board/inclusion",
                &["0.1"],
                json!({ "leafIndex": receipt["leafIndex"],
                        "treeSize": receipt["head"]["treeSize"],
                        "receiptToken": receipt["receiptToken"] }),
            ),
            (
                "board/consistency",
                &["0.1", "0.2"],
                json!({ "firstSize": 1, "secondSize": receipt["head"]["treeSize"] }),
            ),
            ("result/show", &["0.1", "0.2"], json!({})),
            ("trustees/status", &["0.1", "0.2"], json!({})),
        ] {
            for v in versions {
                let a = self.ask(task, v, self.sel(extra.clone())).await;
                seen.push((format!("{task}/{v}"), a));
            }
        }
        seen
    }

    /// Nothing any version answers opens a cast, and no version gives a result.
    async fn discloses_nothing(&self, receipt: &Value) {
        for (what, a) in self.everything_read(receipt).await {
            let text = a.to_string();
            for secret in [
                "\"ballot\"",
                "\"nonce\"",
                "attestation",
                "revealedCast",
                WROTE,
            ] {
                assert!(!text.contains(secret), "{what} shows {secret}: {a}");
            }
            if what.starts_with("result/show") {
                assert_eq!(code(&a), "voting/result/show:notTallied", "{what}");
            }
        }
    }
}

fn serve(
    dir: &std::path::Path,
    store: &vti_common::store::Store,
    full: &Arc<AtomicBool>,
) -> Arc<AppState> {
    let identity = Identity::load_or_mint(dir).unwrap();
    let file = FileJournal::open(&dir.join("journal")).unwrap();
    let held = file.load().unwrap();
    let journal = Arc::new(Disk {
        file,
        full: Arc::clone(full),
    });
    let boxes = Boxes::restore(&identity.did, journal, held).unwrap();
    let ids = store
        .keyspace(vti_voting_service::dispatch::ACCEPTED_IDS_KEYSPACE)
        .unwrap();
    Arc::new(AppState::new(
        boxes,
        identity,
        resolver(),
        CommunitiesConfig::any(),
        ids,
    ))
}

fn code(answer: &Value) -> String {
    let code = answer["code"].as_str();
    code.unwrap_or_else(|| panic!("not refused: {answer}"))
        .to_string()
}

/// A key nobody has used.
fn one_time() -> Identity {
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let seed = [a.into_bytes(), b.into_bytes()].concat();
    Identity::from_seed(seed.as_slice().try_into().unwrap()).unwrap()
}

fn chair(pick: &str) -> Value {
    json!([{ "question": "chair", "choice": [pick] }])
}

async fn document(
    task: &str,
    version: &str,
    to: &str,
    signer: Option<&Identity>,
    payload: Value,
) -> Value {
    let d = json!({
        "id": format!("urn:uuid:{}", Uuid::new_v4()),
        "type": format!("https://trusttasks.org/spec/voting/{task}/{version}#request"),
        "recipient": to,
        "issuedAt": stamp(SystemTime::now()),
        "payload": payload,
    });
    match signer {
        Some(s) => signed(d, s).await,
        None => d,
    }
}

async fn signed(mut d: Value, by: &Identity) -> Value {
    d["issuer"] = json!(by.did);
    d.as_object_mut().unwrap().remove("proof");
    let mut typed: TrustTask<Value> = serde_json::from_value(d).unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut typed, &by.key)
        .await
        .unwrap();
    serde_json::to_value(&typed).unwrap()
}

/// Whole hours of UTC, in which a board is published once at most.
fn hour() -> u64 {
    let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    since.unwrap().as_secs() / 3600
}

/// VTI-VOT-061, VTI-VOT-066: registered, cast in, closed, counted, read and audited, with a restart
/// between every step.
#[tokio::test]
async fn an_open_election_runs_from_its_registration_to_an_audited_result() {
    let mut p = Poll::new(10, |_| {});
    let a = p.register("0.5").await;
    assert_eq!(a["election"]["crowdFloor"], 10, "{a}");
    p.restart();
    let none = p.sel(json!({}));

    let began = hour();
    let before = p.ok("board/head", "0.2", none.clone()).await;
    let first = p.vote(1, chair("ana"));
    let mut receipts = Vec::new();
    for (n, pick) in [(1, "ana"), (2, "bo"), (3, "ana"), (2, "ana")] {
        let cast = if n == 1 {
            first.clone()
        } else {
            p.vote(n, chair(pick))
        };
        let r = p.cast("0.2", &cast).await;
        // The commitment alone, in what the voter is shown of the board (CONVENTIONS §10.2).
        assert_eq!(r["entry"]["kind"], "committedCast", "{r}");
        assert!(r["entry"].get("cast").is_none(), "{r}");
        receipts.push(r);
        p.restart();
    }
    // Nobody is told of a cast before the hour's batch, and its voter may prove it (VTI-VOT-054).
    let now = p.ok("board/head", "0.2", none.clone()).await;
    if hour() == began {
        assert_eq!(now["head"]["treeSize"], before["head"]["treeSize"]);
        assert_eq!(now["head"]["rootHash"], before["head"]["rootHash"]);
    }
    let shown = p.ok("election/show", "0.5", none.clone()).await;
    assert_eq!(shown["election"]["state"], "voting");
    let again = p.cast("0.2", &first).await;
    for member in ["leafIndex", "entryHash", "receiptToken", "entry"] {
        assert_eq!(again[member], receipts[0][member], "{member}");
    }
    p.discloses_nothing(&receipts[0]).await;
    assert_eq!(
        p.refused(COUNT, "0.1", p.count_payload(10)).await,
        "voting/election/ticket-count:notOpen"
    );

    let closed = p.ok("election/close", "0.2", none.clone()).await;
    assert_eq!(closed["election"]["state"], "closed", "{closed}");
    assert_eq!(closed["election"]["crowdFloor"], 10);
    p.restart();
    // Closed, published, and nothing opened until the community has counted.
    let kinds = p.kinds().await;
    assert!(kinds.contains(&"closedEarly".to_string()), "{kinds:?}");
    assert!(!kinds.contains(&"revealedCast".to_string()));
    assert!(matches!(p.audited(10).await, Outcome::AwaitingCount));
    p.discloses_nothing(&receipts[1]).await;
    p.restart();

    let counted = p.count(10).await;
    assert_eq!(counted["election"]["state"], "tallied", "{counted}");
    assert_eq!(counted["election"]["ticketsIssued"], 10);
    p.restart();
    let kinds = p.kinds().await;
    let count = |k: &str| kinds.iter().filter(|x| *x == k).count();
    // Every one, the replaced one too.
    assert_eq!(count("committedCast"), 4);
    assert_eq!(count("revealedCast"), 4);
    assert_eq!(count("ticketCount"), 1);
    assert_eq!(kinds.last().unwrap(), "result");

    let result = p.ok("result/show", "0.2", none.clone()).await;
    assert_eq!(result["result"]["ballotsCounted"], 3);
    assert_eq!(
        result["result"]["questions"][0]["choice"],
        json!({ "ana": 3, "bo": 0 })
    );
    // The older version of a read gives the same result.
    assert_eq!(p.ok("result/show", "0.1", none.clone()).await, result);
    let Outcome::Tallied(v) = p.audited(10).await else {
        panic!("not tallied");
    };
    assert_eq!(v.ballots_counted, 3);

    let page = p.sel(json!({ "from": 0, "limit": 1000 }));
    assert_eq!(
        p.refused("board/read", "0.2", page).await,
        "unsupportedVersion"
    );
    // A receipt from before the close is honoured by the board as it ended.
    let size = |v: &Value| v["head"]["treeSize"].clone();
    let end = p.ok("board/head", "0.2", none).await;
    let q = p.sel(json!({ "firstSize": size(&receipts[0]), "secondSize": size(&end) }));
    let proof = p.ok("board/consistency", "0.2", q.clone()).await;
    assert_eq!(proof, p.ok("board/consistency", "0.1", q).await);
    assert!(!proof["path"].as_array().unwrap().is_empty());
}

/// VTI-VOT-065, VTI-VOT-066: below the crowd floor, or below the text threshold, no version of any
/// read gives out a ballot, an answer or a result, then or after a restart, and no second count
/// changes it.
#[tokio::test]
async fn a_withheld_election_is_disclosed_by_no_version_of_any_read() {
    for (tickets, voters) in [(9, 2), (12, 9)] {
        let mut p = Poll::new(10, |m| {
            m["questions"].as_array_mut().unwrap().push(json!({
                "key": "why", "type": "text", "maxLength": 200, "optional": false }));
        });
        p.register("0.5").await;
        let mut receipt = Value::Null;
        for n in 1..=voters {
            let answers = json!([{ "question": "chair", "choice": ["ana"] },
                                 { "question": "why", "text": WROTE }]);
            receipt = p.cast("0.2", &p.vote(n, answers)).await;
        }
        p.ok("election/close", "0.2", p.sel(json!({}))).await;
        let counted = p.count(tickets).await;
        assert_eq!(counted["election"]["state"], "closed", "{counted}");
        for _ in 0..2 {
            p.discloses_nothing(&receipt).await;
            assert_eq!(p.kinds().await.last().unwrap(), "ticketCount");
            let is = p.audited(tickets).await;
            let want = if tickets == 9 {
                Withheld::BelowCrowdFloor {
                    issued: 9,
                    floor: 10,
                }
            } else {
                Withheld::BelowTextThreshold {
                    tags: 9,
                    threshold: 10,
                }
            };
            assert!(
                matches!(&is, Outcome::WithheldForGood(w) if *w == want),
                "{is:?}"
            );
            let more = p.refused(COUNT, "0.1", p.count_payload(50)).await;
            assert_eq!(more, "voting/election/ticket-count:alreadyCounted");
            p.restart();
        }
        // What opens the casts is off the disk, and with it any way to go back on this.
        let disk = on_disk(&p.dir.join("journal"));
        assert!(!disk.contains(WROTE) && !disk.contains("\"nonce\""));
    }
}

fn on_disk(dir: &std::path::Path) -> String {
    let mut all = String::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        if path.is_dir() {
            all += &on_disk(&path);
        } else {
            all += &String::from_utf8_lossy(&std::fs::read(path).unwrap());
        }
    }
    all
}

/// VTI-VOT-067: a small group vote runs by a floor of 2, and is withheld below that too.
#[tokio::test]
async fn a_small_group_vote_is_disclosed_from_two_tickets() {
    for tickets in [1, 2] {
        let p = Poll::new(2, |m| m["smallGroup"] = json!(true));
        let a = p.register("0.5").await;
        assert_eq!(a["election"]["crowdFloor"], 2);
        for n in 1..=tickets {
            p.cast("0.2", &p.vote(n, chair("bo"))).await;
        }
        p.ok("election/close", "0.2", p.sel(json!({}))).await;
        p.count(tickets).await;
        let is = p.audited(tickets).await;
        if tickets == 2 {
            assert!(
                matches!(&is, Outcome::Tallied(v) if v.ballots_counted == 2),
                "{is:?}"
            );
        } else {
            let want = Withheld::BelowCrowdFloor {
                issued: 1,
                floor: 2,
            };
            assert!(
                matches!(&is, Outcome::WithheldForGood(w) if *w == want),
                "{is:?}"
            );
        }
    }
}

/// The count is the community's own signed statement (VTI-VOT-066): held to a proof, to the window
/// every consequential request is held to and to one answer per document, and entered on the board
/// as it was received.
#[tokio::test]
async fn a_ticket_count_is_taken_from_the_community_alone_once_and_as_sent() {
    let mut p = Poll::new(10, |_| {});
    p.register("0.5").await;
    p.cast("0.2", &p.vote(1, chair("ana"))).await;
    p.ok("election/close", "0.2", p.sel(json!({}))).await;
    let closed = p.kinds().await;

    let own = |c: &str| format!("voting/election/ticket-count:{c}");
    let stranger = one_time();
    // Another community's word, about this election or one that is not here, is worth the same.
    let mut elsewhere = p.count_payload(10);
    elsewhere["electionId"] = json!("no-such");
    for payload in [p.count_payload(10), elsewhere.clone()] {
        let a = p.ask_as(Some(&stranger), COUNT, "0.1", payload).await;
        assert_eq!(code(&a), "permissionDenied");
    }
    assert_eq!(
        p.refused(COUNT, "0.1", elsewhere).await,
        own("electionUnknown")
    );
    let mut other = p.count_payload(10);
    other["manifestDigest"] = json!(digest_multibase(&[7; 32]));
    assert_eq!(
        p.refused(COUNT, "0.1", other).await,
        own("manifestMismatch")
    );

    let good = p.count_request(10).await;
    let mut unsigned = good.clone();
    unsigned.as_object_mut().unwrap().remove("proof");
    let mut changed = good.clone();
    changed["payload"]["ticketsIssued"] = json!(11);
    // Signed by a stranger in the community's name.
    let mut forged = signed(good.clone(), &stranger).await;
    forged["issuer"] = json!(p.community.did);
    let mut stale = good.clone();
    stale["issuedAt"] = json!(stamp(SystemTime::now() - Duration::from_secs(40 * 86_400)));
    let stale = signed(stale, &p.community).await;
    let mut undated = good.clone();
    undated.as_object_mut().unwrap().remove("issuedAt");
    let undated = signed(undated, &p.community).await;
    let mut to_another = good.clone();
    to_another["recipient"] = json!(stranger.did);
    let to_another = signed(to_another, &p.community).await;
    let mut codes = Vec::new();
    for d in [&unsigned, &changed, &forged, &stale, &undated, &to_another] {
        let (status, a) = p.send(d).await;
        assert!(status.is_client_error(), "{status}: {a}");
        codes.push(code(&a["payload"]));
    }
    assert_eq!(
        codes,
        [
            "proofRequired",
            "proofInvalid",
            "proofInvalid",
            "expired",
            "malformedRequest",
            "wrongRecipient"
        ]
    );
    assert_eq!(p.kinds().await, closed, "none of them reached the board");

    // The disk fails under it: nothing is entered, and the same document is taken once it is well.
    p.full.store(true, Ordering::SeqCst);
    let (status, a) = p.send(&good).await;
    assert!(status.is_server_error(), "{status}: {a}");
    p.full.store(false, Ordering::SeqCst);
    let (status, first) = p.send(&good).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    // Sent again it is answered as it was, across a restart too, and enters nothing.
    let board = p.kinds().await;
    p.restart();
    assert_eq!(p.send(&good).await, (StatusCode::OK, first));
    // Another document saying the same is no news, and one saying otherwise is refused.
    p.count(10).await;
    let (_, a) = p.send(&p.count_request(11).await).await;
    assert_eq!(code(&a["payload"]), own("alreadyCounted"));
    // As is another under the first one's id.
    let mut same_id = p.count_request(11).await;
    same_id["id"] = good["id"].clone();
    let (_, a) = p.send(&signed(same_id, &p.community).await).await;
    assert_eq!(code(&a["payload"]), "idConflict");
    assert_eq!(p.kinds().await, board);

    let entries = p.entries().await;
    let held: Vec<_> = entries
        .iter()
        .filter(|e| e["kind"] == "ticketCount")
        .collect();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0]["request"], good, "on the board exactly as received");
}

/// An election that cannot be read is `unavailable` to its community and is not made known to
/// anyone else who offers to count its tickets.
#[tokio::test]
async fn an_unreadable_election_is_not_made_known_to_a_stranger_counting() {
    let mut p = Poll::new(10, |_| {});
    p.register("0.5").await;
    let journal = std::fs::read_dir(p.dir.join("journal")).unwrap();
    for e in journal {
        std::fs::write(e.unwrap().path().join("election.json"), b"{ cut").unwrap();
    }
    p.restart();
    let a = p
        .ask_as(Some(&one_time()), COUNT, "0.1", p.count_payload(10))
        .await;
    assert_eq!(code(&a), "permissionDenied");
    assert_eq!(
        p.refused(COUNT, "0.1", p.count_payload(10)).await,
        "unavailable"
    );
}

/// CONVENTIONS §10: an election is run by the version it was registered under, whichever version
/// of a later task names it. An earlier one named by the newer versions.
#[tokio::test]
async fn an_earlier_election_keeps_its_rules_under_every_newer_version() {
    let p = Poll::new(10, |_| {});
    p.register("0.4").await;
    let none = p.sel(json!({}));
    let vote = p.vote(1, chair("ana"));
    let r = p.cast("0.2", &vote).await;
    // Its board holds the cast itself, so a newer receipt has no commitment to show.
    assert!(r.get("entry").is_none(), "{r}");
    let a = p.cast("0.1", &vote).await;
    for member in ["leafIndex", "entryHash", "receiptToken"] {
        assert_eq!(a[member], r[member], "{member}");
    }
    let same = async |task: &str, old: &str, new: &str, extra: Value| {
        let (a, mut b) = (
            p.ok(task, old, p.sel(extra.clone())).await,
            p.ok(task, new, p.sel(extra)).await,
        );
        // A head is stamped when it is signed.
        for at in ["/head/issuedAt", "/election/head/issuedAt"] {
            if let (Some(x), Some(y)) = (a.pointer(at), b.pointer_mut(at)) {
                *y = x.clone();
            }
        }
        assert_eq!(a, b, "{task}");
        a
    };
    // Published at once, as ever.
    let page = json!({ "from": 0, "limit": 1000 });
    let board = same("board/read", "0.2", "0.3", page.clone()).await;
    assert!(board["entries"].to_string().contains("\"kind\":\"cast\""));
    same("board/head", "0.1", "0.2", json!({})).await;
    let sizes = json!({ "firstSize": 1, "secondSize": 2 });
    same("board/consistency", "0.1", "0.2", sizes).await;
    let shown = same("election/show", "0.4", "0.5", json!({})).await;
    assert!(shown["election"].get("crowdFloor").is_none());
    // Registered under the rules it has, whatever is sent later.
    let mut again = p.registration();
    again["crowdFloor"] = json!(10);
    assert_eq!(
        p.refused("election/register", "0.5", again).await,
        "voting/election/register:alreadyRegistered"
    );

    let closed = p.ok("election/close", "0.2", none.clone()).await;
    assert_eq!(closed["election"]["state"], "tallied", "{closed}");
    assert!(closed["election"].get("crowdFloor").is_none());
    let result = same("result/show", "0.1", "0.2", json!({})).await;
    assert_eq!(result["result"]["ballotsCounted"], 1);
    same("board/read", "0.2", "0.3", page).await;
    // It has no floor to hold a count to.
    assert_eq!(
        p.refused(COUNT, "0.1", p.count_payload(10)).await,
        "voting/election/ticket-count:countNotTaken"
    );
}

/// The other way about: an election registered under 0.5, named by the older versions. It is
/// committed and gated the same, and a version that cannot say what a reader needs is refused.
#[tokio::test]
async fn a_0_5_election_keeps_its_rules_under_every_older_version() {
    let p = Poll::new(10, |_| {});
    p.register("0.5").await;
    let none = p.sel(json!({}));
    let vote = p.vote(1, chair("ana"));
    // Committed all the same. 0.1's receipt has nowhere to show the commitment; 0.2's does, to the
    // same cast sent again.
    let old = p.cast("0.1", &vote).await;
    assert!(old.get("entry").is_none(), "{old}");
    let new = p.cast("0.2", &vote).await;
    assert_eq!(new["entry"]["kind"], "committedCast");
    assert_eq!(new["entryHash"], old["entryHash"]);
    for v in ["0.2", "0.3", "0.4"] {
        let a = p.refused("election/show", v, none.clone()).await;
        assert_eq!(a, "unsupportedVersion", "{v}");
        let a = p.refused("election/register", v, p.registration()).await;
        assert_eq!(a, "voting/election/register:alreadyRegistered", "{v}");
    }
    let closed = p.ok("election/close", "0.1", none.clone()).await;
    assert_eq!(closed["election"]["state"], "closed", "gated: {closed}");
    assert!(closed["election"].get("crowdFloor").is_none());
    p.discloses_nothing(&new).await;
    p.count(10).await;
    let page = p.sel(json!({ "from": 0, "limit": 1000 }));
    assert_eq!(
        p.refused("board/read", "0.2", page).await,
        "unsupportedVersion"
    );
    assert_eq!(
        p.ok("result/show", "0.1", none.clone()).await,
        p.ok("result/show", "0.2", none).await
    );
}

/// VTI-VOT-004: a refused cast, or a question about one, is logged without its signer or anything
/// it carries, and with it nothing the ballot box keeps back is.
#[tokio::test]
async fn no_cast_nonce_or_receipt_token_is_logged() {
    let p = Poll::new(10, |m| {
        m["questions"].as_array_mut().unwrap().push(json!({
            "key": "why", "type": "text", "maxLength": 20, "optional": true }));
    });
    p.register("0.5").await;
    let good = p.vote(
        1,
        json!([{ "question": "chair", "choice": ["ana"] },
                                { "question": "why", "text": WROTE }]),
    );
    let receipt = p.cast("0.2", &good).await;
    let voter = one_time();
    let mut secrets = BTreeSet::from([WROTE.to_string(), voter.did.clone()]);
    secrets.insert(receipt["receiptToken"].as_str().unwrap().to_string());
    // Each breaks a rule whose refusal could quote it.
    let marked = "markedballotvalue";
    secrets.insert(marked.into());
    let mut casts = Vec::new();
    for at in [
        "/cast/ballot/answers/0/choice",
        "/cast/ballot/answers/0/question",
        "/cast/ballot/answers",
        "/cast/ballot/manifestDigest",
        "/cast/attestation",
        "/cast",
    ] {
        let mut c = good.clone();
        *c.pointer_mut(at).unwrap() = json!(marked);
        casts.push(c);
    }
    for c in casts {
        for (task, v) in [
            ("ballot/cast", "0.1"),
            ("ballot/cast", "0.2"),
            ("ballot/cast-encrypted", "0.1"),
        ] {
            let a = p.ask_as(Some(&voter), task, v, c.clone()).await;
            assert!(a.get("code").is_some(), "{a}");
        }
    }
    for token in [
        receipt["receiptToken"].clone(),
        json!([receipt["receiptToken"]]),
    ] {
        let q = p.sel(json!({ "leafIndex": 0, "treeSize": 999, "receiptToken": token }));
        let a = p.ask_as(Some(&voter), "board/inclusion", "0.1", q).await;
        assert!(a.get("code").is_some(), "{a}");
    }
    let kept = on_disk(&p.dir.join("journal"));
    let nonce = kept
        .split("\"nonce\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    secrets.insert(nonce.to_string());
    let log = logged();
    assert!(log.contains("refused"), "the log is being read");
    for s in &secrets {
        let line = log.lines().find(|l| l.contains(s.as_str()));
        assert!(line.is_none(), "{s} is logged: {}", line.unwrap());
    }
}

/// VTI-VOT-066 for an encrypted election: its trustees form the key, and nothing of it is decrypted
/// before the community's count is on the board. With a restart between the steps, and the two
/// versions of each trustee's task side by side.
#[tokio::test]
async fn an_encrypted_election_is_decrypted_only_once_its_tickets_are_counted() {
    let trustees = [one_time(), one_time(), one_time()];
    // Long enough for the key to be formed before voting opens.
    let opens = SystemTime::now() + Duration::from_secs(20);
    let mut p = Poll::new(10, |m| {
        m["secrecy"] = json!("sealed");
        m["trustees"] = json!({ "threshold": 2,
            "dids": trustees.iter().map(|t| &t.did).collect::<Vec<_>>() });
        m["votingOpensAt"] = json!(stamp(opens));
    });
    p.register("0.5").await;
    let none = p.sel(json!({}));
    let ctx = p.election().trustee_context();
    let th = Threshold::new(2, 3).unwrap();
    let step = async |p: &Poll, j: usize, task: &str, version: &str, extra: Value| {
        let extra = p.sel(extra);
        p.ask_as(
            Some(&trustees[j]),
            &format!("trustees/{task}"),
            version,
            extra,
        )
        .await
    };
    let status = async |p: &Poll, version: &str| {
        p.ask_as(
            Some(&trustees[0]),
            "trustees/status",
            version,
            p.sel(json!({})),
        )
        .await
    };
    let phase = |a: Value, want: &str| assert_eq!(a["phase"], want, "{a}");

    // Before the count both versions of the status say the same, so an older client can take part.
    let mut transport: Vec<TransportSecret> = (1..=3)
        .map(|j| TransportSecret::generate(j, &mut OsRng))
        .collect();
    for (j, t) in transport.iter_mut().enumerate() {
        let key = wire::transport_key_value(&t.publish(&ctx, &mut OsRng));
        let a = step(&p, j, "enrol", "0.1", json!({ "transportKey": key })).await;
        assert!(a.get("code").is_none(), "{a}");
    }
    p.restart();
    phase(status(&p, "0.1").await, "dealing");
    let s = status(&p, "0.2").await;
    let keys: Vec<_> = s["transportKeys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| wire::transport_key(v).unwrap())
        .collect();
    for i in 1..=3u32 {
        let (dealing, shares) = deal(i, th, &ctx, &mut OsRng).unwrap();
        let shares = shares
            .iter()
            .map(|s| {
                let to = &keys[s.recipient as usize - 1];
                (s.recipient, seal_share(s, to, &ctx, &mut OsRng).unwrap())
            })
            .collect();
        let sealed = vti_voting::ceremony::SealedDealing { dealing, shares };
        let dealing = json!({ "dealing": wire::dealing_value(&sealed) });
        let a = step(&p, i as usize - 1, "deal", "0.1", dealing).await;
        assert!(a.get("code").is_none(), "{a}");
    }
    p.restart();
    let s = status(&p, "0.1").await;
    phase(s.clone(), "confirming");
    let dealings: Vec<_> = s["dealings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| wire::dealing(v).unwrap())
        .collect();
    let mut shares: Vec<Vec<Share>> = Vec::new();
    for (j, t) in transport.iter().enumerate() {
        shares.push(
            dealings
                .iter()
                .map(|sd| {
                    let s = open_share(t, sd.dealing.dealer, &sd.shares[&t.trustee], &ctx).unwrap();
                    verify_share(&sd.dealing, &s).unwrap();
                    s
                })
                .collect(),
        );
        let ok = json!({ "trustee": j + 1, "complaints": [] });
        let a = step(&p, j, "confirm", "0.1", ok).await;
        assert!(a.get("code").is_none(), "{a}");
    }
    p.restart();
    let s = status(&p, "0.2").await;
    phase(s.clone(), "keyed");
    let ek = wire::election_key(&s["electionKey"], th).unwrap();
    let plain: Vec<Dealing> = dealings.iter().map(|d| d.dealing.clone()).collect();
    let keys: Vec<TrusteeKey> = transport
        .iter()
        .zip(&shares)
        .map(|(t, s)| TrusteeKey::from_shares(t.trustee, s, &plain, &ek).unwrap())
        .collect();

    let wait = opens.duration_since(SystemTime::now()).unwrap_or_default();
    tokio::time::sleep(wait + Duration::from_secs(1)).await;
    let (params, e) = (p.reg.params(&p.election()), p.election());
    let typed = serde_json::from_value(p.manifest.clone()).unwrap();
    for pick in ["ana", "bo"] {
        let voter = Voter::generate(&params, &mut OsRng).unwrap();
        let (req, state) = voter.ticket_request(&params, &e, &mut OsRng).unwrap();
        let id = voter.id(&params).unwrap();
        let pre = p.reg.issue_ticket(&e, &id, &req, &mut OsRng).unwrap();
        let ticket = voter.accept_ticket(&params, &e, &pre, state).unwrap();
        let ballot = json!({ "electionId": ID, "manifestDigest": digest_multibase(&p.digest),
                             "answers": chair(pick) });
        let tag = voter.tag_for(&params, &ticket, &mut OsRng).unwrap();
        let form = encrypted_form(&typed, &e, &ek, &ballot, &tag, &mut OsRng).unwrap();
        let cast = voter
            .cast_encrypted_wire(&params, &ticket, &form, &mut OsRng)
            .unwrap();
        let a = p
            .ask_as(
                Some(&one_time()),
                "ballot/cast-encrypted",
                "0.1",
                p.sel(json!({ "cast": cast })),
            )
            .await;
        assert_eq!(a["outcome"], "counted", "{a}");
    }
    p.restart();
    let a = p.ok("election/close", "0.2", none.clone()).await;
    assert_eq!(a["election"]["state"], "closed", "{a}");
    let head = a["election"]["head"].clone();

    // The community's word that they may decrypt, computed from the board as anyone reads it. The
    // audit gives no targets before the count; by the earlier rules, which know of none, they are
    // what a community in a hurry would authorize.
    let entries = p.entries().await;
    let verify = &resolver();
    let proven = ProvenRequests::prove(&entries, |r| async move {
        vti_common::auth::verify_trust_task_proof_value(&r, verify)
            .await
            .ok()
    })
    .await;
    let under = |rules| {
        vti_voting::audit::decryption(&rules, &p.manifest, &params, &entries, &proven).unwrap()
    };
    let crowd = CrowdRules::registered(&p.manifest, 10).unwrap();
    assert!(under(RuleSet::V0_5(crowd)).is_none());
    let closing = under(RuleSet::Earlier).expect("closed");
    let targets = closing.target_values();
    let authorize = p.sel(json!({
        "manifestDigest": digest_multibase(&p.digest),
        "head": head,
        "closedAt": closing.at,
        "targetCount": targets.len(),
        "targetsDigest": vti_voting::audit::targets_digest(&targets).unwrap(),
    }));
    let partials = |j: usize| {
        let of: Vec<Value> = targets
            .iter()
            .map(|tv| {
                let (target, ct) = wire::target(tv).unwrap();
                let d = partial_decrypt(&keys[j], &ct, &ctx, &mut OsRng);
                wire::partial_value(&target, &ct, &d)
            })
            .collect();
        json!({ "trustee": j + 1, "partials": of })
    };
    // Real targets and real partials, and too early for either version.
    assert_eq!(
        p.refused("trustees/authorize", "0.1", authorize.clone())
            .await,
        "voting/trustees/authorize:belowCrowdFloor"
    );
    for v in ["0.1", "0.2"] {
        let a = step(&p, 0, "decrypt", v, partials(0)).await;
        assert_eq!(code(&a), "voting/trustees/decrypt:notDecrypting", "{v}");
        assert_eq!(status(&p, v).await["targets"], json!([]), "{v}");
        let a = p.refused("result/show", v, none.clone()).await;
        assert_eq!(a, "voting/result/show:notTallied");
    }

    p.count(10).await;
    p.restart();
    // A trustee checks the floor itself: 0.1 cannot show it the count, and says so.
    let s = status(&p, "0.2").await;
    assert_eq!(s["ticketCount"]["payload"]["ticketsIssued"], 10, "{s}");
    assert_eq!(code(&status(&p, "0.1").await), "unsupportedVersion");
    p.ok("trustees/authorize", "0.1", authorize).await;
    p.restart();
    phase(status(&p, "0.2").await, "decrypting");
    let a = step(&p, 0, "decrypt", "0.1", partials(0)).await;
    assert!(a.get("code").is_none(), "{a}");
    p.restart();
    let a = step(&p, 1, "decrypt", "0.2", partials(1)).await;
    assert!(a.get("code").is_none(), "{a}");
    p.restart();

    let result = p.ok("result/show", "0.2", none).await;
    assert_eq!(
        result["result"]["questions"][0]["choice"],
        json!({ "ana": 1, "bo": 1 })
    );
    let is = p.audited(10).await;
    assert!(
        matches!(&is, Outcome::Tallied(v) if v.ballots_counted == 2),
        "{is:?}"
    );
}
