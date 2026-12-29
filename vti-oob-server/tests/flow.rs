//! The whole `auth/oob` flow against a host shaped like the VTN's: one
//! audience, no cookies or sessions, and a `redeem` that arms `K_b` as a key
//! delegated to act as the approver for a fixed `signingScope`.
//!
//! Proofs are not what this exercises (the host's verifiers are), so the test
//! host trusts a carried document's `issuer` and checks only the purpose the
//! crate asked for; the crate's own checks — lock, clocks, number, context,
//! replay, recipient, freshness and order — run as in production.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use trust_tasks_rs::TrustTask;
use vti_common::auth::session::now_epoch;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;
use vti_oob_server::delegation::{self, AlwaysLive, Delegation};
use vti_oob_server::types::StepProof;
use vti_oob_server::{
    Approved, Audience, Completion, Eligibility, Gate, HttpContext, OobHost, SignInEvent,
};
use vti_trust_task_server::{AcceptedIdStore, InMemoryAcceptedIds};

const SERVICE: &str = "did:webvh:scidvtn:vtn.example.org";
const ORIGIN: &str = "https://vtn.example.org";
const BASE: &str = "https://trusttasks.org/spec/auth/oob";
const SCOPE: &str = "vtn/groups";
/// The hold most tests use: they do not care how long a poll waits.
const SHORT_HOLD: std::time::Duration = std::time::Duration::from_millis(200);

/// Set how long `redeem` holds a poll, for as long as the returned permit lives.
///
/// The hold is one value for the process, and `cargo test` runs these tests in
/// one process (nextest does not). So a test that needs another hold than
/// [`SHORT_HOLD`] runs alone, and the others run at most
/// [`MAX_POLLS_PER_ADDRESS`](vti_oob_server::MAX_POLLS_PER_ADDRESS) at a time:
/// each has one poll open, all from one address, and that cap is process-wide
/// too.
async fn redeem_hold(hold: std::time::Duration) -> tokio::sync::SemaphorePermit<'static> {
    const ALL: usize = vti_oob_server::MAX_POLLS_PER_ADDRESS;
    static RUNNING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(ALL);
    let permits = if hold == SHORT_HOLD { 1 } else { ALL as u32 };
    let permit = RUNNING.acquire_many(permits).await.unwrap();
    vti_oob_server::set_redeem_hold_for_tests(hold);
    permit
}

/// A `proofValue` the test host's verifier refuses.
const FORGED: &str = "zForged";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
enum Only {
    #[default]
    Network,
}

impl Audience for Only {
    fn from_ext(ext: Option<&Value>) -> Result<Self, String> {
        match ext.and_then(|e| e.get(vti_oob_server::SESSION_EXT)) {
            None => Ok(Only::Network),
            Some(_) => Err("this service has one audience".into()),
        }
    }
    fn to_ext(self) -> Option<Value> {
        None
    }
}

struct NetworkHost {
    ks: KeyspaceHandle,
    accepted: InMemoryAcceptedIds,
    approvers: HashSet<String>,
    audited: Mutex<Vec<String>>,
    /// The reasons of the audited events that carry one.
    reasons: Mutex<Vec<String>>,
    /// `(stage, member)` of every audited event.
    members: Mutex<Vec<(String, Option<String>)>>,
    /// Whether this host may sign for `assertionMethod` (key assurance level
    /// 1); `false` is a level-2 identity (VTI-KEY-087).
    attested: bool,
    /// `serves_attested_steps` fails (the level cannot be read).
    level_unreadable: bool,
    /// The DID documents of approvers whose keys are judged by role, as the
    /// host's resolver would return them; an approver not here is level 1.
    approver_documents: HashMap<String, Value>,
    /// Keys this host records as acting for an approver (VTI-KEY-235).
    acting_keys: HashSet<String>,
    /// [`OobHost::prove_refusal_floor`]: zero unless a test measures it.
    prove_floor: std::time::Duration,
    /// How long verifying a carried proof takes: the resolution of a DID the
    /// host knows, which a DID it does not know never reaches (T15).
    resolve_delay: std::time::Duration,
    /// [`OobHost::carried_proof_timeout`]: the default unless a test
    /// shortens it.
    carried_timeout: std::time::Duration,
    /// The gate at which a known approver is refused with a reason the
    /// starter is to be told ([`Eligibility::RefusedTelling`]); `None` lets
    /// every known approver through.
    tell: Option<(Gate, String)>,
    /// What [`OobHost::complete`] answers instead of issuing: the re-check at
    /// `redeem` failing. `None` issues.
    complete_with: Option<Completion>,
}

#[async_trait::async_trait]
impl OobHost for NetworkHost {
    type Audience = Only;

    fn records(&self) -> &KeyspaceHandle {
        &self.ks
    }
    async fn service_did(&self) -> Option<String> {
        Some(SERVICE.into())
    }
    async fn public_url(&self) -> Option<String> {
        Some(ORIGIN.into())
    }
    async fn service_name(&self) -> Option<String> {
        Some("Example Network".into())
    }
    async fn serves_attested_steps(&self) -> Result<bool, String> {
        if self.level_unreadable {
            return Err("the key assurance level could not be read".into());
        }
        Ok(self.attested)
    }
    async fn sign_step(&self, response: &mut Value, how: StepProof) -> Result<(), String> {
        if how == StepProof::Attestation && !self.attested {
            return Err("no assertionMethod key in this process".into());
        }
        response["proof"] = proof(SERVICE, how.proof_purpose());
        Ok(())
    }
    async fn verify_authentication(&self, received: &Value) -> Result<String, AppError> {
        tokio::time::sleep(self.resolve_delay).await;
        if received["proof"]["proofValue"] == FORGED {
            return Err(AppError::Unauthorized("the proof does not verify".into()));
        }
        signed_for(received, "authentication")
    }
    fn prove_refusal_floor(&self) -> std::time::Duration {
        self.prove_floor
    }
    fn carried_proof_timeout(&self) -> std::time::Duration {
        self.carried_timeout
    }
    /// The approval verifier's two rules, over a trusted issuer: the
    /// relationship the version names, and an `operational` method from an
    /// approver that separates its keys by role (VTI-KEY-234).
    async fn verify_grant(&self, received: &Value, type_uri: &str) -> Result<String, AppError> {
        let purpose = vti_common::auth::required_proof_purpose(&type_uri.parse().unwrap())
            .map_err(|e| AppError::Unauthorized(e.to_string()))?;
        let signer = signed_for(received, purpose.as_str())?;
        if let Some(document) = self.approver_documents.get(&signer) {
            let vm = received["proof"]["verificationMethod"].as_str().unwrap();
            vta_sdk::key_assurance::approver::require_approver_method(document, vm)
                .map_err(|e| AppError::Unauthorized(e.to_string()))?;
        }
        Ok(signer)
    }
    async fn acts_for_approver(&self, signer: &str) -> Result<bool, AppError> {
        Ok(self.acting_keys.contains(signer))
    }
    fn accepted_ids(&self) -> &dyn AcceptedIdStore {
        &self.accepted
    }
    async fn gate(&self, gate: Gate, _: Only, did: &str) -> Result<Eligibility, AppError> {
        if let (Some((at, told)), true) = (&self.tell, self.approvers.contains(did))
            && *at == gate
        {
            return Ok(Eligibility::RefusedTelling {
                reason: format!("refused at the {gate:?} gate"),
                told: told.clone(),
            });
        }
        Ok(if self.approvers.contains(did) {
            Eligibility::Eligible
        } else {
            Eligibility::Refused {
                reason: "not a network member".into(),
            }
        })
    }
    fn signing_scope(&self, _: Only) -> Option<Vec<String>> {
        Some(vec![SCOPE.into()])
    }
    async fn audit(&self, event: SignInEvent<'_, Only>) {
        self.audited.lock().unwrap().push(event.stage.to_string());
        self.members
            .lock()
            .unwrap()
            .push((event.stage.to_string(), event.member.map(str::to_string)));
        if let Some(reason) = event.reason {
            self.reasons.lock().unwrap().push(reason.to_string());
        }
    }
    async fn complete(&self, approved: Approved<'_, Only>) -> Result<Completion, AppError> {
        if let Some(c) = &self.complete_with {
            return Ok(c.clone());
        }
        let Some(scope) = approved.signing_scope() else {
            return Ok(Completion::NotAuthorized);
        };
        delegation::record(
            &self.ks,
            &approved.record.start_key,
            &Delegation {
                approver_did: approved.subject.to_string(),
                scope,
                not_after: approved.not_after,
                grant_id: approved.grant_id(),
            },
        )
        .await?;
        Ok(Completion::Issued {
            display_name: approved.subject.to_string(),
            ends_at: approved.not_after,
        })
    }
}

fn signed_for(received: &Value, purpose: &str) -> Result<String, AppError> {
    if received["proof"]["proofPurpose"] != purpose {
        return Err(AppError::Unauthorized("wrong purpose".into()));
    }
    Ok(received["issuer"].as_str().unwrap_or_default().to_string())
}

fn proof(issuer: &str, purpose: &str) -> Value {
    json!({
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "verificationMethod": format!("{issuer}#key-0"),
        "created": vti_oob_server::rfc3339(now_epoch()),
        "proofPurpose": purpose,
        "proofValue": "zTestOnly",
    })
}

fn did_key(seed: u8) -> String {
    let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let mut buf = vec![0xed, 0x01];
    buf.extend_from_slice(&sk.verifying_key().to_bytes());
    format!(
        "did:key:{}",
        multibase::encode(multibase::Base::Base58Btc, &buf)
    )
}

/// The attested exchange's version of each task.
fn t(task: &str) -> String {
    let version = match task {
        "request" | "claim" | "redeem" => "0.2",
        "prove" | "respond" | "grant" => "0.3",
        _ => "0.1",
    };
    format!("{BASE}/{task}/{version}")
}

/// The operational exchange's version of each task (claim 0.4, prove 0.6,
/// identify 0.2, respond 0.4, grant 0.4); the starter's are shared.
fn t2(task: &str) -> String {
    let version = match task {
        "claim" | "respond" | "grant" => "0.4",
        "prove" => "0.6",
        "identify" | "request" | "redeem" => "0.2",
        _ => "0.1",
    };
    format!("{BASE}/{task}/{version}")
}

fn doc(issuer: &str, task: &str, payload: Value, parent: Option<&str>, purpose: &str) -> Value {
    typed(issuer, &t(task), payload, parent, purpose)
}

fn typed(
    issuer: &str,
    type_uri: &str,
    payload: Value,
    parent: Option<&str>,
    purpose: &str,
) -> Value {
    let mut d = json!({
        "id": format!("urn:uuid:{}", uuid_like()),
        "type": type_uri,
        "issuer": issuer,
        "recipient": SERVICE,
        "issuedAt": vti_oob_server::rfc3339(now_epoch()),
        "payload": payload,
        "proof": proof(issuer, purpose),
    });
    if let Some(p) = parent {
        d["parentThreadId"] = json!(p);
    }
    d
}

fn uuid_like() -> String {
    let id = vti_oob_server::new_request_id();
    let hex: String = id.bytes().map(|b| format!("{:02x}", b)).collect();
    format!(
        "{}-{}-4{}-8{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[13..16],
        &hex[17..20],
        &hex[20..32]
    )
}

/// One document through the handlers, over HTTPS from `ip`.
async fn send(
    host: &NetworkHost,
    d: Value,
    ip: &str,
    origin: Option<&str>,
) -> (Value, Vec<String>) {
    let doc: TrustTask<Value> = serde_json::from_value(d).unwrap();
    let type_uri = doc.type_uri.to_string();
    assert!(vti_oob_server::precheck(&doc, &type_uri).is_none());
    let signer = doc.issuer.clone().unwrap();
    let http = HttpContext::new(
        ip.parse::<IpAddr>().unwrap(),
        Some("Mozilla/5.0 (Macintosh) Firefox/140.0".into()),
        origin.map(str::to_string),
        Some("vtn.example.org".into()),
    );
    let outcome = HttpContext::scope(
        Arc::clone(&http),
        vti_oob_server::dispatch(host, doc, &type_uri, signer),
    )
    .await
    .expect("an auth/oob type");
    (
        serde_json::from_slice(&outcome.body).unwrap(),
        http.take_cookies(),
    )
}

fn code(v: &Value) -> &str {
    v["payload"]["code"].as_str().unwrap_or_default()
}

async fn host(approvers: &[&str]) -> (NetworkHost, tempfile::TempDir) {
    host_at(approvers, true).await
}

/// A host that may (`attested`, level 1) or may not (level 2) sign for
/// `assertionMethod`.
async fn host_at(approvers: &[&str], attested: bool) -> (NetworkHost, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
        data_dir: dir.path().to_path_buf(),
    })
    .unwrap();
    (
        NetworkHost {
            ks: store.keyspace("oob").unwrap(),
            accepted: InMemoryAcceptedIds::default(),
            approvers: approvers.iter().map(|s| s.to_string()).collect(),
            audited: Mutex::new(Vec::new()),
            reasons: Mutex::new(Vec::new()),
            members: Mutex::new(Vec::new()),
            attested,
            level_unreadable: false,
            approver_documents: HashMap::new(),
            acting_keys: HashSet::new(),
            prove_floor: std::time::Duration::ZERO,
            resolve_delay: std::time::Duration::ZERO,
            carried_timeout: vti_oob_server::DEFAULT_CARRIED_PROOF_TIMEOUT,
            tell: None,
            complete_with: None,
        },
        dir,
    )
}

#[tokio::test]
async fn a_wallet_approves_k_b_and_redeem_arms_it_as_a_delegated_key() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (h, _dir) = host(&[alice]).await;
    let (k_b, k_a) = (did_key(1), did_key(2));
    let (browser, phone) = ("192.0.2.10", "192.0.2.10");

    // request
    let (r, _) = send(
        &h,
        doc(
            &k_b,
            "request",
            json!({ "purpose": "login", "mode": "scan" }),
            None,
            "authentication",
        ),
        browser,
        Some(ORIGIN),
    )
    .await;
    let id = r["payload"]["requestId"]
        .as_str()
        .expect("a request id")
        .to_string();
    assert!(r["payload"].get("ext").is_none(), "one audience: no ext");

    // claim: step 1, signed, naming the service; no ext.
    let (s1, _) = send(
        &h,
        doc(
            &k_a,
            "claim",
            json!({ "requestId": id }),
            Some(&id),
            "authentication",
        ),
        phone,
        None,
    )
    .await;
    assert_eq!(s1["payload"]["service"]["did"], SERVICE, "{s1}");
    assert_eq!(s1["payload"]["service"]["name"], "Example Network");
    assert!(s1["proof"].is_object() && s1["payload"].get("ext").is_none());

    // The browser learns the number.
    let (p, _) = send(
        &h,
        doc(
            &k_b,
            "redeem",
            json!({ "requestId": id }),
            None,
            "authentication",
        ),
        browser,
        Some(ORIGIN),
    )
    .await;
    assert_eq!(code(&p), "auth/oob/redeem:pending", "{p}");
    let number = p["payload"]["details"]["matchNumber"]
        .as_str()
        .unwrap()
        .to_string();

    // prove: step 2 offers the host's scope.
    let identify = doc(
        alice,
        "identify",
        json!({ "requestId": id, "approverKey": k_a, "enteredNumber": number }),
        None,
        "authentication",
    );
    let (s2, _) = send(
        &h,
        doc(
            &k_a,
            "prove",
            json!({ "identify": identify }),
            None,
            "authentication",
        ),
        phone,
        None,
    )
    .await;
    assert_eq!(s2["payload"]["identifiedAs"], alice, "{s2}");
    assert_eq!(s2["payload"]["signingScope"], json!([SCOPE]));
    assert_eq!(s2["payload"]["requester"]["sameNetwork"], true);

    // respond: a grant over the real step 2.
    let not_after = now_epoch() + 600;
    let grant = doc(
        alice,
        "grant",
        json!({
            "requestId": id,
            "decision": "approve",
            "sessionKey": k_b,
            "approverKey": k_a,
            "origin": ORIGIN,
            "contextDigest": vti_oob_server::context_digest(&s2).unwrap(),
            "sessionEndsAt": vti_oob_server::rfc3339(not_after),
            "signingScope": [SCOPE],
        }),
        None,
        "assertionMethod",
    );
    let grant_id = grant["id"].as_str().unwrap().to_string();
    let (rs, _) = send(
        &h,
        doc(
            &k_a,
            "respond",
            json!({ "grant": grant }),
            None,
            "authentication",
        ),
        phone,
        None,
    )
    .await;
    assert_eq!(rs["payload"]["status"], "approved", "{rs}");

    // redeem: no cookies; K_b is now delegated for the scope, and nothing else.
    let (done, cookies) = send(
        &h,
        doc(
            &k_b,
            "redeem",
            json!({ "requestId": id }),
            None,
            "authentication",
        ),
        browser,
        Some(ORIGIN),
    )
    .await;
    assert_eq!(done["payload"]["subject"], alice, "{done}");
    assert_eq!(done["payload"]["amr"], json!(["did", "oob", "uv"]));
    assert_eq!(
        done["payload"]["sessionEndsAt"],
        vti_oob_server::rfc3339(not_after)
    );
    assert!(cookies.is_empty());
    let armed = delegation::armed::<Delegation, _>(
        &h.ks,
        &k_b,
        "https://trusttasks.org/spec/vtn/groups/register/0.1",
        &AlwaysLive,
    )
    .await
    .unwrap()
    .expect("K_b is delegated");
    assert_eq!(armed.approver_did, alice);
    assert_eq!(armed.grant_id.as_deref(), Some(grant_id.as_str()));
    assert!(
        delegation::armed::<Delegation, _>(&h.ks, &k_b, &t("request"), &AlwaysLive)
            .await
            .unwrap()
            .is_none(),
        "never an auth/* task"
    );

    // Spent: a second redeem is refused.
    let (again, _) = send(
        &h,
        doc(
            &k_b,
            "redeem",
            json!({ "requestId": id }),
            None,
            "authentication",
        ),
        browser,
        Some(ORIGIN),
    )
    .await;
    assert_eq!(code(&again), "auth/oob:alreadyDecided", "{again}");
    assert_eq!(
        *h.audited.lock().unwrap(),
        ["requested", "claimed", "proved", "approved", "redeemed"]
    );
}

#[tokio::test]
async fn an_unknown_approver_is_refused_before_resolution_and_the_request_declines() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let (h, _dir) = host(&[]).await;
    let (k_b, k_a) = (did_key(3), did_key(4));
    let (r, _) = send(
        &h,
        doc(
            &k_b,
            "request",
            json!({ "purpose": "login", "mode": "scan" }),
            None,
            "authentication",
        ),
        "192.0.2.20",
        Some(ORIGIN),
    )
    .await;
    let id = r["payload"]["requestId"].as_str().unwrap().to_string();
    send(
        &h,
        doc(
            &k_a,
            "claim",
            json!({ "requestId": id }),
            Some(&id),
            "authentication",
        ),
        "192.0.2.21",
        None,
    )
    .await;
    let (p, _) = send(
        &h,
        doc(
            &k_b,
            "redeem",
            json!({ "requestId": id }),
            None,
            "authentication",
        ),
        "192.0.2.20",
        Some(ORIGIN),
    )
    .await;
    let number = p["payload"]["details"]["matchNumber"]
        .as_str()
        .unwrap()
        .to_string();
    let mallory = "did:webvh:scidm:mallory.example.org";
    let identify = doc(
        mallory,
        "identify",
        json!({ "requestId": id, "approverKey": k_a, "enteredNumber": number }),
        None,
        "authentication",
    );
    let (pr, _) = send(
        &h,
        doc(
            &k_a,
            "prove",
            json!({ "identify": identify }),
            None,
            "authentication",
        ),
        "192.0.2.21",
        None,
    )
    .await;
    assert_eq!(code(&pr), "auth/oob:notAuthorized", "{pr}");
    assert!(
        pr["payload"].get("details").is_none_or(Value::is_null),
        "T15: no reason"
    );
    let (d, _) = send(
        &h,
        doc(
            &k_b,
            "redeem",
            json!({ "requestId": id }),
            None,
            "authentication",
        ),
        "192.0.2.20",
        Some(ORIGIN),
    )
    .await;
    assert_eq!(code(&d), "auth/oob/redeem:declined", "{d}");
}

#[tokio::test]
async fn request_is_https_only_same_origin_only_and_audiences_are_the_hosts() {
    let (h, _dir) = host(&[]).await;
    let k_b = did_key(5);
    // Off the HTTPS door.
    let d: TrustTask<Value> = serde_json::from_value(doc(
        &k_b,
        "request",
        json!({ "purpose": "login", "mode": "scan" }),
        None,
        "authentication",
    ))
    .unwrap();
    let type_uri = d.type_uri.to_string();
    let off = vti_oob_server::dispatch(&h, d, &type_uri, k_b.clone())
        .await
        .unwrap();
    let off: Value = serde_json::from_slice(&off.body).unwrap();
    assert_eq!(off["payload"]["code"], "permissionDenied", "{off}");
    // Another site's page.
    let (r, _) = send(
        &h,
        doc(
            &k_b,
            "request",
            json!({ "purpose": "login", "mode": "scan" }),
            None,
            "authentication",
        ),
        "192.0.2.30",
        Some("https://evil.example"),
    )
    .await;
    assert_eq!(code(&r), "permissionDenied", "{r}");
    // An audience this host does not serve.
    let ext = json!({ vti_oob_server::SESSION_EXT: { "audience": "admin" } });
    let (r, _) = send(
        &h,
        doc(
            &k_b,
            "request",
            json!({ "purpose": "login", "mode": "scan", "ext": ext }),
            None,
            "authentication",
        ),
        "192.0.2.30",
        Some(ORIGIN),
    )
    .await;
    assert_eq!(code(&r), "malformedRequest", "{r}");
}

#[test]
fn precheck_refuses_any_signer_but_an_ed25519_did_key() {
    let d: TrustTask<Value> = serde_json::from_value(doc(
        "did:webvh:scidalice:alice.example.org",
        "claim",
        json!({ "requestId": "x" }),
        None,
        "authentication",
    ))
    .unwrap();
    let refused = vti_oob_server::precheck(&d, &t("claim")).expect("refused");
    let body: Value = serde_json::from_slice(&refused.body).unwrap();
    assert_eq!(body["payload"]["code"], "auth/oob:keyUnsupported");
    assert!(
        vti_oob_server::precheck(&d, "https://trusttasks.org/spec/vtn/groups/register/0.1")
            .is_none()
    );
}

// ── The operational exchange (claim 0.4, prove 0.6, respond 0.4) ────────────

/// Open a request from `browser`, claim it with `claim_type`, and read the
/// number the browser is shown. Returns the request id, step 1 as signed and
/// the claim's `id`.
async fn open_and_claim(
    h: &NetworkHost,
    k_b: &str,
    k_a: &str,
    claim_type: &str,
) -> (String, Value, String, String) {
    let (r, _) = send(
        h,
        typed(
            k_b,
            &t("request"),
            json!({ "purpose": "login", "mode": "scan" }),
            None,
            "authentication",
        ),
        "192.0.2.40",
        Some(ORIGIN),
    )
    .await;
    let id = r["payload"]["requestId"].as_str().unwrap().to_string();
    let claim = typed(
        k_a,
        claim_type,
        json!({ "requestId": id }),
        Some(&id),
        "authentication",
    );
    let claim_id = claim["id"].as_str().unwrap().to_string();
    let (s1, _) = send(h, claim, "192.0.2.40", None).await;
    let (p, _) = send(
        h,
        typed(
            k_b,
            &t("redeem"),
            json!({ "requestId": id }),
            None,
            "authentication",
        ),
        "192.0.2.40",
        Some(ORIGIN),
    )
    .await;
    let number = p["payload"]["details"]["matchNumber"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_default();
    (id, s1, claim_id, number)
}

/// The proof a signed reply carries, and that it answers `request_id`'s
/// document from the lock key `k_a` (VTI-KEY-088: `recipient` is the lock
/// key, `threadId` the request's `id`).
fn assert_reply(reply: &Value, purpose: &str, k_a: &str, answers: &str) {
    assert_eq!(reply["proof"]["proofPurpose"], purpose, "{reply}");
    assert_eq!(reply["issuer"], SERVICE, "{reply}");
    assert_eq!(reply["recipient"], k_a, "{reply}");
    assert_eq!(reply["threadId"], answers, "{reply}");
}

/// A level-2 service (no `assertionMethod` key in the process) answers the
/// whole operational exchange, every reply signed for `authentication` and
/// addressed to the lock key (VTI-KEY-087, VTI-KEY-088; claim/0.4 service
/// item 4, prove/0.6 service item 6).
#[tokio::test]
async fn vti_key_087_a_level_2_service_signs_in_with_the_operational_exchange() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (h, _dir) = host_at(&[alice], false).await;
    let (k_b, k_a) = (did_key(11), did_key(12));

    let (id, s1, claim_id, number) = open_and_claim(&h, &k_b, &k_a, &t2("claim")).await;
    assert_eq!(s1["type"], format!("{}#response", t2("claim")), "{s1}");
    assert_reply(&s1, "authentication", &k_a, &claim_id);
    assert_eq!(s1["payload"]["purpose"], "login");
    assert_eq!(number.len(), 2, "login keeps two digits");

    let identify = typed(
        alice,
        &t2("identify"),
        json!({ "requestId": id, "approverKey": k_a, "enteredNumber": number }),
        None,
        "authentication",
    );
    let prove = typed(
        &k_a,
        &t2("prove"),
        json!({ "identify": identify }),
        None,
        "authentication",
    );
    let prove_id = prove["id"].as_str().unwrap().to_string();
    let (s2, _) = send(&h, prove, "192.0.2.40", None).await;
    assert_eq!(s2["type"], format!("{}#response", t2("prove")), "{s2}");
    assert_reply(&s2, "authentication", &k_a, &prove_id);
    assert_eq!(s2["payload"]["identifiedAs"], alice);
    assert_eq!(s2["payload"]["signingScope"], json!([SCOPE]));
    assert!(s2["payload"].get("client").is_none(), "login: no client");

    let not_after = now_epoch() + 600;
    let grant = typed(
        alice,
        &t2("grant"),
        json!({
            "requestId": id,
            "purpose": "login",
            "decision": "approve",
            "sessionKey": k_b,
            "approverKey": k_a,
            "origin": ORIGIN,
            "contextDigest": vti_oob_server::context_digest(&s2).unwrap(),
            "sessionEndsAt": vti_oob_server::rfc3339(not_after),
            "signingScope": [SCOPE],
        }),
        None,
        "assertionMethod",
    );
    let respond = typed(
        &k_a,
        &t2("respond"),
        json!({ "grant": grant }),
        None,
        "authentication",
    );
    let respond_id = respond["id"].as_str().unwrap().to_string();
    let (rs, _) = send(&h, respond, "192.0.2.40", None).await;
    assert_eq!(rs["payload"]["status"], "approved", "{rs}");
    assert_eq!(rs["type"], format!("{}#response", t2("respond")));
    assert_reply(&rs, "authentication", &k_a, &respond_id);

    let (done, _) = send(
        &h,
        typed(
            &k_b,
            &t("redeem"),
            json!({ "requestId": id }),
            None,
            "authentication",
        ),
        "192.0.2.40",
        Some(ORIGIN),
    )
    .await;
    assert_eq!(done["payload"]["subject"], alice, "{done}");
    let armed = delegation::armed::<Delegation, _>(
        &h.ks,
        &k_b,
        "https://trusttasks.org/spec/vtn/groups/register/0.1",
        &AlwaysLive,
    )
    .await
    .unwrap()
    .expect("a grant/0.4 arms K_b like a grant/0.3");
    assert_eq!(armed.approver_did, alice);
    assert_eq!(
        *h.audited.lock().unwrap(),
        ["requested", "claimed", "proved", "approved", "redeemed"]
    );
}

/// VTI-KEY-087: a level-2 service serves no version whose step 1 or step 2
/// must verify under `assertionMethod`. `claim/0.2` and `prove/0.3` are
/// refused as `unsupportedVersion` before anything is read or changed: the
/// request a refused claim named can still be claimed with `claim/0.4`.
#[tokio::test]
async fn vti_key_087_a_level_2_service_refuses_the_attested_exchange_and_changes_nothing() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (h, _dir) = host_at(&[alice], false).await;
    let (k_b, k_a) = (did_key(13), did_key(14));

    let (id, refused, _, number) = open_and_claim(&h, &k_b, &k_a, &t("claim")).await;
    assert_eq!(code(&refused), "unsupportedVersion", "{refused}");
    assert!(number.is_empty(), "the request was not claimed");
    let rec = vti_oob_server::load::<Only>(&h.ks, &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.state, vti_oob_server::OobState::Pending);
    assert!(rec.approver_key.is_none());

    // The same request, claimed with the version this service serves.
    let (s1, _) = send(
        &h,
        typed(
            &k_a,
            &t2("claim"),
            json!({ "requestId": id }),
            Some(&id),
            "authentication",
        ),
        "192.0.2.40",
        None,
    )
    .await;
    assert_eq!(s1["proof"]["proofPurpose"], "authentication", "{s1}");

    // A prove/0.3 on it is refused the same way, and the request stays claimed.
    let identify = doc(
        alice,
        "identify",
        json!({ "requestId": id, "approverKey": k_a, "enteredNumber": "00" }),
        None,
        "authentication",
    );
    let (p, _) = send(
        &h,
        doc(
            &k_a,
            "prove",
            json!({ "identify": identify }),
            None,
            "authentication",
        ),
        "192.0.2.40",
        None,
    )
    .await;
    assert_eq!(code(&p), "unsupportedVersion", "{p}");
    let rec = vti_oob_server::load::<Only>(&h.ks, &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.state, vti_oob_server::OobState::Claimed);
    assert_eq!(*h.audited.lock().unwrap(), ["requested", "claimed"]);
}

/// At level 1 both exchanges are served. The attested exchange's replies are
/// signed for `assertionMethod`, as they always were, and the operational
/// exchange's for `authentication`.
#[tokio::test]
async fn at_level_1_each_exchange_signs_its_steps_as_its_version_requires() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let (h, _dir) = host_at(&[], true).await;
    let (k_b, k_a) = (did_key(15), did_key(16));
    let (_, s1, claim_id, _) = open_and_claim(&h, &k_b, &k_a, &t("claim")).await;
    assert_reply(&s1, "assertionMethod", &k_a, &claim_id);
    let (k_b, k_a) = (did_key(17), did_key(18));
    let (_, s1, claim_id, _) = open_and_claim(&h, &k_b, &k_a, &t2("claim")).await;
    assert_reply(&s1, "authentication", &k_a, &claim_id);
}

/// Prove, grant and respond are versioned together (CONVENTIONS 0.2 §5 rules
/// 3a, 3b): after `prove/0.3`, a `respond/0.4` carrying a `grant/0.4` is
/// refused and the request declines; and a `grant/0.4` whose purpose is not
/// the request's is a context mismatch (respond/0.4 item 3).
#[tokio::test]
async fn a_respond_carries_the_grant_version_step_2_was_offered_towards() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    for (claim_type, prove_type, identify_type, wrong_purpose) in [
        (t("claim"), t("prove"), t("identify"), false),
        (t2("claim"), t2("prove"), t2("identify"), true),
    ] {
        let (h, _dir) = host_at(&[alice], true).await;
        let (k_b, k_a) = (did_key(19), did_key(20));
        let (id, _, _, number) = open_and_claim(&h, &k_b, &k_a, &claim_type).await;
        let identify = typed(
            alice,
            &identify_type,
            json!({ "requestId": id, "approverKey": k_a, "enteredNumber": number }),
            None,
            "authentication",
        );
        let (s2, _) = send(
            &h,
            typed(
                &k_a,
                &prove_type,
                json!({ "identify": identify }),
                None,
                "authentication",
            ),
            "192.0.2.40",
            None,
        )
        .await;
        assert_eq!(s2["payload"]["identifiedAs"], alice, "{s2}");
        // After prove/0.3: a well-formed login grant/0.4. After prove/0.6: a
        // grant/0.4 declining as `deviceEnrol`, which this request is not.
        let payload = if wrong_purpose {
            json!({
                "requestId": id,
                "purpose": "deviceEnrol",
                "decision": "decline",
                "sessionKey": k_b,
                "approverKey": k_a,
                "origin": ORIGIN,
                "contextDigest": vti_oob_server::context_digest(&s2).unwrap(),
            })
        } else {
            json!({
                "requestId": id,
                "purpose": "login",
                "decision": "approve",
                "sessionKey": k_b,
                "approverKey": k_a,
                "origin": ORIGIN,
                "contextDigest": vti_oob_server::context_digest(&s2).unwrap(),
                "sessionEndsAt": vti_oob_server::rfc3339(now_epoch() + 600),
                "signingScope": [SCOPE],
            })
        };
        let grant = typed(alice, &t2("grant"), payload, None, "assertionMethod");
        let (rs, _) = send(
            &h,
            typed(
                &k_a,
                &t2("respond"),
                json!({ "grant": grant }),
                None,
                "authentication",
            ),
            "192.0.2.40",
            None,
        )
        .await;
        let expected = if wrong_purpose {
            "auth/oob/respond:contextMismatch"
        } else {
            "auth/oob:notAuthorized"
        };
        assert_eq!(code(&rs), expected, "{rs}");
        let rec = vti_oob_server::load::<Only>(&h.ks, &id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rec.state, vti_oob_server::OobState::Declined);
    }
}

/// Claim with `claim_type`, then prove with `prove_type` (and its identify),
/// on host `h`. Returns the request id and the prove's answer.
async fn claim_then_prove(
    h: &NetworkHost,
    alice: &str,
    seeds: (u8, u8),
    claim_type: &str,
    prove_type: &str,
    identify_type: &str,
) -> (String, Value, String, String) {
    let (k_b, k_a) = (did_key(seeds.0), did_key(seeds.1));
    let (id, _, _, number) = open_and_claim(h, &k_b, &k_a, claim_type).await;
    let identify = typed(
        alice,
        identify_type,
        json!({ "requestId": id, "approverKey": k_a, "enteredNumber": number }),
        None,
        "authentication",
    );
    let (answer, _) = send(
        h,
        typed(
            &k_a,
            prove_type,
            json!({ "identify": identify }),
            None,
            "authentication",
        ),
        "192.0.2.40",
        None,
    )
    .await;
    (id, answer, k_b, k_a)
}

/// The exchange is fixed at the claim: a prove of the other exchange is
/// refused and declines the request, so one request never mixes step proofs.
#[tokio::test]
async fn the_exchange_is_fixed_at_the_claim() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    for (seeds, claim_type, prove_type, identify_type) in [
        ((21, 22), t2("claim"), t("prove"), t("identify")),
        ((23, 24), t("claim"), t2("prove"), t2("identify")),
    ] {
        let (h, _dir) = host_at(&[alice], true).await;
        let (id, answer, _, _) =
            claim_then_prove(&h, alice, seeds, &claim_type, &prove_type, &identify_type).await;
        assert_eq!(code(&answer), "auth/oob:notAuthorized", "{answer}");
        let rec = vti_oob_server::load::<Only>(&h.ks, &id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rec.state, vti_oob_server::OobState::Declined);
    }
}

/// respond/0.3 belongs to the attested exchange: after prove/0.6 it is
/// refused as `unsupportedVersion`, and at level 2 it is refused whatever
/// the request; neither changes the request. Each refusal says what is
/// served: at level 1, the one version this request is answered by; at
/// level 2, the operational exchange (VTI-KEY-087).
#[tokio::test]
async fn respond_0_3_is_refused_as_unsupported_after_prove_0_6_and_at_level_2() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    for (seeds, attested) in [((25, 26), true), ((27, 28), false)] {
        let (h, _dir) = host_at(&[alice], attested).await;
        let (id, s2, k_b, k_a) = claim_then_prove(
            &h,
            alice,
            seeds,
            &t2("claim"),
            &t2("prove"),
            &t2("identify"),
        )
        .await;
        assert_eq!(s2["payload"]["identifiedAs"], alice, "{s2}");
        let grant = doc(
            alice,
            "grant",
            json!({
                "requestId": id,
                "decision": "approve",
                "sessionKey": k_b,
                "approverKey": k_a,
                "origin": ORIGIN,
                "contextDigest": vti_oob_server::context_digest(&s2).unwrap(),
                "sessionEndsAt": vti_oob_server::rfc3339(now_epoch() + 600),
                "signingScope": [SCOPE],
            }),
            None,
            "assertionMethod",
        );
        let (rs, _) = send(
            &h,
            doc(
                &k_a,
                "respond",
                json!({ "grant": grant }),
                None,
                "authentication",
            ),
            "192.0.2.40",
            None,
        )
        .await;
        assert_eq!(code(&rs), "unsupportedVersion", "{rs}");
        let message = rs["payload"]["message"].as_str().unwrap_or_default();
        if attested {
            // Level 1 serves respond/0.3, just not for this request.
            assert!(
                message.contains(&format!("identified with {}", t2("prove")))
                    && message.contains(&format!("answered only by {}", t2("respond")))
                    && message.contains(&t2("grant")),
                "names the version this request is answered by: {rs}"
            );
            assert!(
                !message.contains("answers only"),
                "does not claim respond/0.3 is unserved: {rs}"
            );
        } else {
            assert!(
                message.contains(&format!(
                    "answers only {}, {}, {} and {RESPOND_0_5}",
                    t2("claim"),
                    t2("prove"),
                    t2("respond")
                )),
                "names the exchange served: {rs}"
            );
        }
        let rec = vti_oob_server::load::<Only>(&h.ks, &id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rec.state, vti_oob_server::OobState::Identified);
    }
}

/// VTI-KEY-087: a request begun with the attested exchange while the service
/// was at level 1 cannot finish once it is at level 2. Its next attested
/// step is refused as `unsupportedVersion` and changes nothing; a step of the
/// operational exchange on it is the other exchange, refused and declined.
/// It fails closed and is never accepted: the wallet starts again.
#[tokio::test]
async fn an_attested_request_in_flight_across_an_upgrade_to_level_2_fails_closed() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let load = |h: &NetworkHost, id: &str| {
        let ks = h.ks.clone();
        let id = id.to_string();
        async move {
            vti_oob_server::load::<Only>(&ks, &id)
                .await
                .unwrap()
                .unwrap()
        }
    };

    // Claimed with claim/0.2 at level 1; the service then moves to level 2.
    let (mut h, _dir) = host_at(&[alice], true).await;
    let (k_b, k_a) = (did_key(33), did_key(34));
    let (id, s1, _, number) = open_and_claim(&h, &k_b, &k_a, &t("claim")).await;
    assert_eq!(s1["proof"]["proofPurpose"], "assertionMethod", "{s1}");
    h.attested = false;
    let identify = doc(
        alice,
        "identify",
        json!({ "requestId": id, "approverKey": k_a, "enteredNumber": number }),
        None,
        "authentication",
    );
    let (p, _) = send(
        &h,
        doc(
            &k_a,
            "prove",
            json!({ "identify": identify }),
            None,
            "authentication",
        ),
        "192.0.2.40",
        None,
    )
    .await;
    assert_eq!(code(&p), "unsupportedVersion", "{p}");
    assert_eq!(load(&h, &id).await.state, vti_oob_server::OobState::Claimed);
    let identify = typed(
        alice,
        &t2("identify"),
        json!({ "requestId": id, "approverKey": k_a, "enteredNumber": number }),
        None,
        "authentication",
    );
    let (p, _) = send(
        &h,
        typed(
            &k_a,
            &t2("prove"),
            json!({ "identify": identify }),
            None,
            "authentication",
        ),
        "192.0.2.40",
        None,
    )
    .await;
    assert_eq!(code(&p), "auth/oob:notAuthorized", "{p}");
    assert_eq!(
        load(&h, &id).await.state,
        vti_oob_server::OobState::Declined
    );

    // Identified with prove/0.3 at level 1; the service then moves to level 2.
    let (mut h, _dir) = host_at(&[alice], true).await;
    let (id, s2, k_b, k_a) = claim_then_prove(
        &h,
        alice,
        (35, 36),
        &t("claim"),
        &t("prove"),
        &t("identify"),
    )
    .await;
    assert_eq!(s2["payload"]["identifiedAs"], alice, "{s2}");
    h.attested = false;
    let grant = |task: &str, purpose: Option<&str>| {
        let mut payload = json!({
            "requestId": id,
            "decision": "approve",
            "sessionKey": k_b,
            "approverKey": k_a,
            "origin": ORIGIN,
            "contextDigest": vti_oob_server::context_digest(&s2).unwrap(),
            "sessionEndsAt": vti_oob_server::rfc3339(now_epoch() + 600),
            "signingScope": [SCOPE],
        });
        if let Some(purpose) = purpose {
            payload["purpose"] = json!(purpose);
        }
        typed(alice, task, payload, None, "assertionMethod")
    };
    let (rs, _) = send(
        &h,
        doc(
            &k_a,
            "respond",
            json!({ "grant": grant(&t("grant"), None) }),
            None,
            "authentication",
        ),
        "192.0.2.40",
        None,
    )
    .await;
    assert_eq!(code(&rs), "unsupportedVersion", "{rs}");
    assert_eq!(
        load(&h, &id).await.state,
        vti_oob_server::OobState::Identified
    );
    let (rs, _) = send(
        &h,
        typed(
            &k_a,
            &t2("respond"),
            json!({ "grant": grant(&t2("grant"), Some("login")) }),
            None,
            "authentication",
        ),
        "192.0.2.40",
        None,
    )
    .await;
    assert_eq!(code(&rs), "auth/oob:notAuthorized", "{rs}");
    assert_eq!(
        load(&h, &id).await.state,
        vti_oob_server::OobState::Declined
    );
}

/// A cancel of a request nobody has claimed — no step signed yet — is signed
/// for `assertionMethod` at level 1, as it always was, and for
/// `authentication` at level 2, where no `assertionMethod` reply is made
/// (VTI-KEY-081).
#[tokio::test]
async fn an_unclaimed_cancel_is_signed_by_level() {
    for (seed, attested, purpose) in [(29, true, "assertionMethod"), (30, false, "authentication")]
    {
        let (h, _dir) = host_at(&[], attested).await;
        let k_b = did_key(seed);
        let (r, _) = send(
            &h,
            doc(
                &k_b,
                "request",
                json!({ "purpose": "login", "mode": "scan" }),
                None,
                "authentication",
            ),
            "192.0.2.50",
            Some(ORIGIN),
        )
        .await;
        let id = r["payload"]["requestId"].as_str().unwrap().to_string();
        let cancel = doc(
            &k_b,
            "cancel",
            json!({ "requestId": id }),
            None,
            "authentication",
        );
        let cancel_id = cancel["id"].as_str().unwrap().to_string();
        let (c, _) = send(&h, cancel, "192.0.2.50", Some(ORIGIN)).await;
        assert_eq!(c["payload"]["status"], "cancelled", "{c}");
        assert_reply(&c, purpose, &k_b, &cancel_id);
    }
}

/// A service whose level cannot be read fails closed: claim/0.2 and
/// prove/0.3 answer `internalError`, change nothing and audit nothing.
#[tokio::test]
async fn an_unreadable_level_refuses_the_attested_exchange_and_changes_nothing() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (mut h, _dir) = host_at(&[alice], true).await;
    h.level_unreadable = true;
    let (k_b, k_a) = (did_key(31), did_key(32));
    let (id, refused, _, _) = open_and_claim(&h, &k_b, &k_a, &t("claim")).await;
    assert_eq!(code(&refused), "internalError", "{refused}");
    let rec = vti_oob_server::load::<Only>(&h.ks, &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.state, vti_oob_server::OobState::Pending);
    assert_eq!(*h.audited.lock().unwrap(), ["requested"]);

    // Claimed with claim/0.4 (which never asks), then prove/0.3.
    let (s1, _) = send(
        &h,
        typed(
            &k_a,
            &t2("claim"),
            json!({ "requestId": id }),
            Some(&id),
            "authentication",
        ),
        "192.0.2.40",
        None,
    )
    .await;
    assert_eq!(s1["proof"]["proofPurpose"], "authentication", "{s1}");
    let identify = doc(
        alice,
        "identify",
        json!({ "requestId": id, "approverKey": k_a, "enteredNumber": "00" }),
        None,
        "authentication",
    );
    let (p, _) = send(
        &h,
        doc(
            &k_a,
            "prove",
            json!({ "identify": identify }),
            None,
            "authentication",
        ),
        "192.0.2.40",
        None,
    )
    .await;
    assert_eq!(code(&p), "internalError", "{p}");
    let rec = vti_oob_server::load::<Only>(&h.ks, &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.state, vti_oob_server::OobState::Claimed);
    assert_eq!(*h.audited.lock().unwrap(), ["requested", "claimed"]);
}

// ── respond/0.5: the grant signed for `authentication` (VTI-KEY-089) ────────

/// A level-2 approver's DID document: its `operational` key under
/// `authentication`, its `attestation` key alone under `assertionMethod`.
fn level_2_approver(did: &str) -> Value {
    json!({
        "id": did,
        "keyAssurance": { "level": 2 },
        "authentication": ["#op-0"],
        "assertionMethod": ["#att-0"],
        "keyRoles": { "operational": ["#op-0"], "attestation": ["#att-0"] }
    })
}

/// Claim and prove with the operational exchange, then deliver `grant_type`
/// in `respond_type`, signed for `purpose` by `vm`. Returns the request id,
/// the respond's answer and `K_b`.
async fn respond_with(
    h: &NetworkHost,
    alice: &str,
    seeds: (u8, u8),
    respond_type: &str,
    grant_type: &str,
    purpose: &str,
    vm: &str,
) -> (String, Value, String) {
    respond_deciding(
        h,
        alice,
        seeds,
        respond_type,
        grant_type,
        purpose,
        vm,
        "approve",
    )
    .await
}

/// [`respond_with`], with the grant's `decision`.
#[allow(clippy::too_many_arguments)]
async fn respond_deciding(
    h: &NetworkHost,
    alice: &str,
    seeds: (u8, u8),
    respond_type: &str,
    grant_type: &str,
    purpose: &str,
    vm: &str,
    decision: &str,
) -> (String, Value, String) {
    let (id, s2, k_b, k_a) =
        claim_then_prove(h, alice, seeds, &t2("claim"), &t2("prove"), &t2("identify")).await;
    assert_eq!(s2["payload"]["identifiedAs"], alice, "{s2}");
    let mut grant = typed(
        alice,
        grant_type,
        json!({
            "requestId": id,
            "purpose": "login",
            "decision": decision,
            "sessionKey": k_b,
            "approverKey": k_a,
            "origin": ORIGIN,
            "contextDigest": vti_oob_server::context_digest(&s2).unwrap(),
            "sessionEndsAt": vti_oob_server::rfc3339(now_epoch() + 600),
            "signingScope": [SCOPE],
        }),
        None,
        purpose,
    );
    grant["proof"]["verificationMethod"] = json!(vm);
    let respond = typed(
        &k_a,
        respond_type,
        json!({ "grant": grant }),
        None,
        "authentication",
    );
    let (rs, _) = send(h, respond, "192.0.2.40", None).await;
    (id, rs, k_b)
}

const RESPOND_0_5: &str = "https://trusttasks.org/spec/auth/oob/respond/0.5";
const GRANT_0_5: &str = "https://trusttasks.org/spec/auth/oob/grant/0.5";

/// VTI-KEY-089, VTI-KEY-234: a level-2 approver's `grant/0.5`, signed for
/// `authentication` with its `operational` key, approves the request and
/// arms `K_b`; the same grant signed with its `attestation` key is refused
/// and declines it.
#[tokio::test]
async fn vti_key_234_a_level_2_grant_0_5_is_accepted_only_under_its_operational_key() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (mut h, _dir) = host_at(&[alice], false).await;
    h.approver_documents
        .insert(alice.to_string(), level_2_approver(alice));

    let (id, rs, k_b) = respond_with(
        &h,
        alice,
        (41, 42),
        RESPOND_0_5,
        GRANT_0_5,
        "authentication",
        &format!("{alice}#op-0"),
    )
    .await;
    assert_eq!(rs["payload"]["status"], "approved", "{rs}");
    assert_eq!(rs["type"], format!("{RESPOND_0_5}#response"));
    assert_eq!(rs["proof"]["proofPurpose"], "authentication");
    let (done, _) = send(
        &h,
        typed(
            &k_b,
            &t("redeem"),
            json!({ "requestId": id }),
            None,
            "authentication",
        ),
        "192.0.2.40",
        Some(ORIGIN),
    )
    .await;
    assert_eq!(done["payload"]["subject"], alice, "{done}");
    delegation::armed::<Delegation, _>(
        &h.ks,
        &k_b,
        "https://trusttasks.org/spec/vtn/groups/register/0.1",
        &AlwaysLive,
    )
    .await
    .unwrap()
    .expect("a grant/0.5 arms K_b like a grant/0.4");

    // The attestation key, for `authentication`: not an operational method.
    let (id, rs, _) = respond_with(
        &h,
        alice,
        (43, 44),
        RESPOND_0_5,
        GRANT_0_5,
        "authentication",
        &format!("{alice}#att-0"),
    )
    .await;
    assert_eq!(code(&rs), "auth/oob:notAuthorized", "{rs}");
    let rec = vti_oob_server::load::<Only>(&h.ks, &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.state, vti_oob_server::OobState::Declined);

    // A grant/0.4 from the same approver can only have been made by its
    // attestation key, under `assertionMethod`: refused too (VTI-KEY-234).
    let (_, rs, _) = respond_with(
        &h,
        alice,
        (45, 46),
        &t2("respond"),
        &t2("grant"),
        "assertionMethod",
        &format!("{alice}#att-0"),
    )
    .await;
    assert_eq!(code(&rs), "auth/oob:notAuthorized", "{rs}");
}

/// `respond/0.5` carries `grant/0.5` only, verified under `authentication`:
/// a `grant/0.5` signed for `assertionMethod`, or a `grant/0.4` inside
/// `respond/0.5`, is refused. A level-1 approver may still answer with
/// `respond/0.4` and `grant/0.4`.
#[tokio::test]
async fn respond_0_5_carries_only_a_grant_0_5_signed_for_authentication() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (h, _dir) = host_at(&[alice], false).await;
    let vm = format!("{alice}#key-0");

    let (_, rs, _) = respond_with(
        &h,
        alice,
        (51, 52),
        RESPOND_0_5,
        GRANT_0_5,
        "assertionMethod",
        &vm,
    )
    .await;
    assert_eq!(code(&rs), "auth/oob:notAuthorized", "{rs}");

    let (_, rs, _) = respond_with(
        &h,
        alice,
        (53, 54),
        RESPOND_0_5,
        &t2("grant"),
        "authentication",
        &vm,
    )
    .await;
    assert_ne!(rs["payload"]["status"], "approved", "{rs}");

    let (_, rs, _) = respond_with(
        &h,
        alice,
        (55, 56),
        RESPOND_0_5,
        GRANT_0_5,
        "authentication",
        &vm,
    )
    .await;
    assert_eq!(rs["payload"]["status"], "approved", "{rs}");

    let (_, rs, _) = respond_with(
        &h,
        alice,
        (57, 58),
        &t2("respond"),
        &t2("grant"),
        "assertionMethod",
        &vm,
    )
    .await;
    assert_eq!(rs["payload"]["status"], "approved", "{rs}");

    // respond/0.4 carries only grant/0.4: a grant 0.5 in it is refused, even
    // signed for `authentication` as 0.5 requires.
    let (_, rs, _) = respond_with(
        &h,
        alice,
        (59, 60),
        &t2("respond"),
        GRANT_0_5,
        "authentication",
        &vm,
    )
    .await;
    assert_ne!(rs["payload"]["status"], "approved", "{rs}");
}

/// VTI-KEY-235: a grant whose signer the service records as acting for an
/// approver is refused, in every version, whatever its proof names.
#[tokio::test]
async fn vti_key_235_a_key_acting_for_an_approver_never_signs_a_grant() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let delegated = did_key(60);
    let (mut h, _dir) = host_at(&[delegated.as_str()], true).await;
    h.acting_keys.insert(delegated.clone());
    let vm = format!("{delegated}#key-0");
    for (seeds, respond_type, grant_type, purpose) in [
        (
            (61, 62),
            RESPOND_0_5.to_string(),
            GRANT_0_5.to_string(),
            "authentication",
        ),
        ((63, 64), t2("respond"), t2("grant"), "assertionMethod"),
    ] {
        let (id, rs, _) = respond_with(
            &h,
            &delegated,
            seeds,
            &respond_type,
            &grant_type,
            purpose,
            &vm,
        )
        .await;
        assert_eq!(code(&rs), "auth/oob:notAuthorized", "{respond_type}: {rs}");
        let rec = vti_oob_server::load::<Only>(&h.ks, &id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rec.state, vti_oob_server::OobState::Declined);
    }
}

/// Prove on a fresh request as `issuer`, with `edit` applied to the carried
/// identify. Returns the answer and how long the `prove` took.
async fn timed_prove(
    h: &NetworkHost,
    seeds: (u8, u8),
    issuer: &str,
    edit: impl FnOnce(&mut Value),
) -> (Value, std::time::Duration) {
    let (k_b, k_a) = (did_key(seeds.0), did_key(seeds.1));
    let (id, _, _, number) = open_and_claim(h, &k_b, &k_a, &t2("claim")).await;
    let mut identify = typed(
        issuer,
        &t2("identify"),
        json!({ "requestId": id, "approverKey": k_a, "enteredNumber": number }),
        None,
        "authentication",
    );
    edit(&mut identify);
    let prove = typed(
        &k_a,
        &t2("prove"),
        json!({ "identify": identify }),
        None,
        "authentication",
    );
    let started = std::time::Instant::now();
    let (answer, _) = send(h, prove, "192.0.2.40", None).await;
    (answer, started.elapsed())
}

/// T15, VTI-OPS-035, prove/0.6 service item 7: a DID the service does not
/// know is refused after one local lookup, a known DID with a bad signature
/// only after its resolution. Both get the same `notAuthorized`, and both are
/// held to the floor, so neither the answer nor its timing says whether the
/// DID is in the service's records. A success is not held.
#[tokio::test]
async fn t15_every_refused_prove_is_held_to_the_floor_and_a_success_is_not() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let floor = std::time::Duration::from_millis(1500);
    let alice = "did:webvh:scidalice:alice.example.org";
    let (mut h, _dir) = host_at(&[alice], false).await;
    h.prove_floor = floor;
    h.resolve_delay = std::time::Duration::from_millis(50);

    let (stranger, stranger_took) =
        timed_prove(&h, (91, 92), "did:webvh:scidm:mallory.example.org", |_| {}).await;
    let (forged, forged_took) = timed_prove(&h, (93, 94), alice, |identify| {
        identify["proof"]["proofValue"] = json!(FORGED);
    })
    .await;
    for (answer, took) in [(&stranger, stranger_took), (&forged, forged_took)] {
        assert_eq!(code(answer), "auth/oob:notAuthorized", "{answer}");
        assert!(
            took >= floor,
            "a refusal answered in {took:?}, under the floor"
        );
    }
    // Which check failed is not the caller's to learn: the answers differ only
    // in the document they answer.
    let without_thread = |answer: &Value| {
        let mut payload = answer["payload"].clone();
        payload.as_object_mut().unwrap().remove("inResponseTo");
        payload
    };
    assert_eq!(without_thread(&stranger), without_thread(&forged));

    let (ok, ok_took) = timed_prove(&h, (95, 96), alice, |_| {}).await;
    assert_eq!(ok["payload"]["identifiedAs"], alice, "{ok}");
    assert!(ok_took < floor, "a success was held ({ok_took:?})");
}

/// A carried document's `expiresAt` only shortens the window (the default
/// `freshness_policy`): one past its `expiresAt` is refused though young, and
/// one older than five minutes is refused whatever later `expiresAt` it
/// states.
#[tokio::test]
async fn a_carried_expires_at_only_shortens_the_window() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (h, _dir) = host_at(&[alice], false).await;
    let now = now_epoch();
    let (expired, _) = timed_prove(&h, (81, 82), alice, |identify| {
        identify["issuedAt"] = json!(vti_oob_server::rfc3339(now - 30));
        identify["expiresAt"] = json!(vti_oob_server::rfc3339(now - 5));
    })
    .await;
    assert_eq!(code(&expired), "auth/oob:notAuthorized", "{expired}");
    let (stretched, _) = timed_prove(&h, (83, 84), alice, |identify| {
        identify["issuedAt"] = json!(vti_oob_server::rfc3339(now - 400));
        identify["expiresAt"] = json!(vti_oob_server::rfc3339(now + 29 * 86_400));
    })
    .await;
    assert_eq!(code(&stretched), "auth/oob:notAuthorized", "{stretched}");
}

/// The floor holds the reply, never a shared slot: a refused prove run under
/// a transport's inbound permit (`vti_common::inbound_slot::hold`) gives the
/// permit back before it waits, so a burst of held refusals cannot pin the
/// pool other frames need. The answer still comes at the floor.
#[tokio::test]
async fn a_held_refusal_gives_back_the_transports_inbound_slot() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let _hold = redeem_hold(SHORT_HOLD).await;
    let floor = std::time::Duration::from_millis(1500);
    let alice = "did:webvh:scidalice:alice.example.org";
    let (mut h, _dir) = host_at(&[alice], false).await;
    h.prove_floor = floor;
    let pool = Arc::new(tokio::sync::Semaphore::new(1));
    let permit = Arc::clone(&pool).acquire_owned().await.unwrap();
    let answered = AtomicBool::new(false);
    let prove = async {
        let r = vti_common::inbound_slot::hold(
            permit,
            timed_prove(&h, (71, 72), "did:webvh:scidm:mallory.example.org", |_| {}),
        )
        .await;
        answered.store(true, Ordering::SeqCst);
        r
    };
    let other_frame = async {
        let slot = tokio::time::timeout(std::time::Duration::from_secs(10), pool.acquire())
            .await
            .expect("the slot came back")
            .unwrap();
        assert!(
            !answered.load(Ordering::SeqCst),
            "the slot came back only after the held answer"
        );
        drop(slot);
    };
    let ((answer, took), ()) = tokio::join!(prove, other_frame);
    assert_eq!(code(&answer), "auth/oob:notAuthorized", "{answer}");
    assert!(took >= floor, "answered in {took:?}, under the floor");
}

/// Availability wins over the floor: an approver whose DID resolves slower
/// than the floor still signs in, a refusal after such a resolution is
/// answered when it is reached (`max(floor, elapsed)`, the accepted residual
/// leak), and only the overall resource bound refuses a resolution, with a
/// reason of its own.
#[tokio::test]
async fn a_resolution_slower_than_the_floor_still_signs_in_and_only_the_resource_bound_refuses() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let floor = std::time::Duration::from_millis(500);
    let alice = "did:webvh:scidalice:alice.example.org";
    let (mut h, _dir) = host_at(&[alice], false).await;
    h.prove_floor = floor;
    h.resolve_delay = std::time::Duration::from_millis(1200);

    let (ok, ok_took) = timed_prove(&h, (61, 62), alice, |_| {}).await;
    assert_eq!(ok["payload"]["identifiedAs"], alice, "{ok}");
    assert!(ok_took >= h.resolve_delay, "{ok_took:?}");

    let (forged, forged_took) = timed_prove(&h, (63, 64), alice, |identify| {
        identify["proof"]["proofValue"] = json!(FORGED);
    })
    .await;
    assert_eq!(code(&forged), "auth/oob:notAuthorized", "{forged}");
    assert!(forged_took >= h.resolve_delay, "{forged_took:?}");
    assert!(
        forged_took < h.resolve_delay + floor,
        "a refusal past the floor was held again ({forged_took:?})"
    );

    h.carried_timeout = std::time::Duration::from_millis(300);
    let (late, late_took) = timed_prove(&h, (65, 66), alice, |_| {}).await;
    assert_eq!(code(&late), "auth/oob:notAuthorized", "{late}");
    assert!(
        late_took >= floor,
        "answered in {late_took:?}, under the floor"
    );
    assert!(
        late_took < h.resolve_delay,
        "the resource bound did not fire ({late_took:?})"
    );
    let reasons = h.reasons.lock().unwrap();
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("approver DID did not resolve in time")),
        "{reasons:?}"
    );
}

/// Close the claim and the decision window of request `id`, as time does:
/// nothing wakes a poll held on it.
async fn lapse(h: &NetworkHost, id: &str) {
    let key = vti_oob_server::record_key(id);
    let mut rec: vti_oob_server::OobRequest<Only> = h.ks.get(key.clone()).await.unwrap().unwrap();
    let past = now_epoch() - 1;
    rec.claim_deadline = past;
    rec.decision_deadline = rec.decision_deadline.map(|_| past);
    h.ks.insert(key, &rec).await.unwrap();
}

/// Claim a request and prove as `issuer`, whose DID takes longer than a second
/// to resolve; the decision window closes meanwhile. Needs a paused clock, as
/// [`while_held`] does. Returns the request id and the prove's answer.
async fn prove_past_the_deadline(
    h: &NetworkHost,
    seeds: (u8, u8),
    issuer: &str,
) -> (String, Value) {
    let (k_b, k_a) = (did_key(seeds.0), did_key(seeds.1));
    let (id, _, _, number) = open_and_claim(h, &k_b, &k_a, &t2("claim")).await;
    let identify = typed(
        issuer,
        &t2("identify"),
        json!({ "requestId": id, "approverKey": k_a, "enteredNumber": number }),
        None,
        "authentication",
    );
    let prove = typed(
        &k_a,
        &t2("prove"),
        json!({ "identify": identify }),
        None,
        "authentication",
    );
    let resolving = std::time::Duration::from_secs(1);
    assert!(h.resolve_delay > resolving);
    let ((answer, _), ()) = tokio::join!(send(h, prove, "192.0.2.40", None), async {
        tokio::time::sleep(resolving).await;
        lapse(h, &id).await;
    });
    (id, answer)
}

async fn redeem_of(h: &NetworkHost, id: &str, seed: u8) -> Value {
    let (answer, _) = send(
        h,
        typed(
            &did_key(seed),
            &t("redeem"),
            json!({ "requestId": id }),
            None,
            "authentication",
        ),
        "192.0.2.40",
        Some(ORIGIN),
    )
    .await;
    answer
}

/// Every refusal is audited: a prove whose request lapses while its
/// approver's DID resolves still records `proofFailed` with its reason (the
/// request settled as expired, not declined), so a forged prove timed to land
/// just past the deadline is not lost.
#[tokio::test(start_paused = true)]
async fn a_refusal_landing_past_the_deadline_is_still_audited() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (mut h, _dir) = host_at(&[alice], false).await;
    h.resolve_delay = std::time::Duration::from_secs(10);
    h.carried_timeout = std::time::Duration::from_secs(3);
    let (id, answer) = prove_past_the_deadline(&h, (51, 52), alice).await;
    assert_eq!(code(&answer), "auth/oob:notAuthorized", "{answer}");
    let audited = h.audited.lock().unwrap().clone();
    assert!(
        audited.ends_with(&["proofFailed".to_string(), "expired".to_string()]),
        "{audited:?}"
    );
    let reasons = h.reasons.lock().unwrap().clone();
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("approver DID did not resolve in time")
                && r.contains("already expired")),
        "{reasons:?}"
    );
    let redeemed = redeem_of(&h, &id, 51).await;
    assert_eq!(code(&redeemed), "auth/oob:requestExpired", "{redeemed}");
    assert!(
        redeemed["payload"]["details"].get("reason").is_none(),
        "{redeemed}"
    );
}

/// A refusal at `prove` that a host would tell, landing past the deadline,
/// settles the request as expired and records no starter reason: a decline
/// at `prove` is told to no one (VTI-OPS-035), and redeem 0.2 declares no
/// `details` for `requestExpired` (framework §8.5).
#[tokio::test(start_paused = true)]
async fn a_told_refusal_at_prove_past_the_deadline_is_audited_and_tells_no_one() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (mut h, _dir) = host_at(&[alice], false).await;
    h.resolve_delay = std::time::Duration::from_secs(3);
    h.tell = Some((Gate::Proved, "notAdministrator".into()));
    let (id, answer) = prove_past_the_deadline(&h, (53, 54), alice).await;
    assert_eq!(code(&answer), "auth/oob:notAuthorized", "{answer}");
    assert!(answer["payload"].get("details").is_none(), "{answer}");
    assert!(
        h.audited
            .lock()
            .unwrap()
            .contains(&"proofFailed".to_string()),
        "{:?}",
        h.audited.lock().unwrap()
    );
    let reasons = h.reasons.lock().unwrap().clone();
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("refused at the Proved gate")),
        "{reasons:?}"
    );
    assert!(!reasons.iter().any(|r| r.contains("told")), "{reasons:?}");
    let rec: vti_oob_server::OobRequest<Only> =
        h.ks.get(vti_oob_server::record_key(&id))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(rec.decline_reason, None);
    let redeemed = redeem_of(&h, &id, 53).await;
    assert_eq!(code(&redeemed), "auth/oob:requestExpired", "{redeemed}");
    assert!(redeemed["payload"].get("details").is_none(), "{redeemed}");
}

/// VTI-OPS-035: a gate's told refusal at `prove` (step 5a) is read as a plain
/// refusal. The person has only chosen an identity and typed the number, not
/// seen step 2 or approved, so neither the wallet (`notAuthorized`, no
/// `details`) nor the starter (`declined`, no `reason`) learns why.
#[tokio::test]
async fn vti_ops_035_a_refusal_at_prove_never_carries_a_reason() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (mut h, _dir) = host_at(&[alice], false).await;
    h.tell = Some((Gate::Proved, "notAdministrator".into()));
    let (id, answer, _, _) = claim_then_prove(
        &h,
        alice,
        (61, 62),
        &t2("claim"),
        &t2("prove"),
        &t2("identify"),
    )
    .await;
    assert_eq!(code(&answer), "auth/oob:notAuthorized", "{answer}");
    assert_eq!(
        answer["payload"]["message"],
        "this sign-in was not authorised"
    );
    assert!(answer["payload"].get("details").is_none(), "{answer}");
    let rec = vti_oob_server::load::<Only>(&h.ks, &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.state, vti_oob_server::OobState::Declined);
    assert_eq!(rec.decline_reason, None);
    let redeemed = redeem_of(&h, &id, 61).await;
    assert_eq!(code(&redeemed), "auth/oob/redeem:declined", "{redeemed}");
    assert_eq!(
        redeemed["payload"]["details"],
        json!({ "state": "declined" })
    );
    // The reason is the operator's: in the audit row.
    assert!(
        h.reasons
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.contains("refused at the Proved gate")),
        "{:?}",
        h.reasons.lock().unwrap()
    );
}

/// An entitlement decided after approval: the approver passes `prove`, and
/// only an approving grant meets the told refusal. The starter's `redeem` is
/// `declined` with `details.reason`; the wallet's `notAuthorized` carries the
/// host's message and no `details` (its code is generic by specification).
#[tokio::test]
async fn a_refusal_after_approval_is_told_to_the_starter_only() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (mut h, _dir) = host_at(&[alice], false).await;
    h.tell = Some((Gate::Decided, "notAdministrator".into()));
    let (id, rs, _) = respond_with(
        &h,
        alice,
        (63, 64),
        &t2("respond"),
        &t2("grant"),
        "assertionMethod",
        &format!("{alice}#key-0"),
    )
    .await;
    assert_eq!(code(&rs), "auth/oob:notAuthorized", "{rs}");
    assert_eq!(rs["payload"]["message"], "this sign-in was not authorised");
    assert!(rs["payload"].get("details").is_none(), "{rs}");
    let redeemed = redeem_of(&h, &id, 63).await;
    assert_eq!(code(&redeemed), "auth/oob/redeem:declined", "{redeemed}");
    assert_eq!(
        redeemed["payload"]["details"],
        json!({ "state": "declined", "reason": "notAdministrator" })
    );
}

/// The same approver declining instead: the told gate is never asked, and the
/// starter sees a plain decline.
#[tokio::test]
async fn a_declining_approver_reveals_nothing_to_the_starter() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (mut h, _dir) = host_at(&[alice], false).await;
    h.tell = Some((Gate::Decided, "notAdministrator".into()));
    let (id, rs, _) = respond_deciding(
        &h,
        alice,
        (65, 66),
        &t2("respond"),
        &t2("grant"),
        "assertionMethod",
        &format!("{alice}#key-0"),
        "decline",
    )
    .await;
    assert_eq!(rs["payload"]["status"], "declined", "{rs}");
    let redeemed = redeem_of(&h, &id, 65).await;
    assert_eq!(code(&redeemed), "auth/oob/redeem:declined", "{redeemed}");
    assert_eq!(
        redeemed["payload"]["details"],
        json!({ "state": "declined" })
    );
}

/// A forged prove whose request the starter cancels while the approver's DID
/// resolves is still audited, naming the DID: cancelling cannot hide it.
#[tokio::test]
async fn a_forged_prove_cancelled_mid_resolution_is_still_audited() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (mut h, _dir) = host_at(&[alice], false).await;
    h.resolve_delay = std::time::Duration::from_millis(1500);
    let (k_b, k_a) = (did_key(55), did_key(56));
    let (id, _, _, number) = open_and_claim(&h, &k_b, &k_a, &t2("claim")).await;
    let mut identify = typed(
        alice,
        &t2("identify"),
        json!({ "requestId": id, "approverKey": k_a, "enteredNumber": number }),
        None,
        "authentication",
    );
    identify["proof"]["proofValue"] = json!(FORGED);
    let prove = typed(
        &k_a,
        &t2("prove"),
        json!({ "identify": identify }),
        None,
        "authentication",
    );
    let cancel = doc(
        &k_b,
        "cancel",
        json!({ "requestId": id }),
        None,
        "authentication",
    );
    let ((proved, _), (cancelled, _)) = tokio::join!(send(&h, prove, "192.0.2.40", None), async {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        send(&h, cancel, "192.0.2.40", Some(ORIGIN)).await
    });
    assert_eq!(cancelled["payload"]["status"], "cancelled", "{cancelled}");
    assert_eq!(code(&proved), "auth/oob:notAuthorized", "{proved}");
    let members = h.members.lock().unwrap().clone();
    assert!(
        members
            .iter()
            .any(|(stage, member)| stage == "proofFailed" && member.as_deref() == Some(alice)),
        "{members:?}"
    );
    assert_eq!(
        members
            .iter()
            .filter(|(stage, _)| stage == "proofFailed")
            .count(),
        1,
        "{members:?}"
    );
    let reasons = h.reasons.lock().unwrap().clone();
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("does not verify") && r.contains("already ended")),
        "{reasons:?}"
    );
}

// ── redeem 0.7 (trust-tasks-tf #1656) ──────────────────────────────────────

const REDEEM_0_7: &str = "https://trusttasks.org/spec/auth/oob/redeem/0.7";
const NEXT_STEP: &str = "https://trusttasks.org/spec/trust-task-next-step/0.1";

/// One `redeem/0.7` poll by `k_b`.
async fn redeem_0_7(h: &NetworkHost, k_b: &str, id: &str) -> Value {
    let (answer, cookies) = send(
        h,
        typed(
            k_b,
            REDEEM_0_7,
            json!({ "requestId": id }),
            None,
            "authentication",
        ),
        "192.0.2.40",
        Some(ORIGIN),
    )
    .await;
    assert!(cookies.is_empty(), "this host sets no cookies");
    answer
}

/// A `redeem/0.7` `#response` whose payload the specification's schema
/// accepts (all three shapes, the `oneOf` included).
fn response_0_7(answer: &Value) -> &Value {
    assert_eq!(answer["type"], format!("{REDEEM_0_7}#response"), "{answer}");
    <vti_oob_server::types::RedeemResponseV0_7 as trust_tasks_rs::validate::ValidatedPayload>::validate_value(&answer["payload"])
        .unwrap_or_else(|e| panic!("not a redeem 0.7 response: {e}: {answer}"));
    &answer["payload"]
}

/// A `trust-task-next-step/0.1` asking for another `redeem/0.7` poll (service
/// item 2), returning its `hint`, checked against `PendingHint`.
fn next_step_hint(answer: &Value) -> &Value {
    assert_eq!(answer["type"], NEXT_STEP, "{answer}");
    <trust_tasks_rs::specs::trust_task_next_step::v0_1::Payload as trust_tasks_rs::validate::ValidatedPayload>::validate_value(&answer["payload"])
        .unwrap_or_else(|e| panic!("not a next step: {e}: {answer}"));
    let p = &answer["payload"];
    assert_eq!(p["continuation"], "resubmit", "{answer}");
    let expects = p["expects"].as_array().unwrap();
    assert_eq!(expects.len(), 1, "{answer}");
    assert_eq!(expects[0]["typeUri"], REDEEM_0_7, "{answer}");
    let hint = &expects[0]["hint"];
    serde_json::from_value::<vti_oob_server::types::PendingHintV0_7>(hint.clone())
        .unwrap_or_else(|e| panic!("not a PendingHint: {e}: {answer}"));
    hint
}

/// Over 0.7, "not yet" is a next step, never an error (service item 2): the
/// state before a wallet claims, then the number once it has — to `K_b` only.
#[tokio::test]
async fn redeem_0_7_answers_not_yet_with_a_next_step() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let (h, _dir) = host(&[]).await;
    let (k_b, k_a) = (did_key(71), did_key(72));
    let (r, _) = send(
        &h,
        typed(
            &k_b,
            &t("request"),
            json!({ "purpose": "login", "mode": "scan" }),
            None,
            "authentication",
        ),
        "192.0.2.40",
        Some(ORIGIN),
    )
    .await;
    let id = r["payload"]["requestId"].as_str().unwrap().to_string();

    let held = redeem_0_7(&h, &k_b, &id).await;
    let hint = next_step_hint(&held);
    assert_eq!(*hint, json!({ "state": "pending" }), "{held}");
    assert_eq!(held["recipient"], k_b, "{held}");

    let claim = typed(
        &k_a,
        &t2("claim"),
        json!({ "requestId": id }),
        Some(&id),
        "authentication",
    );
    send(&h, claim, "192.0.2.40", None).await;
    let held = redeem_0_7(&h, &k_b, &id).await;
    let hint = next_step_hint(&held);
    assert_eq!(hint["state"], "claimed", "{held}");
    let n = hint["matchNumber"].as_str().unwrap();
    assert!(
        n.len() == 2 && n.bytes().all(|b| b.is_ascii_digit()),
        "{held}"
    );

    // Only the starter key redeems.
    let other = redeem_0_7(&h, &did_key(73), &id).await;
    assert_eq!(code(&other), "auth/oob:notStarter", "{other}");
}

/// Over 0.7, an approved request is the session's response; a re-poll of the
/// consumed request is `requestExpired` (service item 3).
#[tokio::test]
async fn redeem_0_7_signs_in_and_a_re_poll_is_expired() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (h, _dir) = host_at(&[alice], false).await;
    let (id, rs, k_b) = respond_with(
        &h,
        alice,
        (74, 75),
        &t2("respond"),
        &t2("grant"),
        "assertionMethod",
        &format!("{alice}#key-0"),
    )
    .await;
    assert_eq!(rs["payload"]["status"], "approved", "{rs}");
    let answer = redeem_0_7(&h, &k_b, &id).await;
    let p = response_0_7(&answer);
    assert_eq!(p["subject"], alice, "{answer}");
    assert_eq!(p["amr"], json!(["did", "oob", "uv"]), "{answer}");
    assert!(
        p.get("state").is_none() && p.get("reason").is_none(),
        "{answer}"
    );
    assert!(h.audited.lock().unwrap().contains(&"redeemed".to_string()));

    let again = redeem_0_7(&h, &k_b, &id).await;
    assert_eq!(code(&again), "auth/oob:requestExpired", "{again}");
    assert!(again["payload"].get("details").is_none(), "{again}");
}

/// Over 0.7, a decline at `prove` — before the person approved — is
/// `{ state: declined }` with no reason, whatever the gate would tell
/// (service item 3b), and a re-poll answers the same.
#[tokio::test]
async fn redeem_0_7_a_decline_before_approval_has_no_reason() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (mut h, _dir) = host_at(&[alice], false).await;
    h.tell = Some((Gate::Proved, "notAdministrator".into()));
    let (id, answer, k_b, _) = claim_then_prove(
        &h,
        alice,
        (76, 77),
        &t2("claim"),
        &t2("prove"),
        &t2("identify"),
    )
    .await;
    assert_eq!(code(&answer), "auth/oob:notAuthorized", "{answer}");
    for _ in 0..2 {
        let redeemed = redeem_0_7(&h, &k_b, &id).await;
        assert_eq!(
            *response_0_7(&redeemed),
            json!({ "state": "declined" }),
            "{redeemed}"
        );
    }
}

/// Over 0.7, the person declining in the wallet is `{ state: declined }`
/// with no reason (service item 3b: never for the person declining).
#[tokio::test]
async fn redeem_0_7_the_person_declining_has_no_reason() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (mut h, _dir) = host_at(&[alice], false).await;
    h.tell = Some((Gate::Decided, "notAdministrator".into()));
    let (id, rs, k_b) = respond_deciding(
        &h,
        alice,
        (78, 79),
        &t2("respond"),
        &t2("grant"),
        "assertionMethod",
        &format!("{alice}#key-0"),
        "decline",
    )
    .await;
    assert_eq!(rs["payload"]["status"], "declined", "{rs}");
    let redeemed = redeem_0_7(&h, &k_b, &id).await;
    assert_eq!(
        *response_0_7(&redeemed),
        json!({ "state": "declined" }),
        "{redeemed}"
    );
}

/// Over 0.7, a decline at `respond` on an approving grant carries
/// `reason: notAdministrator` (service item 3b); the wallet's answer stays
/// the generic `notAuthorized`. The request stays `declined`, so a re-poll
/// is `{ state: declined }` again with the reason the service kept (starter
/// item 3a).
#[tokio::test]
async fn redeem_0_7_a_decline_after_approval_says_not_administrator() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (mut h, _dir) = host_at(&[alice], false).await;
    h.tell = Some((Gate::Decided, "notAdministrator".into()));
    let (id, rs, k_b) = respond_with(
        &h,
        alice,
        (80, 81),
        &t2("respond"),
        &t2("grant"),
        "assertionMethod",
        &format!("{alice}#key-0"),
    )
    .await;
    assert_eq!(code(&rs), "auth/oob:notAuthorized", "{rs}");
    assert!(rs["payload"].get("details").is_none(), "{rs}");
    for _ in 0..2 {
        let redeemed = redeem_0_7(&h, &k_b, &id).await;
        assert_eq!(
            *response_0_7(&redeemed),
            json!({ "state": "declined", "reason": "notAdministrator" }),
            "{redeemed}"
        );
    }
}

/// Over 0.7, a failed membership re-check at redeem is `{ state: declined }`
/// with no reason (service item 4), and the request is already consumed, so
/// a re-poll is `requestExpired` (starter item 3a).
#[tokio::test]
async fn redeem_0_7_a_failed_re_check_is_declined_without_a_reason() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (mut h, _dir) = host_at(&[alice], false).await;
    h.complete_with = Some(Completion::NotAuthorized);
    let (id, rs, k_b) = respond_with(
        &h,
        alice,
        (82, 83),
        &t2("respond"),
        &t2("grant"),
        "assertionMethod",
        &format!("{alice}#key-0"),
    )
    .await;
    assert_eq!(rs["payload"]["status"], "approved", "{rs}");
    let redeemed = redeem_0_7(&h, &k_b, &id).await;
    assert_eq!(
        *response_0_7(&redeemed),
        json!({ "state": "declined" }),
        "{redeemed}"
    );
    let again = redeem_0_7(&h, &k_b, &id).await;
    assert_eq!(code(&again), "auth/oob:requestExpired", "{again}");
}

/// Over 0.7, an entitlement re-checked at redeem and refused after approval
/// carries the reason (service items 3b, 4); a re-poll of the consumed
/// request is `requestExpired` (starter item 3a).
#[tokio::test]
async fn redeem_0_7_a_told_re_check_says_why_once_then_expires() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (mut h, _dir) = host_at(&[alice], false).await;
    h.complete_with = Some(Completion::Declined {
        told: "notAdministrator".into(),
    });
    let (id, _, k_b) = respond_with(
        &h,
        alice,
        (84, 85),
        &t2("respond"),
        &t2("grant"),
        "assertionMethod",
        &format!("{alice}#key-0"),
    )
    .await;
    let redeemed = redeem_0_7(&h, &k_b, &id).await;
    assert_eq!(
        *response_0_7(&redeemed),
        json!({ "state": "declined", "reason": "notAdministrator" }),
        "{redeemed}"
    );
    let again = redeem_0_7(&h, &k_b, &id).await;
    assert_eq!(code(&again), "auth/oob:requestExpired", "{again}");
}

/// Over 0.7, a told reason 0.7 does not declare is left out rather than sent:
/// its `reason` is a closed list.
#[tokio::test]
async fn redeem_0_7_sends_only_a_declared_reason() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (mut h, _dir) = host_at(&[alice], false).await;
    h.complete_with = Some(Completion::Declined {
        told: "notAGoodDay".into(),
    });
    let (id, _, k_b) = respond_with(
        &h,
        alice,
        (86, 87),
        &t2("respond"),
        &t2("grant"),
        "assertionMethod",
        &format!("{alice}#key-0"),
    )
    .await;
    let redeemed = redeem_0_7(&h, &k_b, &id).await;
    assert_eq!(
        *response_0_7(&redeemed),
        json!({ "state": "declined" }),
        "{redeemed}"
    );
}

/// Over 0.7, a cancelled request is `{ state: cancelled }`, and an expired
/// one `requestExpired`.
#[tokio::test]
async fn redeem_0_7_cancelled_and_expired() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let (h, _dir) = host(&[]).await;
    let mut ids = Vec::new();
    for seed in [88u8, 89] {
        let k_b = did_key(seed);
        let (r, _) = send(
            &h,
            typed(
                &k_b,
                &t("request"),
                json!({ "purpose": "login", "mode": "scan" }),
                None,
                "authentication",
            ),
            "192.0.2.40",
            Some(ORIGIN),
        )
        .await;
        ids.push((k_b, r["payload"]["requestId"].as_str().unwrap().to_string()));
    }

    let (k_b, id) = &ids[0];
    let (c, _) = send(
        &h,
        doc(
            k_b,
            "cancel",
            json!({ "requestId": id }),
            None,
            "authentication",
        ),
        "192.0.2.40",
        Some(ORIGIN),
    )
    .await;
    assert!(c["type"].as_str().unwrap().ends_with("#response"), "{c}");
    let redeemed = redeem_0_7(&h, k_b, id).await;
    assert_eq!(
        *response_0_7(&redeemed),
        json!({ "state": "cancelled" }),
        "{redeemed}"
    );

    let (k_b, id) = &ids[1];
    let key = vti_oob_server::record_key(id);
    let mut rec: vti_oob_server::OobRequest<Only> = h.ks.get(key.clone()).await.unwrap().unwrap();
    rec.claim_deadline = now_epoch().saturating_sub(1);
    h.ks.insert(key, &rec).await.unwrap();
    let redeemed = redeem_0_7(&h, k_b, id).await;
    assert_eq!(code(&redeemed), "auth/oob:requestExpired", "{redeemed}");
    assert!(redeemed["payload"].get("details").is_none(), "{redeemed}");
}

/// `redeem/0.2` is unchanged beside 0.7: a failed re-check is still
/// `notAuthorized`, and a consumed request still `alreadyDecided`.
#[tokio::test]
async fn redeem_0_2_is_unchanged_beside_0_7() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (mut h, _dir) = host_at(&[alice], false).await;
    h.complete_with = Some(Completion::NotAuthorized);
    let (id, _, k_b) = respond_with(
        &h,
        alice,
        (90, 91),
        &t2("respond"),
        &t2("grant"),
        "assertionMethod",
        &format!("{alice}#key-0"),
    )
    .await;
    let redeem = || {
        typed(
            &k_b,
            &t("redeem"),
            json!({ "requestId": id }),
            None,
            "authentication",
        )
    };
    let (first, _) = send(&h, redeem(), "192.0.2.40", Some(ORIGIN)).await;
    assert_eq!(code(&first), "auth/oob:notAuthorized", "{first}");
    let (again, _) = send(&h, redeem(), "192.0.2.40", Some(ORIGIN)).await;
    assert_eq!(code(&again), "auth/oob:alreadyDecided", "{again}");
}

// ── A redeem hold that outlives the request's state (the timeout path) ─────

/// The hold these tests use. No real time: they run on tokio's paused clock,
/// which moves on only when nothing but a timer is left to wait for.
const LONG_HOLD: std::time::Duration = std::time::Duration::from_millis(2500);

/// The answer to `poll`, with `change` made half-way through its hold.
///
/// The clock is paused, so however slow the machine is, `change` starts once
/// the poll waits, and is done before the hold runs out. Fails if the poll was
/// answered before that.
async fn while_held<T>(
    poll: impl std::future::Future<Output = T>,
    change: impl std::future::Future<Output = ()>,
) -> T {
    let from = tokio::time::Instant::now();
    let (answer, ()) = tokio::join!(
        async {
            let answer = poll.await;
            let held = from.elapsed();
            assert!(held >= LONG_HOLD, "answered after {held:?}, not held");
            answer
        },
        async {
            tokio::time::sleep(LONG_HOLD / 2).await;
            change.await;
        }
    );
    answer
}

/// Open a request from `k_b` that nobody has claimed.
async fn unclaimed_request(h: &NetworkHost, k_b: &str) -> String {
    let (r, _) = send(
        h,
        typed(
            k_b,
            &t("request"),
            json!({ "purpose": "login", "mode": "scan" }),
            None,
            "authentication",
        ),
        "192.0.2.40",
        Some(ORIGIN),
    )
    .await;
    r["payload"]["requestId"].as_str().unwrap().to_string()
}

/// A claimed request, its number already shown.
async fn claimed_request(h: &NetworkHost, seeds: (u8, u8)) -> (String, String) {
    let (k_b, k_a) = (did_key(seeds.0), did_key(seeds.1));
    let (id, _, _, number) = open_and_claim(h, &k_b, &k_a, &t2("claim")).await;
    assert_eq!(number.len(), 2);
    (id, k_b)
}

/// An approved request rolled back to `identified`, and the approved row, to
/// be written back during a held poll without waking it — an approval landing
/// at the timeout boundary.
async fn approval_in_flight(
    h: &NetworkHost,
    alice: &str,
    seeds: (u8, u8),
) -> (String, String, vti_oob_server::OobRequest<Only>) {
    let (id, rs, k_b) = respond_with(
        h,
        alice,
        seeds,
        &t2("respond"),
        &t2("grant"),
        "assertionMethod",
        &format!("{alice}#key-0"),
    )
    .await;
    assert_eq!(rs["payload"]["status"], "approved", "{rs}");
    let key = vti_oob_server::record_key(&id);
    let approved: vti_oob_server::OobRequest<Only> = h.ks.get(key.clone()).await.unwrap().unwrap();
    let mut identified = approved.clone();
    identified.state = vti_oob_server::OobState::Identified;
    h.ks.insert(key, &identified).await.unwrap();
    (id, k_b, approved)
}

/// Write `rec` back without notifying a poll.
async fn land_quietly(h: &NetworkHost, rec: &vti_oob_server::OobRequest<Only>) {
    h.ks.insert(vti_oob_server::record_key(&rec.request_id), rec)
        .await
        .unwrap();
}

/// Over 0.7, a poll held across the claim deadline answers `requestExpired`
/// (service item 3), never a next step: `PendingHint` has no `expired`.
#[tokio::test(start_paused = true)]
async fn redeem_0_7_a_poll_held_across_the_claim_deadline_is_expired() {
    let _hold = redeem_hold(LONG_HOLD).await;
    let (h, _dir) = host(&[]).await;
    let k_b = did_key(101);
    let id = unclaimed_request(&h, &k_b).await;
    let answer = while_held(redeem_0_7(&h, &k_b, &id), lapse(&h, &id)).await;
    assert_eq!(code(&answer), "auth/oob:requestExpired", "{answer}");
}

/// Over 0.7, a poll held across the decision deadline answers
/// `requestExpired`.
#[tokio::test(start_paused = true)]
async fn redeem_0_7_a_poll_held_across_the_decision_deadline_is_expired() {
    let _hold = redeem_hold(LONG_HOLD).await;
    let (h, _dir) = host(&[]).await;
    let (id, k_b) = claimed_request(&h, (102, 103)).await;
    let answer = while_held(redeem_0_7(&h, &k_b, &id), lapse(&h, &id)).await;
    assert_eq!(code(&answer), "auth/oob:requestExpired", "{answer}");
}

/// Over 0.7, an approval that lands during the hold without waking the poll
/// is redeemed when the hold runs out: the session, not a next step that
/// would leave the browser to drop `K_b`.
#[tokio::test(start_paused = true)]
async fn redeem_0_7_an_approval_landing_at_the_timeout_is_redeemed() {
    let _hold = redeem_hold(LONG_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (h, _dir) = host_at(&[alice], false).await;
    let (id, k_b, approved) = approval_in_flight(&h, alice, (104, 105)).await;
    let answer = while_held(redeem_0_7(&h, &k_b, &id), land_quietly(&h, &approved)).await;
    let p = response_0_7(&answer);
    assert_eq!(p["subject"], alice, "{answer}");
    assert!(h.audited.lock().unwrap().contains(&"redeemed".to_string()));
}

/// `redeem/0.2` is unchanged on the timeout path: `pending` whatever the
/// request became during the hold, and the next poll answers the decision —
/// expiry as `requestExpired`, an approval as the session.
#[tokio::test(start_paused = true)]
async fn redeem_0_2_timeout_answers_are_unchanged() {
    let _hold = redeem_hold(LONG_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (h, _dir) = host_at(&[alice], false).await;
    let poll = |k_b: &str, id: &str| {
        typed(
            k_b,
            &t("redeem"),
            json!({ "requestId": id }),
            None,
            "authentication",
        )
    };

    // Across the claim deadline.
    let k_b = did_key(106);
    let id = unclaimed_request(&h, &k_b).await;
    let (held, _) = while_held(
        send(&h, poll(&k_b, &id), "192.0.2.40", Some(ORIGIN)),
        lapse(&h, &id),
    )
    .await;
    assert_eq!(code(&held), "auth/oob/redeem:pending", "{held}");
    let (next, _) = send(&h, poll(&k_b, &id), "192.0.2.40", Some(ORIGIN)).await;
    assert_eq!(code(&next), "auth/oob:requestExpired", "{next}");

    // Across the decision deadline.
    let (id, k_b) = claimed_request(&h, (107, 108)).await;
    let (held, _) = while_held(
        send(&h, poll(&k_b, &id), "192.0.2.40", Some(ORIGIN)),
        lapse(&h, &id),
    )
    .await;
    assert_eq!(code(&held), "auth/oob/redeem:pending", "{held}");
    let (next, _) = send(&h, poll(&k_b, &id), "192.0.2.40", Some(ORIGIN)).await;
    assert_eq!(code(&next), "auth/oob:requestExpired", "{next}");

    // An approval landing at the timeout.
    let (id, k_b, approved) = approval_in_flight(&h, alice, (109, 110)).await;
    let (held, _) = while_held(
        send(&h, poll(&k_b, &id), "192.0.2.40", Some(ORIGIN)),
        land_quietly(&h, &approved),
    )
    .await;
    assert_eq!(code(&held), "auth/oob/redeem:pending", "{held}");
    let (next, _) = send(&h, poll(&k_b, &id), "192.0.2.40", Some(ORIGIN)).await;
    assert_eq!(next["payload"]["subject"], alice, "{next}");
}

/// Over 0.7, a grant whose `sessionEndsAt` passed before redeem is answered
/// `requestExpired`: the request is consumed and nothing can be issued.
#[tokio::test]
async fn redeem_0_7_a_lapsed_grant_is_expired() {
    let _hold = redeem_hold(SHORT_HOLD).await;
    let alice = "did:webvh:scidalice:alice.example.org";
    let (h, _dir) = host_at(&[alice], false).await;
    let (id, _, k_b) = respond_with(
        &h,
        alice,
        (111, 112),
        &t2("respond"),
        &t2("grant"),
        "assertionMethod",
        &format!("{alice}#key-0"),
    )
    .await;
    let key = vti_oob_server::record_key(&id);
    let mut rec: vti_oob_server::OobRequest<Only> = h.ks.get(key.clone()).await.unwrap().unwrap();
    rec.grant.as_mut().unwrap()["payload"]["sessionEndsAt"] =
        json!(vti_oob_server::rfc3339(now_epoch() - 1));
    h.ks.insert(key, &rec).await.unwrap();
    let answer = redeem_0_7(&h, &k_b, &id).await;
    assert_eq!(code(&answer), "auth/oob:requestExpired", "{answer}");
}
