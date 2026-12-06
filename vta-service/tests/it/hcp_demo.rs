//! The V0 demo end to end (task A9 of `docs/05-design-notes/hcp-tasks.md`):
//! the agent client asks for a grant, the person approves it on Keyring and
//! writes an entry, the agent queries under it, the person revokes it, and the
//! agent is told — then each refusal the demo must show, and the person's view
//! of it all (the disclosure summary and the audit log). Design: `docs/05-design-notes/hcp.md`
//! §4, §5.2 and §8; the client contract is `hcp-demo-contract.md` §2.
//!
//! # The harness
//!
//! [`MockVta::start_with_transports_configured`]: a real VTA with a
//! `did:peer:2` identity, an embedded mediator and the **production** inbound
//! loop, every gate real (the ACL and the context-client hook, proof
//! verification, the specification policy, the operation budget, the HCP
//! provider and its audit index). Nothing in the VTA is stubbed: `VtaHcp`
//! answers every task from its own modules (`vta-hcp/CLAUDE.md`).
//!
//! - **Keyring** is played by the admin DID (a `did:key`, the `[hcp]
//!   management_client`) over **DIDComm**, through the embedded mediator: it
//!   collects the pushed `task-consent/request` from its own inbox and sends
//!   its decision and governance tasks on its own socket.
//! - **The agent client** is a **`did:webvh`** with no ACL entry, over **TSP**,
//!   on **its own mediator socket**: a `TspSession` that authenticates to the
//!   embedded mediator as the agent, forms its TSP §7.2.2 relationship with
//!   the VTA (`relate`) before any application message, and sends each
//!   document in the `tsp/0.3` binding envelope, reading the VTA's reply off
//!   its socket. The agent's documents are seeded where each party resolves
//!   it: the VTA's cache and the embedded mediator's resolver
//!   ([`MockVta::seed_did_document`]), and the agent's own client resolver.
//! - **The notice** is pushed by the push engine to the agent's registered
//!   VID and read off the agent's socket; it is the document the engine
//!   queued, read from its durable record.
//!
//! # The transcript
//!
//! Every document the two fakes send and receive is recorded, normalised
//! (DIDs, ids, times, proofs, tokens and digests replaced by stable
//! placeholders, keys sorted) and compared with
//! `hcp_demo.transcript.golden.txt`, in the form of the suite's
//! `examples/hcp-demo-ts/transcript.golden.txt`. It is the evidence the demo
//! contract's §4 cites. `HCP_DEMO_BLESS=1` rewrites it.
//!
//! Run: `cargo test -p vta-service --features hcp,vta-test-support/transport-harness
//! --test it -- hcp_demo::`.

#![cfg(all(feature = "hcp", feature = "transport-harness"))]

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_tdk::common::config::TDKConfig;
use affinidi_tdk::messaging::config::ATMConfig;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde_json::{Value, json};
use trust_tasks_rs::TrustTask;
use vta_hcp::events::{self, EventOutcome, HcpEventKind, IndexRow};
use vta_sdk::didcomm_session::DIDCommSession;
use vta_sdk::session::TspSession;
use vta_sdk::session_hub::SessionHub;
use vta_sdk::trust_tasks as uris;
use vta_service::trust_tasks::operation_budget::BudgetClock;
use vta_test_support::MockVta;

const AGENT_SEED: u8 = 0xA1;
const OTHER_AGENT_SEED: u8 = 0xA2;
const KEYRING_SEED: u8 = 0x4B;
const PURPOSE: &str = "https://registry.trustoverip.org/dtg/purpose/task-execution/1";
const OTHER_PURPOSE: &str = "https://registry.trustoverip.org/dtg/purpose/personalisation/1";
const DIDCOMM_ENVELOPE: &str = "https://trusttasks.org/binding/didcomm/0.1/envelope";
const CONSENT_REQUEST: &str = "https://trusttasks.org/spec/task-consent/request/0.1";
const CONSENT_GRANTED: &str = "https://trusttasks.org/spec/task-consent/granted/0.1";
const GOLDEN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/it/hcp_demo.transcript.golden.txt"
);

// ---- identities -------------------------------------------------------------------

/// The Ed25519 public key of `seed`, as a `z6Mk…` multibase.
fn public_multibase(seed: u8) -> String {
    let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    vta_sdk::did_key::ed25519_multibase_pubkey(&sk.verifying_key().to_bytes())
}

/// A `did:key` and its private multibase (multicodec `0x8026`), for Keyring.
fn did_key(seed: u8) -> (String, String) {
    let mut private = vec![0x80, 0x26];
    private.extend_from_slice(&[seed; 32]);
    (
        format!("did:key:{}", public_multibase(seed)),
        multibase::encode(multibase::Base::Base58Btc, &private),
    )
}

/// The agent client's `did:webvh`, on a test domain.
fn webvh(seed: u8) -> String {
    format!("did:webvh:QmZwdGm4Ux8bPEZ9kXqvTvKDZbyxGhAp3cVFgrmaxBe{seed:03}:agent.example")
}

/// The `did:webvh`'s document: one Ed25519 key for its proofs, an X25519 key
/// for the notice's encryption, and TSP and DIDComm services at the mediator.
fn webvh_document(seed: u8, mediator_did: &str) -> Value {
    let did = webvh(seed);
    let x = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([seed ^ 0x5A; 32]));
    let mut ka = vec![0xec, 0x01];
    ka.extend_from_slice(x.as_bytes());
    json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": did,
        "verificationMethod": [
            {
                "id": format!("{did}#key-0"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": public_multibase(seed),
            },
            {
                "id": format!("{did}#key-1"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multibase::encode(multibase::Base::Base58Btc, &ka),
            },
        ],
        "authentication": [format!("{did}#key-0")],
        "assertionMethod": [format!("{did}#key-0")],
        "keyAgreement": [format!("{did}#key-1")],
        "service": [
            {
                "id": format!("{did}#tsp"),
                "type": "TSPTransport",
                "serviceEndpoint": mediator_did,
            },
            {
                "id": format!("{did}#didcomm"),
                "type": "DIDCommMessaging",
                "serviceEndpoint": [{ "uri": mediator_did, "accept": ["didcomm/v2"] }],
            },
        ],
    })
}

/// The agent's secrets, matching the keys [`webvh_document`] publishes.
fn webvh_secrets(seed: u8) -> Vec<Secret> {
    let did = webvh(seed);
    vec![
        Secret::generate_ed25519(Some(&format!("{did}#key-0")), Some(&[seed; 32])),
        Secret::generate_x25519(Some(&format!("{did}#key-1")), Some(&[seed ^ 0x5A; 32]))
            .expect("an X25519 secret"),
    ]
}

// ---- documents --------------------------------------------------------------------

fn new_document(
    issuer: &str,
    recipient: &str,
    type_uri: &str,
    payload: Value,
    thread: Option<&str>,
) -> TrustTask<Value> {
    let mut doc = TrustTask::new(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        type_uri.parse().unwrap(),
        payload,
    );
    doc.issuer = Some(issuer.to_owned());
    doc.recipient = Some(recipient.to_owned());
    doc.issued_at = Some(chrono::SubsecRound::trunc_subsecs(chrono::Utc::now(), 0));
    doc.thread_id = thread.map(str::to_owned);
    doc
}

fn grant_request() -> Value {
    json!({
        "access": [{
            "type": "https://hcp.example/spec/authorization/context-access",
            "actions": ["read"],
            "categories": ["preferences"],
            "purposes": [{ "code": PURPOSE, "description": "Book travel the way you like it" }],
        }],
    })
}

fn query(token: &str, purpose: &str) -> Value {
    json!({ "accessToken": token, "purpose": purpose, "query": "seat" })
}

fn code(reply: &Value) -> Option<&str> {
    reply.pointer("/payload/code").and_then(Value::as_str)
}

fn is_next_step(reply: &Value) -> bool {
    reply["type"].as_str()
        == Some(<trust_tasks_rs::specs::trust_task_next_step::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI)
}

fn fixed_message(reply: &Value) -> bool {
    reply.pointer("/payload/message").and_then(Value::as_str)
        == Some(vta_hcp::error::PERMISSION_DENIED_MESSAGE)
}

// ---- the transcript ---------------------------------------------------------------

/// What the two fakes saw, normalised so a run reads the same every time.
#[derive(Default)]
struct Transcript {
    out: String,
    /// DID → placeholder, longest first when replacing.
    parties: Vec<(String, &'static str)>,
    /// A value that changes per run → its placeholder, numbered by first use.
    seen: HashMap<String, String>,
    counters: HashMap<&'static str, usize>,
}

impl Transcript {
    fn party(&mut self, did: &str, name: &'static str) {
        self.parties.push((did.to_owned(), name));
        self.parties
            .sort_by_key(|(d, _)| std::cmp::Reverse(d.len()));
    }

    fn section(&mut self, title: &str) {
        self.out.push_str(&format!("\n=== {title} ===\n"));
    }

    fn exchange(&mut self, from: &str, to: &str, transport: &str, doc: &Value) {
        let doc = self.normalise(None, doc);
        let ty = doc["type"].as_str().unwrap_or("(none)").to_owned();
        self.out
            .push_str(&format!("--> {from} -> {to} ({transport}) {ty}\n"));
        self.out
            .push_str(&serde_json::to_string_pretty(&doc).unwrap());
        self.out.push('\n');
    }

    fn note(&mut self, line: &str) {
        self.out.push_str(&format!("... {line}\n"));
    }

    fn numbered(&mut self, kind: &'static str, value: &str) -> String {
        if let Some(p) = self.seen.get(value) {
            return p.clone();
        }
        let n = self.counters.entry(kind).or_default();
        *n += 1;
        let p = format!("<{kind}-{n}>");
        self.seen.insert(value.to_owned(), p.clone());
        p
    }

    fn normalise(&mut self, key: Option<&str>, v: &Value) -> Value {
        match v {
            Value::Object(map) => {
                let sorted: BTreeMap<&String, &Value> = map.iter().collect();
                let mut out = serde_json::Map::new();
                for (k, v) in sorted {
                    out.insert(k.clone(), self.normalise(Some(k), v));
                }
                Value::Object(out)
            }
            Value::Array(items) => {
                Value::Array(items.iter().map(|i| self.normalise(key, i)).collect())
            }
            Value::String(s) => Value::String(self.normalise_str(key, s)),
            other => other.clone(),
        }
    }

    fn normalise_str(&mut self, key: Option<&str>, s: &str) -> String {
        match key {
            Some("proofValue") => return "<proof>".into(),
            Some("accessToken") => return self.numbered("token", s),
            Some("challenge") => return self.numbered("challenge", s),
            Some("payloadDigest") => return self.numbered("digest", s),
            Some("ref") => return self.numbered("ref", s),
            _ => {}
        }
        if chrono::DateTime::parse_from_rfc3339(s).is_ok() {
            return "<time>".into();
        }
        if let Some(rest) = s.strip_prefix("urn:uuid:") {
            return format!(
                "urn:uuid:{}",
                self.numbered("id", rest).trim_matches(['<', '>'])
            );
        }
        let mut s = s.to_owned();
        for (did, name) in &self.parties {
            s = s.replace(did.as_str(), name);
        }
        let s = scrub_times(&s);
        // A pairwise subject identifier and other per-run secrets: every run
        // of 32 or more hex digits.
        let mut out = String::new();
        let mut run = String::new();
        for c in s.chars().chain(std::iter::once(' ')) {
            if c.is_ascii_hexdigit() {
                run.push(c);
                continue;
            }
            if run.len() >= 32 {
                let p = self.numbered("hex", &run);
                out.push_str(&p);
            } else {
                out.push_str(&run);
            }
            run.clear();
            out.push(c);
        }
        out.pop();
        out
    }

    /// Compare with the golden file, or rewrite it under `HCP_DEMO_BLESS=1`.
    fn check(&self) {
        if std::env::var_os("HCP_DEMO_BLESS").is_some() {
            std::fs::write(GOLDEN, &self.out).expect("write the golden transcript");
            return;
        }
        let golden = std::fs::read_to_string(GOLDEN).unwrap_or_default();
        if golden != self.out {
            let line = golden
                .lines()
                .zip(self.out.lines())
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| golden.lines().count().min(self.out.lines().count()));
            panic!(
                "the transcript differs from {GOLDEN} at line {}; rerun with HCP_DEMO_BLESS=1 \
                 if the change is intended.\n--- golden\n{}\n--- this run\n{}",
                line + 1,
                golden.lines().nth(line).unwrap_or("(end)"),
                self.out.lines().nth(line).unwrap_or("(end)"),
            );
        }
    }
}

/// `s` with every RFC 3339 UTC time inside it (`2026-11-29T03:50:59Z`, with or
/// without fractional seconds) replaced by `<time>`.
fn scrub_times(s: &str) -> String {
    let b = s.as_bytes();
    let shape = b"dddd-dd-ddTdd:dd:dd";
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        let fits = b.len() - i >= shape.len()
            && shape.iter().zip(&b[i..]).all(|(m, c)| match m {
                b'd' => c.is_ascii_digit(),
                m => m == c,
            });
        if fits {
            let mut j = i + shape.len();
            if b.get(j) == Some(&b'.') {
                j += 1;
                while b.get(j).is_some_and(u8::is_ascii_digit) {
                    j += 1;
                }
            }
            if b.get(j) == Some(&b'Z') {
                out.push_str("<time>");
                i = j + 1;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

// ---- the demo ---------------------------------------------------------------------

struct Demo {
    mock: MockVta,
    vta_did: String,
    agent: String,
    other_agent: String,
    keyring: String,
    session: DIDCommSession,
    /// The two agents' sockets, on one hub whose resolver knows their
    /// documents.
    hub: Arc<SessionHub>,
    agent_session: TspSession,
    other_agent_session: TspSession,
    /// The operation budget's clock: it moves only when the demo moves it.
    clock: BudgetClock,
    transcript: Transcript,
}

impl Demo {
    async fn start() -> Demo {
        let clock = BudgetClock::manual();
        let budget_clock = clock.clone();
        let mock = MockVta::start_with_transports_configured(
            |b| b,
            move |opts| {
                opts.operation_rate_limit_per_subject_per_sec = Some(1);
                opts.operation_budget_clock = Some(budget_clock);
            },
        )
        .await;
        mock.configure_messaging().await;
        let vta_did = mock.vta_did().to_owned();
        let mediator = mock.mediator_did().to_owned();

        let (keyring, keyring_key) = did_key(KEYRING_SEED);
        mock.register_mediator_account(&keyring).await;
        mock.grant_super_admin(&keyring).await;
        mock.ctx.state.config.write().await.hcp.management_client = Some(keyring.clone());
        // The person's HCP context (hcp-memory-one-store.md §4.1), as
        // Keyring sets it with `hcp/context-sources/set`.
        mock.ctx
            .state
            .hcp
            .stores
            .put_context_sources(&vta_hcp::context_sources::ContextSourcesRecord {
                sources: vec![vta_hcp::context_sources::ContextSource {
                    context_id: "general".into(),
                    prefixes: Vec::new(),
                    excluded_prefixes: None,
                    default_category: "general_preferences".into(),
                }],
                set_by: keyring.clone(),
                set_at: chrono::Utc::now(),
                request: None,
            })
            .await
            .unwrap();

        let agent = webvh(AGENT_SEED);
        let other_agent = webvh(OTHER_AGENT_SEED);
        // The agents' own resolver: no host serves a test `did:webvh`.
        let mut resolver = DIDCacheClient::new(vta_sdk::resolver::build_did_cache_config(None))
            .await
            .expect("a DID resolver");
        for seed in [AGENT_SEED, OTHER_AGENT_SEED] {
            let document = webvh_document(seed, &mediator);
            // The VTA's cache and the embedded mediator's resolver.
            mock.seed_did_document(&webvh(seed), document.clone()).await;
            resolver
                .add_did_document(&webvh(seed), serde_json::from_value(document).unwrap())
                .await;
            mock.register_mediator_account(&webvh(seed)).await;
        }

        let session = DIDCommSession::connect(&keyring, &keyring_key, &vta_did, &mediator)
            .await
            .expect("Keyring connects its DIDComm socket");

        let hub = SessionHub::with_configs(
            TDKConfig::builder()
                .with_did_resolver(resolver)
                .build()
                .expect("a TDK config"),
            ATMConfig::builder().build().expect("an ATM config"),
        )
        .await
        .expect("the agents' session hub");
        let mut sockets = Vec::new();
        for seed in [AGENT_SEED, OTHER_AGENT_SEED] {
            let socket = TspSession::connect_with_secrets_on(
                &hub,
                &webvh(seed),
                webvh_secrets(seed),
                &mediator,
            )
            .await
            .unwrap_or_else(|e| panic!("the agent {seed:#x} opens its TSP socket: {e}"));
            // TSP §7.2.2: no application message before the relationship.
            socket
                .relate(&vta_did)
                .await
                .unwrap_or_else(|e| panic!("the agent {seed:#x} relates to the VTA: {e}"));
            sockets.push(socket);
        }
        let other_agent_session = sockets.pop().unwrap();
        let agent_session = sockets.pop().unwrap();

        let mut transcript = Transcript::default();
        transcript.party(&vta_did, "<vta>");
        transcript.party(&mediator, "<mediator>");
        transcript.party(&agent, "<agent>");
        transcript.party(&other_agent, "<other-agent>");
        transcript.party(&keyring, "<keyring>");
        Demo {
            mock,
            vta_did,
            agent,
            other_agent,
            keyring,
            session,
            hub,
            agent_session,
            other_agent_session,
            clock,
            transcript,
        }
    }

    fn state(&self) -> &vta_service::server::AppState {
        &self.mock.ctx.state
    }

    /// Let every operation budget refill: the demo's steps are minutes apart.
    fn refill(&self) {
        self.clock.advance(Duration::from_secs(3600));
    }

    /// A document from the agent (`seed`), signed for `authentication`, over
    /// TSP on the agent's own socket. The reply, or `Null` for an
    /// acknowledgement, which is not answered.
    async fn agent_task(
        &mut self,
        seed: u8,
        type_uri: &str,
        payload: Value,
        thread: Option<&str>,
    ) -> Value {
        let did = webvh(seed);
        let mut doc = new_document(&did, &self.vta_did, type_uri, payload, thread);
        vta_service::test_support::sign_with_vm(
            seed,
            &format!("{did}#key-0"),
            "authentication",
            &mut doc,
        );
        self.agent_sends(seed, &doc).await
    }

    async fn agent_sends(&mut self, seed: u8, doc: &TrustTask<Value>) -> Value {
        let (name, socket) = if seed == AGENT_SEED {
            ("Agent client", &self.agent_session)
        } else {
            ("Another agent", &self.other_agent_session)
        };
        let body = serde_json::to_vec(doc).unwrap();
        let sent = serde_json::to_value(doc).unwrap();
        self.transcript.exchange(name, "VTA", "TSP", &sent);
        if sent["type"]
            .as_str()
            .is_some_and(|t| t.ends_with("#response"))
        {
            // An answer is not answered: send it, then hold the socket for a
            // while and see that nothing comes back but, at most, another
            // attempt of the notice it acknowledges.
            socket
                .send_document(&self.vta_did, self.mock.mediator_did(), &body)
                .await
                .unwrap_or_else(|e| panic!("{name} sends: {e}"));
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < deadline {
                let Some(raw) = socket.receive_next(1).await.expect("the agent's socket") else {
                    continue;
                };
                let got: Value = serde_json::from_str(&raw).unwrap();
                assert!(
                    got["type"] == uris::TASK_HCP_GRANTS_REVOKED_0_1,
                    "the acknowledgement was answered: {got}"
                );
            }
            self.transcript.note("no reply (an answer is not answered)");
            return Value::Null;
        }
        let reply = socket
            .request(
                &self.vta_did,
                self.mock.mediator_did(),
                &body,
                Duration::from_secs(30),
            )
            .await
            .unwrap_or_else(|e| panic!("the VTA answers {name}: {e}"));
        let reply: Value = serde_json::from_str(&reply).unwrap();
        self.transcript.exchange("VTA", name, "TSP", &reply);
        reply
    }

    /// A document from Keyring, the admin DID, signed for `purpose`, over
    /// DIDComm through the mediator. The reply document.
    async fn keyring_task(&mut self, purpose: &str, type_uri: &str, payload: Value) -> Value {
        let mut doc = new_document(&self.keyring, &self.vta_did, type_uri, payload, None);
        vta_service::test_support::sign_as_for(KEYRING_SEED, purpose, &mut doc);
        let doc = serde_json::to_value(&doc).unwrap();
        self.transcript.exchange("Keyring", "VTA", "DIDComm", &doc);
        let reply = self
            .session
            .send_and_wait_trust_task(DIDCOMM_ENVELOPE, doc, 30)
            .await
            .expect("the VTA answers Keyring");
        self.transcript
            .exchange("VTA", "Keyring", "DIDComm", &reply);
        reply
    }

    /// The `task-consent/request` the VTA pushed to Keyring for `thread`, from
    /// Keyring's own mediator inbox.
    async fn consent_request(&mut self, thread: &str) -> Value {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while tokio::time::Instant::now() < deadline {
            let Some(raw) = self.session.receive_next(2).await.expect("Keyring's inbox") else {
                continue;
            };
            let msg: Value = serde_json::from_str(&raw).unwrap();
            let body = &msg["body"];
            if body["type"] == CONSENT_REQUEST && body["parentThreadId"] == thread {
                let body = body.clone();
                self.transcript.exchange("VTA", "Keyring", "DIDComm", &body);
                return body;
            }
        }
        panic!("no task-consent/request reached Keyring for {thread}");
    }

    /// The next document the VTA pushed to the agent's socket, which must be of
    /// `type_uri`.
    async fn agent_receives(&self, type_uri: &str) -> Value {
        let raw = self
            .agent_session
            .receive_next(30)
            .await
            .expect("the agent's socket")
            .unwrap_or_else(|| panic!("no {type_uri} reached the agent's socket"));
        let doc: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(doc["type"], type_uri, "the agent's next push: {doc}");
        doc
    }

    /// Keyring's decision on a consent request: `task-consent/decision/0.2`,
    /// an attestation (`assertionMethod`).
    async fn decide(&mut self, request: &Value, decision: &str) -> Value {
        self.refill();
        self.keyring_task(
            "assertionMethod",
            uris::TASK_TASK_CONSENT_DECISION_0_2,
            json!({
                "challenge": request["payload"]["challenge"],
                "payloadDigest": request["payload"]["payloadDigest"],
                "decision": decision,
            }),
        )
        .await
    }

    async fn request_grant(&mut self, thread: &str) -> Value {
        self.refill();
        self.agent_task(
            AGENT_SEED,
            uris::TASK_HCP_GRANTS_REQUEST_0_1,
            grant_request(),
            Some(thread),
        )
        .await
    }

    async fn index(&self) -> Vec<IndexRow> {
        events::index_rows(&self.state().hcp.stores).await.unwrap()
    }

    /// The last denied row of `kind`.
    async fn denied(&self, kind: HcpEventKind) -> IndexRow {
        self.index()
            .await
            .into_iter()
            .rev()
            .find(|r| r.event.kind == kind && r.event.outcome == EventOutcome::Denied)
            .unwrap_or_else(|| panic!("a denied {kind:?} row"))
    }

    async fn grant_count(&self) -> usize {
        self.state().hcp.stores.grants().await.unwrap().len()
    }

    /// The `hcp/grants/revoked` documents the push engine has queued, from its
    /// durable records.
    async fn queued_notices(&self) -> Vec<Value> {
        let ks = &self.state().trust_task_pushes_ks;
        let mut found = Vec::new();
        for key in ks.prefix_keys(Vec::<u8>::new()).await.unwrap() {
            let Ok(Some(record)) = ks.get::<Value>(key).await else {
                continue;
            };
            if record["document"]["type"] == uris::TASK_HCP_GRANTS_REVOKED_0_1 {
                found.push(record["document"].clone());
            }
        }
        found
    }

    async fn shutdown(self) {
        self.agent_session.shutdown().await;
        self.other_agent_session.shutdown().await;
        self.hub.shutdown().await;
        self.session.shutdown().await;
        self.mock.shutdown().await;
    }
}

/// The V0 demo, the happy path then every refusal (hcp-tasks.md A9; hcp.md
/// §5.2, §8; the suite's questions 2, 15, 16, 39, 49, 52, 53 and 56).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hcp_demo_v0_end_to_end_over_tsp() {
    let mut demo = Demo::start().await;
    let thread = "urn:uuid:7f6e0b1e-0000-4000-8000-00000000a901";

    // ---- the happy path ----------------------------------------------------------

    demo.transcript
        .section("1. Grant request (hcp/grants/request 0.1), held with trust-task-next-step");
    let held = demo.request_grant(thread).await;
    assert!(is_next_step(&held), "held: {held}");
    assert!(code(&held).is_none(), "a hold is never an error: {held}");
    assert_eq!(held["recipient"], demo.agent);
    assert_eq!(held["threadId"], thread);
    assert_eq!(held["payload"]["continuation"], "resubmit");
    let retry_after = held["payload"]["expects"][0]["hint"]["retryAfter"]
        .as_u64()
        .expect("hint.retryAfter in whole seconds");
    assert!((1..=3600).contains(&retry_after));
    assert_eq!(demo.grant_count().await, 0);

    demo.transcript.section(
        "2. The consent request (task-consent/request 0.1), pushed to Keyring with parentThreadId",
    );
    let request = demo.consent_request(thread).await;
    assert_eq!(request["recipient"], demo.keyring);
    assert_eq!(request["issuer"], demo.vta_did);
    assert_eq!(request["parentThreadId"], thread);
    assert!(request.get("proof").is_some(), "signed by the VTA");
    assert_eq!(request["payload"]["requester"], demo.agent);
    let kinds: Vec<&str> = request["payload"]["effects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, vta_hcp::request::EFFECT_KINDS.to_vec());

    demo.transcript
        .section("3. The person approves (task-consent/decision 0.2)");
    let decided = demo.decide(&request, "approve").await;
    assert_eq!(decided["payload"]["status"], "granted", "{decided}");
    // The ceremony's nudge to the requester to resubmit at once
    // (`task-consent/granted`, best effort and unsigned). Checked, not
    // transcribed: it carries only what the agent already holds.
    let nudge = demo.agent_receives(CONSENT_GRANTED).await;
    assert_eq!(nudge["recipient"], demo.agent);
    assert_eq!(nudge["payload"]["status"], "granted");
    assert_eq!(
        nudge["payload"]["taskType"],
        uris::TASK_HCP_GRANTS_REQUEST_0_1
    );

    demo.transcript
        .section("4. Resubmission: the grant and its token");
    let granted = demo.request_grant(thread).await;
    let token = granted
        .pointer("/payload/accessToken")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("a grant and a token: {granted}"))
        .to_owned();
    let grant_id = granted["payload"]["grant"]["grantId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        granted["payload"]["tokenExpiresAt"],
        granted["payload"]["grant"]["expiresAt"]
    );
    let client = demo
        .state()
        .hcp
        .stores
        .client(&vta_hcp::Vid::new(demo.agent.clone()))
        .await
        .unwrap()
        .expect("registered at approval (question 52)");
    assert_eq!(client.notice_vid.as_str(), demo.agent);
    let issued: Vec<IndexRow> = demo
        .index()
        .await
        .into_iter()
        .filter(|r| {
            r.event.kind == HcpEventKind::GrantIssued && r.event.outcome == EventOutcome::Success
        })
        .collect();
    assert_eq!(issued.len(), 1);
    assert_eq!(issued[0].event.modality.as_deref(), Some("task-consent"));

    demo.transcript.section(
        "5. Keyring writes an entry (hcp/entries/create 0.1); the agent queries it (hcp/entries/query 0.1)",
    );
    demo.refill();
    let created = demo
        .keyring_task(
            "authentication",
            uris::TASK_HCP_ENTRIES_CREATE_0_1,
            json!({
                "schema": "https://hcp.example/spec/entry/2.0",
                "subject": { "id": "urn:uuid:5f0e4c1a-8b2d-4e6f-9a3c-7d1b2e4f6a80" },
                "content": {
                    "profile": vta_hcp::stub::fixtures::TEXT_PROFILE,
                    "value": "Prefers a window seat",
                },
                "assertion": { "declarationType": "person-declared" },
                "classification": { "categories": ["preferences"] },
                "record": { "provenance": { "source": "person-input" } },
            }),
        )
        .await;
    assert!(code(&created).is_none(), "created: {created}");
    assert_eq!(created["payload"]["entry"]["record"]["version"], 1);
    let queried = demo
        .agent_task(
            AGENT_SEED,
            uris::TASK_HCP_ENTRIES_QUERY_0_1,
            query(&token, PURPOSE),
            None,
        )
        .await;
    assert!(code(&queried).is_none(), "{queried}");
    assert_eq!(
        queried["payload"]["entries"][0]["content"]["value"], "Prefers a window seat",
        "{queried}"
    );
    assert_eq!(queried["payload"]["minimization"]["method"], "lexical");

    // ---- refusals under the live grant ---------------------------------------------

    demo.transcript
        .section("6. Another VID's token: permissionDenied, a security alert");
    demo.refill();
    let stolen = demo
        .agent_task(
            OTHER_AGENT_SEED,
            uris::TASK_HCP_ENTRIES_QUERY_0_1,
            query(&token, PURPOSE),
            None,
        )
        .await;
    assert_eq!(code(&stolen), Some("permissionDenied"), "{stolen}");
    assert!(fixed_message(&stolen), "{stolen}");
    let row = demo.denied(HcpEventKind::ContextRead).await;
    assert_eq!(row.event.refusal.as_deref(), Some("WrongClient"));
    assert!(row.event.security_alert);
    assert_eq!(row.actor, demo.other_agent);

    demo.transcript
        .section("7. A purpose the grant does not cover: permissionDenied");
    demo.refill();
    let wrong = demo
        .agent_task(
            AGENT_SEED,
            uris::TASK_HCP_ENTRIES_QUERY_0_1,
            query(&token, OTHER_PURPOSE),
            None,
        )
        .await;
    assert_eq!(code(&wrong), Some("permissionDenied"), "{wrong}");
    assert!(fixed_message(&wrong), "{wrong}");
    let row = demo.denied(HcpEventKind::ContextRead).await;
    assert!(!row.event.security_alert);
    assert_eq!(row.actor, demo.agent);

    demo.transcript
        .section("8. hcp/* over REST: permissionDenied, whoever sends it");
    demo.refill();
    let rest = demo
        .mock
        .signing_client(KEYRING_SEED, "admin", Vec::new())
        .await;
    let refused = rest
        .dispatch_trust_task_document(
            uris::TASK_HCP_GRANTS_REVOKE_0_1,
            json!({ "grantId": grant_id }),
            30,
        )
        .await
        .expect("a refusal document over REST");
    demo.transcript.note(
        "Keyring's hcp/grants/revoke over REST, built and signed by its REST client (VtaClient)",
    );
    demo.transcript.exchange("VTA", "Keyring", "REST", &refused);
    assert_eq!(code(&refused), Some("permissionDenied"), "{refused}");
    let row = demo.denied(HcpEventKind::GrantRevoked).await;
    assert_eq!(
        row.event.refusal.as_deref(),
        Some("NotPermitted(UnboundTransport)")
    );
    assert!(
        demo.state()
            .hcp
            .stores
            .tombstone(&vta_hcp::model::GrantId::new(grant_id.clone()))
            .await
            .unwrap()
            .is_none(),
        "nothing revoked over REST"
    );

    // ---- revoke, under an exhausted operation budget -------------------------------

    demo.transcript
        .section("9. Keyring's operation budget exhausted (hcp/audit/read refused unavailable)");
    demo.refill();
    let mut exhausted = None;
    for _ in 0..50 {
        let mut doc = new_document(
            &demo.keyring,
            &demo.vta_did,
            uris::TASK_HCP_AUDIT_READ_0_1,
            json!({}),
            None,
        );
        vta_service::test_support::sign_as_for(KEYRING_SEED, "authentication", &mut doc);
        let reply = demo
            .session
            .send_and_wait_trust_task(DIDCOMM_ENVELOPE, serde_json::to_value(&doc).unwrap(), 30)
            .await
            .unwrap();
        if code(&reply) == Some("unavailable") {
            exhausted = Some((doc, reply));
            break;
        }
    }
    let (doc, reply) = exhausted.expect("the budget refuses Keyring's other tasks");
    demo.transcript.exchange(
        "Keyring",
        "VTA",
        "DIDComm",
        &serde_json::to_value(&doc).unwrap(),
    );
    demo.transcript
        .exchange("VTA", "Keyring", "DIDComm", &reply);

    demo.transcript
        .section("10. Revoke (hcp/grants/revoke 0.1) under the exhausted budget: it takes effect");
    let revoked = demo
        .keyring_task(
            "authentication",
            uris::TASK_HCP_GRANTS_REVOKE_0_1,
            json!({ "grantId": grant_id }),
        )
        .await;
    assert!(code(&revoked).is_none(), "revoked: {revoked}");
    assert!(
        demo.state()
            .hcp
            .stores
            .tombstone(&vta_hcp::model::GrantId::new(grant_id.clone()))
            .await
            .unwrap()
            .is_some()
    );

    demo.transcript
        .section("11. The notice (hcp/grants/revoked 0.1), pushed to the agent's registered VID");
    let notices = demo.queued_notices().await;
    assert_eq!(notices.len(), 1, "one notice: {notices:?}");
    let notice = notices[0].clone();
    demo.transcript
        .exchange("VTA", "Agent client", "push", &notice);
    assert_eq!(notice["recipient"], demo.agent);
    assert_eq!(notice["issuer"], demo.vta_did);
    assert_eq!(notice["threadId"], notice["payload"]["noticeId"]);
    assert_eq!(notice["payload"]["grantId"], grant_id);
    assert!(notice.get("proof").is_some(), "signed");
    let received = demo.agent_receives(uris::TASK_HCP_GRANTS_REVOKED_0_1).await;
    assert_eq!(
        received, notice,
        "the agent receives the notice the engine queued"
    );
    let notice_id = vta_hcp::model::NoticeId::new(notice["payload"]["noticeId"].as_str().unwrap());
    assert!(matches!(
        demo.state()
            .hcp
            .stores
            .notice(&notice_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        vta_hcp::model::NoticeState::Pending { .. }
    ));

    demo.transcript
        .section("12. The agent's acknowledgement: revocation.notified (delivered)");
    demo.refill();
    let ack = demo
        .agent_task(
            AGENT_SEED,
            &format!("{}#response", uris::TASK_HCP_GRANTS_REVOKED_0_1),
            json!({}),
            notice["threadId"].as_str(),
        )
        .await;
    assert!(ack.is_null(), "an acknowledgement is not answered: {ack}");
    assert!(matches!(
        demo.state()
            .hcp
            .stores
            .notice(&notice_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        vta_hcp::model::NoticeState::Delivered { .. }
    ));
    let notified: Vec<IndexRow> = demo
        .index()
        .await
        .into_iter()
        .filter(|r| r.event.kind == HcpEventKind::RevocationNotified)
        .collect();
    assert_eq!(notified.len(), 1);
    assert_eq!(notified[0].event.outcome, EventOutcome::Delivered);

    // ---- refusals after the revoke -------------------------------------------------

    demo.transcript
        .section("13. The revoked grant's token: hcp:invalidToken (question 2)");
    demo.refill();
    let dead = demo
        .agent_task(
            AGENT_SEED,
            uris::TASK_HCP_ENTRIES_QUERY_0_1,
            query(&token, PURPOSE),
            None,
        )
        .await;
    assert_eq!(code(&dead), Some("hcp:invalidToken"), "{dead}");
    assert_eq!(dead.pointer("/payload/retryable"), Some(&json!(false)));
    let row = demo.denied(HcpEventKind::ContextRead).await;
    assert_eq!(row.event.refusal.as_deref(), Some("InvalidToken(Revoked)"));
    let again = demo.request_grant(thread).await;
    assert_eq!(code(&again), Some("permissionDenied"), "{again}");
    assert!(fixed_message(&again));

    demo.transcript
        .section("14. A decline, then the resubmission: permissionDenied, no grant");
    let declined_thread = "urn:uuid:7f6e0b1e-0000-4000-8000-00000000a902";
    assert!(is_next_step(&demo.request_grant(declined_thread).await));
    let request = demo.consent_request(declined_thread).await;
    let decided = demo.decide(&request, "deny").await;
    assert_eq!(decided["payload"]["status"], "denied", "{decided}");
    let refused = demo.request_grant(declined_thread).await;
    assert_eq!(code(&refused), Some("permissionDenied"), "{refused}");
    assert!(fixed_message(&refused));
    assert!(refused.pointer("/payload/accessToken").is_none());
    let row = demo.denied(HcpEventKind::GrantIssued).await;
    assert_eq!(row.event.refusal.as_deref(), Some("NotPermitted(Declined)"));
    assert_eq!(demo.grant_count().await, 1, "no grant from a decline");

    demo.transcript.section(
        "15. A hold not approved in time, then the resubmission: permissionDenied, no grant",
    );
    let lapsed_thread = "urn:uuid:7f6e0b1e-0000-4000-8000-00000000a903";
    assert!(is_next_step(&demo.request_grant(lapsed_thread).await));
    demo.consent_request(lapsed_thread).await;
    // The 300 seconds pass with no decision.
    let key = vta_hcp::model::HoldKey {
        thread_id: lapsed_thread.into(),
        issuer: vta_hcp::Vid::new(demo.agent.clone()),
    };
    let stores = &demo.state().hcp.stores;
    let mut hold = stores.hold(&key).await.unwrap().unwrap();
    hold.expires_at = chrono::Utc::now() - chrono::Duration::seconds(1);
    stores.put_hold(&hold).await.unwrap();
    demo.transcript
        .note("the hold's 300 seconds pass with no decision");
    let refused = demo.request_grant(lapsed_thread).await;
    assert_eq!(code(&refused), Some("permissionDenied"), "{refused}");
    assert!(fixed_message(&refused), "the same answer as a decline");
    assert!(refused.pointer("/payload/accessToken").is_none());
    let row = demo.denied(HcpEventKind::GrantIssued).await;
    assert_eq!(
        row.event.refusal.as_deref(),
        Some("NotPermitted(HoldExpired)")
    );
    assert_eq!(demo.grant_count().await, 1, "no grant from a lapsed hold");

    // ---- the person's view (A6) ----------------------------------------------------

    demo.transcript.section(
        "16. The disclosure summary (hcp/disclosures/summary 0.1): the notice delivered (question 59)",
    );
    demo.refill();
    let summary = demo
        .keyring_task(
            "authentication",
            uris::TASK_HCP_DISCLOSURES_SUMMARY_0_1,
            json!({}),
        )
        .await;
    assert!(code(&summary).is_none(), "{summary}");
    let clients = summary["payload"]["clients"].as_array().unwrap();
    assert_eq!(clients.len(), 1, "{summary}");
    assert_eq!(clients[0]["client"]["id"], demo.agent.as_str());
    assert_eq!(clients[0]["notification"], "delivered");
    assert_eq!(clients[0]["grants"][0]["grantId"], grant_id.as_str());
    assert_eq!(clients[0]["grants"][0]["status"], "revoked");
    assert_eq!(clients[0]["entries"], 1);

    demo.transcript
        .section("17. The audit log (hcp/audit/read 0.1): each HCP event, by reference");
    demo.refill();
    let log = demo
        .keyring_task("authentication", uris::TASK_HCP_AUDIT_READ_0_1, json!({}))
        .await;
    let types: Vec<&str> = log["payload"]["events"]
        .as_array()
        .unwrap_or_else(|| panic!("{log}"))
        .iter()
        .map(|e| e["eventType"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        [
            "grant.issued",
            "context.created",
            "context.read",
            "grant.revoked",
            "revocation.notified"
        ],
        "{log}"
    );
    assert!(!log.to_string().contains("Prefers a window seat"));

    demo.transcript.section(
        "18. The agent asks for the audit log and the summary: permissionDenied (question 37)",
    );
    demo.refill();
    for uri in [
        uris::TASK_HCP_AUDIT_READ_0_1,
        uris::TASK_HCP_DISCLOSURES_SUMMARY_0_1,
    ] {
        let refused = demo.agent_task(AGENT_SEED, uri, json!({}), None).await;
        assert_eq!(code(&refused), Some("permissionDenied"), "{uri}: {refused}");
    }

    // A6's acceptance: `audit/verify` still passes over a chain that now holds
    // the `hcp.*` rows and the `audit.read` rows the person's reads left
    // (VTI-AUD-005, VTI-AUD-006; #2897's test gap).
    let report = vta_service::operations::audit::verify_audit_chain(&demo.state().audit_ks)
        .await
        .expect("the chain is read");
    assert!(
        report.verified && report.chain_break.is_none(),
        "the audit chain verifies with the HCP rows in it: {report:?}"
    );
    assert!(report.entries_verified > 0, "{report:?}");

    demo.transcript.check();
    demo.shutdown().await;
}

/// The agent client's half of a hold, from `vta-sdk` (hcp-plan.md §3.4 H0, "held
/// replies in `vta-sdk`"): `VtaClient::hcp_grants_request` over TSP sends the
/// request with a `threadId`, reads the `trust-task-next-step` as a hold — never
/// as the result — waits its `hint.retryAfter`, and resubmits as a new document
/// on the same thread until the person's approval lets the grant through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sdk_follows_a_hold_to_the_grant() {
    use vta_sdk::client::{HoldPolicy, VtaClient};
    use vti_specs::hcp::grants::request::v0_3 as grants_request;

    const SDK_AGENT_SEED: u8 = 0xA3;
    let mut demo = Demo::start().await;
    let (agent, agent_key) = did_key(SDK_AGENT_SEED);
    demo.mock.register_mediator_account(&agent).await;
    let client = VtaClient::connect_tsp_on(
        &demo.hub,
        &agent,
        &agent_key,
        &demo.vta_did,
        demo.mock.mediator_did(),
        None,
    )
    .await
    .expect("the agent connects over TSP through vta-sdk");

    // The demo's operation budget moves only when told to; the SDK resubmits on
    // its own schedule, so keep it refilled while the hold is followed.
    let clock = demo.clock.clone();
    let refill = tokio::spawn(async move {
        loop {
            clock.advance(Duration::from_secs(3600));
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });

    let payload: grants_request::Payload =
        serde_json::from_value(grant_request()).expect("a grant request payload");
    let held = tokio::spawn(async move {
        let outcome = client
            .hcp_grants_request(&payload, &HoldPolicy::new(Duration::from_secs(120)))
            .await;
        (client, outcome)
    });

    // The hold raised a consent request for this agent; the person approves it.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let request = loop {
        assert!(
            tokio::time::Instant::now() < deadline,
            "no task-consent/request reached Keyring for the SDK agent"
        );
        let Some(raw) = demo.session.receive_next(2).await.expect("Keyring's inbox") else {
            continue;
        };
        let msg: Value = serde_json::from_str(&raw).unwrap();
        if msg["body"]["type"] == CONSENT_REQUEST && msg["body"]["payload"]["requester"] == agent {
            break msg["body"].clone();
        }
    };
    let thread = request["parentThreadId"]
        .as_str()
        .expect("the consent request names the held thread")
        .to_owned();
    let decided = demo.decide(&request, "approve").await;
    assert_eq!(decided["payload"]["status"], "granted", "{decided}");

    let (client, outcome) = tokio::time::timeout(Duration::from_secs(60), held)
        .await
        .expect("the SDK finishes following the hold")
        .expect("the SDK task");
    let granted = outcome.expect("the SDK followed the hold to the grant");
    let granted = serde_json::to_value(&granted).unwrap();
    assert!(
        granted["accessToken"]
            .as_str()
            .is_some_and(|t| !t.is_empty()),
        "a grant and its token"
    );
    assert_eq!(demo.grant_count().await, 1);
    // One hold, one thread: the provider kept the request on the thread the SDK
    // started, across the resubmissions.
    let threads: Vec<String> = demo
        .state()
        .hcp
        .stores
        .holds()
        .await
        .unwrap()
        .into_iter()
        .filter(|h| h.key.issuer.as_str() == agent)
        .map(|h| h.key.thread_id)
        .collect();
    assert_eq!(threads, vec![thread], "one hold, kept on the SDK's thread");

    refill.abort();
    client.shutdown().await;
    demo.shutdown().await;
}
