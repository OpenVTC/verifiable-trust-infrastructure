//! Replacing the keys of a level-2 community, end to end: the `vtc` program
//! with its VTA and a mediator, the added keys taken with `vtc keys refresh
//! --take-newest`, the old ones retired, and at every step a passkey sign-in
//! and a message to the community that it answers.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
use affinidi_did_resolver_cache_sdk::network_resolvers::HostPolicy;
use affinidi_messaging_test_mediator::{TestMediator, TestMediatorHandle};
use affinidi_tdk::common::TDKSharedState;
use affinidi_tdk::common::config::TDKConfig;
use affinidi_tdk::didcomm::Message;
use affinidi_tdk::messaging::ATM;
use affinidi_tdk::messaging::config::ATMConfig;
use affinidi_tdk::messaging::profiles::ATMProfile;
use affinidi_tdk::messaging::protocols::message_pickup::InboundFrame;
use affinidi_tdk::secrets_resolver::SecretsResolver;
use serde_json::{Value, json};
use tokio::process::{Child, Command};
use uuid::Uuid;
use vta_cli_common::sealed_producer::{SealedRecipient, emit_did_secrets_bundle};
use vta_sdk::client::VtaClient;
use vta_sdk::error::VtaError;
use vta_sdk::provision_client::EphemeralSetupKey;
use vta_sdk::trust_tasks::{
    TASK_VTA_DIDS_KEYS_ADD_1_4, TASK_VTA_DIDS_KEYS_RETIRE_1_5, TASK_VTA_DIDS_KEYS_REVOKE_1_5,
};
use vta_test_support::MockVta;
use vtc_client::VtcClient;

use crate::common::webauthn_harness::SoftEd25519Authenticator;

const CONTEXT: &str = "community";
const LOGIN_START: &str = "https://trusttasks.org/spec/auth/passkey/login/start/0.2";
const LOGIN_FINISH: &str = "https://trusttasks.org/spec/auth/passkey/login/finish/0.2";
const OPERATOR: [u8; 32] = [0x6A; 32];
const WAIT: Duration = Duration::from_secs(60);

/// A running `vtc`, stopped when dropped.
struct Running {
    child: Child,
}

impl Running {
    /// Stopped as an operator stops it, so that its store is closed.
    async fn stop(mut self) {
        let pid = self.child.id().expect("the VTC still runs").to_string();
        let sent = Command::new("kill").args(["-TERM", &pid]).status().await;
        assert!(sent.expect("kill").success());
        tokio::time::timeout(WAIT, self.child.wait())
            .await
            .expect("the VTC stops")
            .expect("its exit");
    }
}

struct Community {
    /// Serves as long as this lives.
    _vta: MockVta,
    admin: VtaClient,
    /// Who takes the keys out of the VTA. Not `admin`, who changes them: whoever
    /// took them retires one only with a passkey.
    courier: VtaClient,
    mediator: TestMediatorHandle,
    dir: tempfile::TempDir,
    port: u16,
    did: String,
    install_token: String,
    claim_code: String,
    passkey: SoftEd25519Authenticator,
}

impl Community {
    /// `vtc setup --from`, at key assurance level 2, on `http://localhost`.
    async fn set_up() -> Self {
        let vta = MockVta::start_with_transports().await;
        let admin = vta.signing_client(0x21, "admin", vec![]).await;
        let courier = vta.signing_client(0x22, "admin", vec![]).await;
        admin
            .create_context(vta_sdk::client::CreateContextRequest::new(
                CONTEXT,
                "Community",
            ))
            .await
            .expect("the context");
        let mediator = TestMediator::builder()
            .local_direct_delivery(true, false)
            .spawn()
            .await
            .expect("the community's mediator");
        let dir = tempfile::tempdir().unwrap();
        let key = EphemeralSetupKey::generate().unwrap();
        key.persist_to(&dir.path().join("setup-key.json")).unwrap();
        vta.authorize_setup_key(&key.did, Vec::new()).await;
        vta.register_mediator_account(&key.did).await;
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let path = |name: &str| dir.path().join(name).display().to_string();
        let setup = format!(
            "config_path = {config:?}\n\
             base_url = \"http://localhost:{port}\"\n\
             vta_did = {vta:?}\n\
             context = {CONTEXT:?}\n\
             setup_key_file = {key:?}\n\
             key_assurance_level = 2\n\
             [secrets]\n\
             backend = \"plaintext\"\n\
             [messaging]\n\
             mediator_did = {mediator:?}\n\
             transports = [\"tsp\", \"didcomm\"]\n",
            config = path("config.toml"),
            vta = vta.vta_did(),
            key = path("setup-key.json"),
            mediator = mediator.did(),
        );
        std::fs::write(dir.path().join("setup.toml"), setup).unwrap();
        let mut c = Self {
            _vta: vta,
            admin,
            courier,
            mediator,
            dir,
            port,
            did: String::new(),
            install_token: String::new(),
            claim_code: String::new(),
            passkey: SoftEd25519Authenticator::new(),
        };
        let said = c
            .vtc(&["setup", "--from", c.path("setup.toml").to_str().unwrap()])
            .await;
        let value = |name: &str| {
            said.lines()
                .find_map(|l| l.strip_prefix(name)?.strip_prefix('='))
                .unwrap_or_else(|| panic!("no {name} in {said}"))
                .to_string()
        };
        c.did = value("vtc_did");
        c.claim_code = value("claim_code");
        c.install_token = value("install_url")
            .split_once("token=")
            .unwrap()
            .1
            .to_string();
        assert_eq!(value("key_assurance_level"), "2");
        c.mediator.register_local_did(&c.did).await.unwrap();
        c.tell_mediator().await;
        c
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn origin(&self) -> String {
        format!("http://localhost:{}", self.port)
    }

    /// The program, on this community's configuration.
    fn command(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_vtc"));
        c.env("VTA_ALLOW_PRIVATE_ENDPOINTS", "1")
            .env("VTC_SERVER_HOST", "127.0.0.1")
            .env("VTC_SERVER_PORT", self.port.to_string())
            .env("NO_COLOR", "1")
            .current_dir(self.dir.path())
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .arg("--config")
            .arg(self.path("config.toml"));
        c
    }

    /// One command that must succeed: all it printed.
    async fn vtc(&self, args: &[&str]) -> String {
        let out = self.command().args(args).output().await.expect("vtc runs");
        let said = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "vtc {args:?}: {said}");
        said
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.path("vtc.log")).unwrap_or_default()
    }

    /// The service, answering and connected to its mediator.
    async fn start(&self) -> Running {
        let log = std::fs::File::create(self.path("vtc.log")).unwrap();
        let child = self
            .command()
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("vtc starts");
        let mut running = Running { child };
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            if let Some(status) = running.child.try_wait().unwrap() {
                panic!("vtc stopped ({status}):\n{}", self.log());
            }
            let url = format!("{}/.well-known/did.jsonl", self.origin());
            if let Ok(answer) = reqwest::get(&url).await
                && answer.status().is_success()
            {
                return running;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "vtc does not answer:\n{}",
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    fn served_log(&self) -> PathBuf {
        let found: Vec<PathBuf> = walk(self.dir.path())
            .into_iter()
            .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
            .filter(|p| p.parent().is_some_and(|d| d.ends_with("did")))
            .collect();
        assert_eq!(found.len(), 1, "{found:?}");
        found[0].clone()
    }

    fn document(&self) -> Value {
        let log = std::fs::read_to_string(self.served_log()).unwrap();
        let last: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
        last["state"].clone()
    }

    /// The mediator reads the document as it is now. It has no switch for
    /// `localhost`, so it is given the document.
    async fn tell_mediator(&self) {
        self.mediator
            .seed_did_document(
                self.did.clone(),
                serde_json::from_value(self.document()).expect("a DID document"),
            )
            .await;
    }

    /// The keys in use of `role`, in the order the document lists them.
    fn keys(&self, role: &str) -> Vec<String> {
        self.document()["keyRoles"][role]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| {
                let id = id.as_str().unwrap();
                id.strip_prefix('#')
                    .map_or(id.to_string(), |f| format!("{}#{f}", self.did))
            })
            .collect()
    }

    /// One change of the DID at the VTA: previewed, approved and applied, and
    /// its log given to the running community.
    async fn change(&self, task: &str, mut payload: Value) {
        let send = |p: Value| self.admin.dispatch_trust_task(task, p, 60);
        payload["dryRun"] = json!(true);
        let preview = send(payload.clone()).await.expect("the preview");
        payload.as_object_mut().unwrap().remove("dryRun");
        payload["previewId"] = preview["preview"]["previewId"].clone();
        let step = match send(payload.clone()).await {
            Err(VtaError::NextStep(step)) => step,
            other => panic!("{task} waits for an approval, not {other:?}"),
        };
        self.admin
            .approve_step_up(step.approve_request.as_ref().unwrap())
            .await
            .expect("the approval");
        let applied = send(payload).await.expect("the change");
        assert_eq!(applied["outcome"], "applied", "{applied}");

        // The community publishes its own log: the VTA hands over the new entry.
        let entry = applied["publication"]["artifacts"][0]["content"]
            .as_str()
            .unwrap_or_else(|| panic!("no entry to publish: {applied}"));
        let mut log = std::fs::read_to_string(self.served_log()).unwrap();
        if !log.ends_with('\n') {
            log.push('\n');
        }
        log.push_str(entry);
        let install = serde_json::from_value(json!({
            "path": ".well-known", "method": "webvh", "didData": log,
        }))
        .unwrap();
        // A community whose own key the change revoked signs its answer with it,
        // which the client refuses; what it serves then says the same.
        let answer = self.operator().await.install_did_log(&install).await;
        let served = std::fs::read_to_string(self.served_log()).unwrap();
        let last: Value = serde_json::from_str(served.lines().last().unwrap()).unwrap();
        assert_eq!(last["versionId"], applied["newVersionId"], "{answer:?}");
        self.tell_mediator().await;
    }

    /// An administrator with a key, as `cnm` has one; granted on the host.
    fn operator_key() -> (String, String) {
        let public = ed25519_dalek::SigningKey::from_bytes(&OPERATOR)
            .verifying_key()
            .to_bytes();
        let private = [&[0x80, 0x26][..], &OPERATOR[..]].concat();
        (
            affinidi_crypto::did_key::ed25519_pub_to_did_key(&public),
            multibase::encode(multibase::Base::Base58Btc, private),
        )
    }

    async fn operator(&self) -> VtcClient {
        let (did, private) = Self::operator_key();
        let key = vtc_client::HolderKey::from_did_key(&did, &private).unwrap();
        let resolver = vta_sdk::trust_task_proof::TrustTaskVmResolver::new(resolver().await);
        VtcClient::with_key(&format!("{}/v1", self.origin()), &self.did, key)
            .with_reply_resolver(resolver)
    }

    /// Start, claim with a passkey, and grant the operator while stopped.
    async fn open(&mut self) -> Running {
        let running = self.start().await;
        self.claim().await;
        running.stop().await;
        let (did, _) = Self::operator_key();
        self.vtc(&["acl", "add", "--did", &did, "--role", "admin"])
            .await;
        self.start().await
    }

    async fn add_key(&self, role: &str, key_type: &str) {
        self.change(
            TASK_VTA_DIDS_KEYS_ADD_1_4,
            json!({
                "did": self.did, "role": role, "keyType": key_type,
                "ext": { "org.openvtc.holder-break": { "acknowledge": true } },
            }),
        )
        .await;
    }

    async fn retire_key(&self, role: &str, key: &str) {
        self.change(
            TASK_VTA_DIDS_KEYS_RETIRE_1_5,
            json!({
                "did": self.did, "role": role, "verificationMethod": key,
                "acknowledgeHolderBreak": true,
            }),
        )
        .await;
    }

    async fn revoke_key(&self, role: &str, key: &str) {
        self.change(
            TASK_VTA_DIDS_KEYS_REVOKE_1_5,
            json!({
                "did": self.did, "role": role, "verificationMethod": key,
                "compromisedSince": "2026-12-01T00:00:00Z",
            }),
        )
        .await;
    }

    /// `vtc keys request`, the administrator's sealed answer, `vtc keys refresh`.
    async fn refresh(&self) -> String {
        let (request, bundle) = (self.path("request.json"), self.path("bundle.armor"));
        self.vtc(&["keys", "request", "--out", request.to_str().unwrap()])
            .await;
        let released = self
            .courier
            .fetch_context_secrets_sealed(CONTEXT, Some(&self.did))
            .await
            .expect("the VTA hands over the keys in use");
        let secrets = vta_sdk::did_secrets::DidSecretsBundle {
            did: released.did().to_string(),
            secrets: released
                .keys()
                .map(|k| vta_sdk::did_secrets::SecretEntry {
                    key_id: k.key_id().to_string(),
                    key_type: k.sdk_key_type().unwrap(),
                    private_key_multibase: k.private_key_multibase().to_string(),
                })
                .collect(),
        };
        let recipient = SealedRecipient::from_file(&request).unwrap();
        emit_did_secrets_bundle(secrets, &recipient, CONTEXT, Some(&bundle))
            .await
            .unwrap();
        let armored = std::fs::read_to_string(&bundle).unwrap();
        let sealed = vta_sdk::sealed_transfer::armor::decode(&armored).unwrap();
        let digest = vta_sdk::sealed_transfer::bundle_digest(&sealed[0]);
        self.vtc(&[
            "keys",
            "refresh",
            "--bundle",
            bundle.to_str().unwrap(),
            "--digest",
            &digest,
            "--take-newest",
        ])
        .await
    }

    /// `task` names what the call is, as the console does.
    async fn post(&self, path: &str, task: &str, body: &Value) -> Value {
        let answer = reqwest::Client::new()
            .post(format!("{}{path}", self.origin()))
            .header("origin", self.origin())
            .header("trust-task", task)
            .json(body)
            .send()
            .await
            .expect("the VTC answers");
        let status = answer.status();
        let body = answer.text().await.expect("the answer");
        assert!(status.is_success(), "{path}: {status} {body}");
        serde_json::from_str(&body).unwrap_or(Value::Null)
    }

    async fn task(&self, task: &str, payload: Value) -> Value {
        let task = format!("https://trusttasks.org/spec/{task}");
        let document = json!({
            "id": format!("urn:uuid:{}", Uuid::new_v4()),
            "type": task,
            "issuedAt": vtc_service::clock::secs(std::time::SystemTime::now()),
            "recipient": self.did,
            "issuer": "did:key:z6MkAnonymousInstallCaller",
            "payload": payload,
        });
        self.post("/v1/trust-tasks", &task, &document).await["payload"].clone()
    }

    /// The first administrator claims the community with a passkey.
    async fn claim(&mut self) {
        let start = self
            .task(
                "vtc/install/claim/passkey/start/0.1",
                json!({ "installToken": self.install_token, "claimSecret": self.claim_code }),
            )
            .await;
        let origin = self.origin();
        let options = serde_json::from_value(start["options"].clone()).unwrap();
        let (credential, _) = self.passkey.register(&options, &origin);
        let assertion = self.passkey.install_assertion(&start, &credential, &origin);
        let finish = self
            .task(
                "vtc/install/claim/passkey/finish/0.1",
                json!({
                    "installToken": self.install_token,
                    "registrationId": start["registrationId"],
                    "webauthnResponse": credential,
                    "webauthnAssertion": assertion,
                }),
            )
            .await;
        self.task(
            "vtc/admin/bootstrap/0.1",
            json!({ "setupSessionToken": finish["setupSessionToken"] }),
        )
        .await;
    }

    async fn sign_in_with_passkey(&mut self) {
        let start = self
            .post("/v1/auth/passkey-login/start", LOGIN_START, &json!({}))
            .await;
        let options =
            serde_json::from_value(json!({ "publicKey": start["options"].clone() })).unwrap();
        let credential = self.passkey.authenticate(&options, &self.origin());
        let session = self
            .post(
                "/v1/auth/passkey-login/finish",
                LOGIN_FINISH,
                &json!({ "auth_id": start["authId"], "credential": credential }),
            )
            .await;
        assert_eq!(session["purpose"], "login", "{session}");
    }

    /// A new peer that resolves the community's document now sends it a signed
    /// request, sealed to the key the document lists first, and reads the
    /// answer: over DIDComm, then over TSP. The key the first was sealed to.
    async fn ask_over_messaging(&self) -> String {
        self.ask(true, None).await.unwrap()
    }

    /// As [`Self::ask_over_messaging`], over DIDComm alone: a receiver of TSP
    /// checks a signature against the first Ed25519 key the document lists, so
    /// the community reaches nobody over TSP while a key it no longer signs
    /// with is listed before its own.
    async fn ask_over_didcomm(&self) -> String {
        self.ask(false, None).await.unwrap()
    }

    /// Whether the community answers a DIDComm request from a peer that still
    /// holds `document`, and so seals to the key listed first in that.
    async fn answers_a_peer_that_holds(&self, document: &Value) -> bool {
        self.ask(false, Some(document)).await.is_some()
    }

    async fn ask(&self, over_tsp: bool, held: Option<&Value>) -> Option<String> {
        let peer = self
            .mediator
            .add_user(format!("peer-{}", Uuid::new_v4()))
            .await
            .unwrap();
        let mut peer_resolver = resolver().await;
        if let Some(document) = held {
            let document = serde_json::from_value(document.clone()).unwrap();
            peer_resolver.add_did_document(&self.did, document).await;
        }
        let config = TDKConfig::builder()
            .with_did_resolver(peer_resolver)
            .build()
            .unwrap();
        let tdk = TDKSharedState::new(config).await.unwrap();
        tdk.secrets_resolver().insert_vec(&peer.secrets).await;
        let atm = ATM::new(
            ATMConfig::builder().build().unwrap(),
            std::sync::Arc::new(tdk),
        )
        .await
        .unwrap();
        let mediator = self.mediator.did().to_string();
        let profile = ATMProfile::new(&atm, None, peer.did.clone(), Some(mediator.clone()))
            .await
            .unwrap();
        let profile = atm.profile_add(&profile, false).await.unwrap();
        atm.profile_enable_websocket(&profile).await.unwrap();

        let request = || async {
            let mut document: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(json!({
                "id": format!("urn:uuid:{}", Uuid::new_v4()),
                "type": "https://trusttasks.org/spec/trust-task-discovery/0.4",
                "issuer": peer.did,
                "recipient": self.did,
                "issuedAt": vtc_service::clock::secs(std::time::SystemTime::now()),
                "payload": {},
            }))
            .unwrap();
            let signer = vta_sdk::trust_task_sign::HolderKey::new(
                peer.secrets[0].id.clone(),
                peer.secrets[0].get_private_keymultibase().unwrap(),
            )
            .unwrap();
            vta_sdk::trust_task_sign::sign_in_place_with(&mut document, &signer)
                .await
                .unwrap();
            serde_json::to_value(&document).unwrap()
        };
        let id = Uuid::new_v4().to_string();
        let message = Message::build(
            id.clone(),
            vti_common::capability_client::TRUST_TASK_ENVELOPE_TYPE.to_string(),
            request().await,
        )
        .from(peer.did.clone())
        .to(self.did.clone())
        .finalize();
        let sealed = vti_common::didcomm_pack::pack_authcrypt(&atm, &message, &self.did, &peer.did)
            .await
            .expect("the message is sealed");
        let envelope: Value = serde_json::from_str(&sealed).unwrap();
        let to = envelope["recipients"][0]["header"]["kid"]
            .as_str()
            .unwrap()
            .to_string();
        atm.forward_and_send_message(
            &profile,
            false,
            &sealed,
            Some(&id),
            &mediator,
            &self.did,
            None,
            None,
            false,
        )
        .await
        .expect("the mediator takes the message");

        let wait = held.map_or(WAIT, |_| Duration::from_secs(10));
        let deadline = tokio::time::Instant::now() + wait;
        let mut failures = Vec::new();
        let answer = loop {
            if held.is_some() && tokio::time::Instant::now() >= deadline {
                atm.graceful_shutdown().await;
                return None;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no answer to a message sealed to {to} ({failures:?}):\n{}",
                self.log()
            );
            let next = atm
                .message_pickup()
                .live_stream_next(&profile, Some(Duration::from_millis(300)), true)
                .await;
            match next {
                Ok(Some((m, _))) if m.thid.as_deref() == Some(&id) => break m,
                Ok(_) => {}
                Err(e) => {
                    failures.push(e.to_string());
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
            }
        };
        let answered = "https://trusttasks.org/spec/trust-task-discovery/0.4#response";
        assert_eq!(answer.body["type"], answered, "{}", answer.body);
        if !over_tsp {
            atm.graceful_shutdown().await;
            return Some(to);
        }

        let document = request().await;
        let bytes = vta_sdk::tsp_binding::wrap_envelope(&serde_json::to_vec(&document).unwrap());
        let route = [mediator, self.did.clone()];
        atm.tsp()
            .form_relationship(&profile, &self.did)
            .await
            .expect("a TSP relationship");
        atm.tsp()
            .send_routed(&profile, &route, &bytes)
            .await
            .expect("the mediator takes the TSP message");
        let deadline = tokio::time::Instant::now() + WAIT;
        let mut failures = Vec::new();
        let answer: Value = loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "no answer over TSP ({failures:?}):\n{}",
                self.log()
            );
            let next = atm
                .message_pickup()
                .live_stream_next_frame(&profile, Some(Duration::from_millis(300)), true)
                .await;
            let raw = match next {
                Ok(Some(InboundFrame::Tsp(raw))) => raw,
                Ok(_) => continue,
                Err(e) => {
                    failures.push(e.to_string());
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    continue;
                }
            };
            // The answer to the relationship comes this way too.
            match atm.tsp().unpack(&profile, &raw).await {
                Ok((payload, sender)) => {
                    assert_eq!(sender, self.did);
                    let inner = match vta_sdk::tsp_binding::open_envelope(&payload) {
                        Ok(inner) => inner,
                        Err(e) => {
                            failures.push(e.to_string());
                            continue;
                        }
                    };
                    let answer: Value = serde_json::from_slice(&inner).unwrap();
                    if answer["threadId"] == document["id"] {
                        break answer;
                    }
                }
                Err(e) => failures.push(e.to_string()),
            }
        };
        assert_eq!(answer["type"], answered, "{answer}");
        atm.graceful_shutdown().await;
        Some(to)
    }
}

/// A resolver with an empty cache, which may read a document from `localhost`.
async fn resolver() -> DIDCacheClient {
    DIDCacheClient::new(
        DIDCacheConfigBuilder::default()
            .with_host_policy(HostPolicy::AllowPrivate)
            .with_max_did_size_in_bytes(vta_sdk::resolver::MAX_RESOLVABLE_DID_BYTES)
            .build(),
    )
    .await
    .unwrap()
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(walk(&path));
        } else {
            found.push(path);
        }
    }
    found
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_level_2_community_replaces_its_keys() {
    let mut c = Community::set_up().await;
    let running = c.open().await;
    c.sign_in_with_passkey().await;
    let old_signing = c.keys("operational")[0].clone();
    let old_messaging = c.keys("messaging")[0].clone();
    assert_eq!(c.ask_over_messaging().await, old_messaging);

    // Added, and not taken yet: the community goes on with its keys.
    c.add_key("operational", "ed25519").await;
    c.add_key("messaging", "x25519").await;
    let new_signing = c.keys("operational")[1].clone();
    let new_messaging = c.keys("messaging")[1].clone();
    c.sign_in_with_passkey().await;
    assert_eq!(c.ask_over_messaging().await, old_messaging);

    // Taken: it signs with the new key and still reads what is sealed to the
    // old one, which the document lists first.
    running.stop().await;
    let said = c.refresh().await;
    assert!(said.contains(&new_signing), "{said}");
    assert!(said.contains(&new_messaging), "{said}");
    let running = c.start().await;
    c.sign_in_with_passkey().await;
    assert_eq!(c.ask_over_didcomm().await, old_messaging);
    let status = c.vtc(&["status"]).await;
    assert!(status.contains("role-keys retire"), "{status}");

    let overlap = c.document();
    assert!(c.answers_a_peer_that_holds(&overlap).await);

    // Retired while it runs: what is sealed to the old key is read no more.
    c.retire_key("operational", &old_signing).await;
    c.retire_key("messaging", &old_messaging).await;
    assert_eq!(c.keys("messaging"), std::slice::from_ref(&new_messaging));
    let deadline = tokio::time::Instant::now() + WAIT;
    while !c
        .log()
        .contains("no longer uses the replaced messaging key")
    {
        assert!(tokio::time::Instant::now() < deadline, "{}", c.log());
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(!c.answers_a_peer_that_holds(&overlap).await);
    c.sign_in_with_passkey().await;
    assert_eq!(c.ask_over_messaging().await, new_messaging);

    // And after a start on the document without the old keys.
    running.stop().await;
    let running = c.start().await;
    c.sign_in_with_passkey().await;
    assert_eq!(c.ask_over_messaging().await, new_messaging);
    assert!(!c.log().contains("vtc keys refresh"), "{}", c.log());
    let status = c.vtc(&["status"]).await;
    assert!(!status.contains("role-keys retire"), "{status}");
    running.stop().await;
}

/// A community whose keys were revoked before it took the new ones starts, says
/// what to do, and lets its administrator sign in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_community_without_a_listed_key_starts_and_says_so() {
    let mut c = Community::set_up().await;
    let running = c.open().await;
    let old_signing = c.keys("operational")[0].clone();
    let old_messaging = c.keys("messaging")[0].clone();
    c.add_key("operational", "ed25519").await;
    c.add_key("messaging", "x25519").await;
    c.revoke_key("operational", &old_signing).await;
    c.revoke_key("messaging", &old_messaging).await;
    running.stop().await;

    let running = c.start().await;
    c.sign_in_with_passkey().await;
    let log = c.log();
    assert!(log.contains(&old_signing), "{log}");
    assert!(log.contains("vtc keys refresh"), "{log}");
    let status = c.vtc(&["status"]).await;
    assert!(status.contains("vtc keys refresh"), "{status}");
    running.stop().await;

    c.refresh().await;
    let running = c.start().await;
    c.sign_in_with_passkey().await;
    assert!(!c.log().contains("vtc keys refresh"), "{}", c.log());
    assert_eq!(c.ask_over_messaging().await, c.keys("messaging")[0]);
    running.stop().await;
}
