//! `vta/dids/update/1.1` and `1.2` end to end through the handler, over an
//! identity `vta/dids/create/1.3` created (key-roles plan, step 8b;
//! `vta/dids/update/1.2`, *Conformance*; CONVENTIONS §5.3, §6, §7, §12).

use affinidi_data_integrity::crypto_suites::CryptoSuite;
use affinidi_data_integrity::{DataIntegrityProof, prepare_sign_input};
use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
use ed25519_dalek::{Signer, SigningKey};
use multibase::Base;
use serde_json::{Value, json};
use trust_tasks_rs::Proof;
use vta_key_roles::plan::{ApplyRequest, request_digest};

use super::*;
use crate::acl::Role;
use crate::operations::did_webvh::key_role_append::{IdentityHead, read_head};
use crate::operations::dids::plans::PlanStore;

const CREATE: &str = "https://trusttasks.org/spec/vta/dids/create/1.3";
const UPDATE: &str = "https://trusttasks.org/spec/vta/dids/update/1.2";
const UPDATE_1_1: &str = "https://trusttasks.org/spec/vta/dids/update/1.1";
const LIST: &str = "https://trusttasks.org/spec/vta/dids/keys/list/1.1";
const CONTEXT: &str = "vtc-example";
const APPROVE_RESPONSE: &str = "https://trusttasks.org/spec/auth/step-up/approve-response/0.7";

fn did_key(sk: &SigningKey) -> (String, String) {
    let mut mc = vec![0xed, 0x01];
    mc.extend_from_slice(sk.verifying_key().as_bytes());
    let mb = multibase::encode(Base::Base58Btc, mc);
    (format!("did:key:{mb}"), mb)
}

fn auth_as(did: &str, role: Role, contexts: &[&str]) -> AuthClaims {
    AuthClaims {
        did: did.to_string(),
        role,
        allowed_contexts: contexts.iter().map(|c| c.to_string()).collect(),
        session_id: "internal:test".into(),
        access_expires_at: 0,
        issued_at: 0,
        amr: vec!["internal".into()],
        acr: String::new(),
    }
}

fn doc_with(caller: &str, type_uri: &str, payload: Value) -> TrustTask<Value> {
    serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "issuer": caller,
        "recipient": "did:web:vta.example",
        "payload": payload,
    }))
    .unwrap()
}

fn body(out: &TrustTaskOutcome) -> Value {
    serde_json::from_slice(&out.body).unwrap()
}

fn code(b: &Value) -> String {
    b.pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

/// A did-signed approve-response by `sk`, for a step-up with no session.
fn answer_doc(sk: &SigningKey, payload: Value) -> TrustTask<Value> {
    let (issuer, mb) = did_key(sk);
    let mut doc = doc_with(&issuer, APPROVE_RESPONSE, payload);
    let mut di = DataIntegrityProof::new(
        CryptoSuite::EddsaJcs2022,
        format!("{issuer}#{mb}"),
        "assertionMethod".to_string(),
        None,
        Some("2026-05-31T00:00:00Z".to_string()),
        None,
    );
    let input = prepare_sign_input(&doc, &di, CryptoSuite::EddsaJcs2022).unwrap();
    di.proof_value = Some(multibase::encode(
        Base::Base58Btc,
        sk.sign(&input).to_bytes(),
    ));
    doc.proof = Some(
        serde_json::from_value::<Proof>(serde_json::to_value(&di).unwrap())
            .unwrap()
            .into(),
    );
    doc
}

struct H {
    state: AppState,
    _dir: tempfile::TempDir,
    sk: SigningKey,
    admin: String,
    host: Option<std::sync::Arc<vta_test_support::StubWebvhHost>>,
}

/// The id the stub hosting service is registered under in [`H::hosted`].
const HOST_ID: &str = "stub-host";

impl H {
    async fn new() -> Self {
        let (mut state, dir) = crate::test_support::build_signing_test_app_state().await;
        state.did_resolver = Some(
            DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .unwrap(),
        );
        for (id, name) in [(CONTEXT, "VTC"), ("other", "Other")] {
            crate::contexts::create_context(&state.contexts_ks, id, name)
                .await
                .unwrap();
        }
        let sk = SigningKey::from_bytes(&[0x62; 32]);
        let admin = did_key(&sk).0;
        Self {
            state,
            _dir: dir,
            sk,
            admin,
            host: None,
        }
    }

    /// As [`H::new`], with the stub DID hosting service registered as
    /// [`HOST_ID`] and its DID resolvable, so identities are published there.
    async fn hosted() -> Self {
        let mut h = Self::new().await;
        let host = vta_test_support::StubWebvhHost::start().await;
        let doc: affinidi_tdk::did_common::Document = serde_json::from_value(
            vta_test_support::StubWebvhHost::server_did_document(host.base_url()),
        )
        .unwrap();
        h.state
            .did_resolver
            .as_mut()
            .unwrap()
            .add_did_document(vta_test_support::STUB_WEBVH_SERVER_DID, doc)
            .await;
        crate::test_support::seed_webvh_server(
            &h.state.webvh_ks,
            HOST_ID,
            vta_test_support::STUB_WEBVH_SERVER_DID,
        )
        .await;
        h.host = Some(std::sync::Arc::new(host));
        h
    }

    fn host(&self) -> &vta_test_support::StubWebvhHost {
        self.host.as_ref().unwrap()
    }

    fn admin(&self) -> AuthClaims {
        auth_as(&self.admin, Role::Admin, &[CONTEXT])
    }

    async fn approve(&self, held: &Value) {
        let hint = held["payload"]["expects"][0]["hint"].clone();
        assert!(hint["challenge"].is_string(), "not a step-up hold: {held}");
        let out = super::super::step_up::handle_approve_response(
            &self.state,
            &self.admin(),
            answer_doc(
                &self.sk,
                json!({
                    "subject": self.admin,
                    "challenge": hint["challenge"],
                    "decision": "approved",
                }),
            ),
        )
        .await;
        assert_eq!(body(&out)["payload"]["status"], "recorded");
    }

    /// A level-2 key-role identity, created by `vta/dids/create/1.3` —
    /// self-published, or on the stub hosting service when the fixture has
    /// one. Returns its DID and the version it is at.
    async fn create(&self) -> (String, String) {
        let method_parameters = if self.host.is_some() {
            json!({ "serverId": HOST_ID })
        } else {
            json!({ "url": "https://vtc.example/" })
        };
        let call = |payload: Value| async {
            body(
                &super::super::dids_create::handle_create(
                    &self.state,
                    &self.admin(),
                    doc_with(&self.admin, CREATE, payload),
                )
                .await,
            )
        };
        let payload = json!({
            "contextId": CONTEXT,
            "method": "webvh",
            "template": "vtc-key-roles",
            "templateVars": { "URL": "https://vtc.example" },
            "assuranceLevel": 2,
            "methodParameters": method_parameters,
        });
        let mut dry = payload.clone();
        dry["dryRun"] = json!(true);
        let b = call(dry).await;
        let mut apply = payload;
        apply["previewId"] = b["payload"]["preview"]["previewId"].clone();
        let held = call(apply.clone()).await;
        self.approve(&held).await;
        let b = call(apply).await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        (
            b["payload"]["did"].as_str().unwrap().to_string(),
            b["payload"]["newVersionId"].as_str().unwrap().to_string(),
        )
    }

    async fn call_as(&self, auth: &AuthClaims, type_uri: &str, payload: Value) -> Value {
        body(&handle_update(&self.state, auth, doc_with(&auth.did, type_uri, payload)).await)
    }

    async fn call(&self, payload: Value) -> Value {
        self.call_as(&self.admin(), UPDATE, payload).await
    }

    /// The identity's document as it stands: its log's head.
    async fn document(&self, did: &str) -> Value {
        self.head(did).await.document
    }

    async fn head(&self, did: &str) -> IdentityHead {
        read_head(&self.state.webvh_ks, did).await.unwrap().unwrap()
    }

    /// A request adding service `n` to the identity's document as it stands.
    async fn change(&self, did: &str, n: u32) -> Value {
        json!({ "did": did, "document": with_service(self.document(did).await, did, n) })
    }

    /// Preview `payload` and approve its step-up; the apply request.
    async fn approved(&self, payload: Value) -> Value {
        let b = self.call(payload.clone()).await;
        let mut apply = payload;
        apply["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
        assert!(apply["previewId"].is_string(), "{b}");
        let held = self.call(apply.clone()).await;
        self.approve(&held).await;
        apply
    }

    fn plans(&self) -> PlanStore<'_> {
        PlanStore::new(&self.state.dids_plans_ks)
    }

    /// Preview, hold, approve and apply `payload`; the applied response.
    async fn update(&self, type_uri: &str, payload: Value) -> Value {
        let b = self.call_as(&self.admin(), type_uri, payload.clone()).await;
        // No previewId: held with the preview as the hint, nothing applied.
        assert_eq!(
            b["payload"]["expects"][0]["hint"]["outcome"], "preview",
            "{b}"
        );
        let mut apply = payload;
        apply["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
        let held = self.call_as(&self.admin(), type_uri, apply.clone()).await;
        self.approve(&held).await;
        let b = self.call_as(&self.admin(), type_uri, apply).await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        b["payload"].clone()
    }

    async fn keys(&self, did: &str) -> Value {
        let out = super::super::dids_keys::handle_keys_list(
            &self.state,
            &self.admin(),
            doc_with(
                &self.admin,
                LIST,
                json!({ "did": did, "roles": ["update"] }),
            ),
        )
        .await;
        body(&out)["payload"].clone()
    }

    async fn audit_text(&self) -> String {
        self.state
            .audit_ks
            .prefix_iter_raw("")
            .await
            .unwrap()
            .iter()
            .map(|(_, raw)| String::from_utf8_lossy(raw).into_owned())
            .collect()
    }
}

fn with_service(mut doc: Value, did: &str, n: u32) -> Value {
    let services = doc
        .as_object_mut()
        .unwrap()
        .entry("service")
        .or_insert_with(|| json!([]));
    services.as_array_mut().unwrap().push(json!({
        "id": format!("{did}#extra-{n}"),
        "type": "LinkedDomains",
        "serviceEndpoint": format!("https://vtc.example/{n}"),
    }));
    doc
}

/// The update keys `keys/list` reports, by state.
fn update_keys(listing: &Value, state: &str) -> Vec<Value> {
    listing["roles"][0]["keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k["state"] == state)
        .cloned()
        .collect()
}

#[tokio::test]
async fn an_update_reveals_the_committed_key_and_commits_a_fresh_one_vti_key_116() {
    let h = H::new().await;
    let (did, created_at) = h.create().await;
    let before = h.keys(&did).await;
    let committed_before = update_keys(&before, "committed");
    assert_eq!(committed_before.len(), 1, "{before:#}");

    let doc = with_service(h.document(&did).await, &did, 1);
    let payload = json!({ "did": did, "document": doc, "expectedVersionId": created_at });

    // The dry run: the change, the reveal and the commitment, nothing signed.
    let mut dry = payload.clone();
    dry["dryRun"] = json!(true);
    let b = h.call(dry).await;
    let preview = &b["payload"]["preview"];
    assert_eq!(preview["updateKeyRotates"], true, "{b}");
    assert_eq!(preview["baseVersionId"], created_at.as_str());
    assert_eq!(preview["changes"][0]["op"], "rotateUpdateKey");
    assert_eq!(preview["changes"][1]["op"], "commitUpdateKey");
    assert!(preview["changes"][1]["commitment"].as_str().is_some());
    assert!(
        preview["warnings"]
            .as_array()
            .unwrap()
            .contains(&json!("selfPublish"))
    );

    let applied = h.update(UPDATE, payload).await;
    let new_version = applied["newVersionId"].as_str().unwrap().to_string();
    assert!(new_version.starts_with("2-"), "{applied}");
    // Self-published: the appended entry is returned to publish.
    assert_eq!(applied["publication"]["selfPublish"], true);
    let entry: Value = serde_json::from_str(
        applied["publication"]["artifacts"][0]["content"]
            .as_str()
            .unwrap()
            .trim_end(),
    )
    .unwrap();
    assert_eq!(entry["versionId"], new_version.as_str());
    // Signed by the key the creation committed: an eddsa-jcs-2022 proof.
    assert_eq!(entry["proof"][0]["cryptosuite"], "eddsa-jcs-2022");

    // keys/list at the new version: a fresh commitment, the old one revealed.
    let after = h.keys(&did).await;
    assert_eq!(after["versionId"], new_version.as_str(), "{after:#}");
    let committed_after = update_keys(&after, "committed");
    assert_eq!(committed_after.len(), 1, "{after:#}");
    assert_ne!(
        committed_after[0]["commitment"],
        committed_before[0]["commitment"]
    );

    // The successor was recorded (KeyPurpose::DidUpdate, its role binding):
    // it signs the next entry, and the update after that works too.
    let doc = with_service(h.document(&did).await, &did, 2);
    let applied = h
        .update(
            UPDATE,
            json!({ "did": did, "document": doc, "expectedVersionId": new_version }),
        )
        .await;
    assert!(
        applied["newVersionId"].as_str().unwrap().starts_with("3-"),
        "{applied}"
    );

    // Audited: the preview and the change (CONVENTIONS §12), and the signature
    // through the chokepoint, naming the history entry (VTI-VTA-006).
    let text = h.audit_text().await;
    assert!(text.contains("did.keys.preview"));
    assert!(text.contains("did.update"));
    assert!(text.contains("historyEntry did="));
}

#[tokio::test]
async fn version_1_1_is_served_alike() {
    let h = H::new().await;
    let (did, at) = h.create().await;
    let mut payload = h.change(&did, 1).await;
    payload["expectedVersionId"] = json!(at);
    let applied = h.update(UPDATE_1_1, payload).await;
    assert!(applied["newVersionId"].as_str().unwrap().starts_with("2-"));
}

#[tokio::test]
async fn a_change_to_a_key_member_is_refused_key_members_managed() {
    let h = H::new().await;
    let (did, _) = h.create().await;
    let mut doc = h.document(&did).await;
    doc["verificationMethod"].as_array_mut().unwrap().pop();
    let b = h.call(json!({ "did": did, "document": doc })).await;
    assert_eq!(code(&b), "vta/dids/update:keyMembersManaged", "{b}");
    assert!(
        h.audit_text()
            .await
            .contains("code=vta/dids/update:keyMembersManaged")
    );
}

#[tokio::test]
async fn a_stale_expected_version_is_a_version_conflict() {
    let h = H::new().await;
    let (did, _) = h.create().await;
    let mut payload = h.change(&did, 1).await;
    payload["expectedVersionId"] = json!("1-QmNotTheHead");
    let b = h.call(payload).await;
    assert_eq!(code(&b), "vta/dids:versionConflict", "{b}");
}

#[tokio::test]
async fn witnesses_are_not_yet_supported_method_parameter_unsupported() {
    let h = H::new().await;
    let (did, _) = h.create().await;
    let b = h
        .call(json!({
            "did": did,
            "methodParameters": {
                "witnesses": { "threshold": 1, "witnesses": [{ "id": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK" }] }
            },
        }))
        .await;
    assert_eq!(code(&b), "vta/dids:methodParameterUnsupported", "{b}");
}

/// `watchers` and `ttlSeconds` change what resolvers do with the identity, and
/// `IdentityChangePreview` has no member to show either: an approver would
/// approve a change it cannot see, so both are refused until the preview can
/// carry them (VTI-KEY-180). Refused before anything is previewed or stored,
/// alone or beside a document change, and a `ttlSeconds` beyond `u32` is
/// refused alike, never saturated.
#[tokio::test]
async fn watchers_and_ttl_are_refused_until_a_preview_can_show_them_vti_key_180() {
    let h = H::new().await;
    let (did, at) = h.create().await;
    let doc = with_service(h.document(&did).await, &did, 1);
    for params in [
        json!({ "watchers": ["https://watcher.example/"] }),
        json!({ "watchers": [] }),
        json!({ "ttlSeconds": 120 }),
        json!({ "ttlSeconds": 4_294_967_296_u64 }),
    ] {
        for payload in [
            json!({ "did": did, "methodParameters": params }),
            json!({ "did": did, "document": doc, "methodParameters": params }),
            json!({ "did": did, "document": doc, "methodParameters": params, "dryRun": true }),
        ] {
            let b = h.call(payload.clone()).await;
            assert_eq!(
                code(&b),
                "vta/dids:methodParameterUnsupported",
                "{payload}: {b}"
            );
        }
    }
    assert_eq!(h.head(&did).await.version_id, at, "nothing was appended");
    assert!(
        h.state
            .dids_plans_ks
            .prefix_iter_raw("plan:")
            .await
            .unwrap()
            .is_empty(),
        "nothing was previewed"
    );
}

#[tokio::test]
async fn a_change_of_nothing_is_malformed() {
    let h = H::new().await;
    let (did, _) = h.create().await;
    let doc = h.document(&did).await;
    let b = h.call(json!({ "did": did, "document": doc })).await;
    assert_eq!(code(&b), "malformedRequest", "{b}");
}

#[tokio::test]
async fn an_unreachable_identity_is_not_found_and_a_reader_is_denied_conventions_7() {
    let h = H::new().await;
    let (did, _) = h.create().await;
    let payload = h.change(&did, 1).await;
    let outsider = auth_as("did:key:z6MkOutsider", Role::Admin, &["other"]);
    let b = h.call_as(&outsider, UPDATE, payload.clone()).await;
    assert_eq!(code(&b), "vta/dids:notFound", "{b}");
    let nowhere = "did:webvh:QmNothing:nowhere.example";
    let unknown = h
        .call(json!({ "did": nowhere, "document": { "id": nowhere } }))
        .await;
    assert_eq!(code(&unknown), "vta/dids:notFound", "{unknown}");
    let reader = auth_as("did:key:z6MkReader", Role::Reader, &[CONTEXT]);
    let b = h.call_as(&reader, UPDATE, payload).await;
    assert_eq!(code(&b), "permissionDenied", "{b}");
    assert!(h.audit_text().await.contains("code=vta/dids:notFound"));
}

/// A second administrator of the same context, over the same state.
fn other_admin(h: &H) -> H {
    let other_sk = SigningKey::from_bytes(&[0x63; 32]);
    H {
        state: h.state.clone(),
        _dir: tempfile::tempdir().unwrap(),
        admin: did_key(&other_sk).0,
        sk: other_sk,
        host: None,
    }
}

#[tokio::test]
async fn a_preview_of_an_identity_that_moved_is_stale() {
    let h = H::new().await;
    let (did, at) = h.create().await;
    // Previewed and approved, then the identity moves (another caller's
    // change), then the first is applied.
    let apply = h.approved(h.change(&did, 1).await).await;

    let other = other_admin(&h);
    let mut theirs = other.change(&did, 2).await;
    theirs["expectedVersionId"] = json!(at);
    other.update(UPDATE, theirs).await;

    let b = h.call(apply).await;
    assert_eq!(code(&b), "vta/dids:previewStale", "{b}");
}

#[tokio::test]
async fn an_interrupted_apply_is_resumed_and_blocks_every_other_change_r2_1() {
    let h = H::new().await;
    let (did, at) = h.create().await;
    let apply = h.approved(h.change(&did, 1).await).await;
    let preview_id = apply["previewId"].as_str().unwrap().to_string();

    // A claim whose apply died before it got anywhere, older than the lease.
    let digest = request_digest(UPDATE, &apply).unwrap();
    let then = affinidi_time::unix_seconds(crate::clock::now()) - 600;
    h.plans()
        .claim(
            &preview_id,
            &ApplyRequest {
                type_uri: UPDATE,
                caller: &h.admin,
                request_digest: &digest,
                current_version_id: Some(&at),
            },
            then,
        )
        .await
        .unwrap();

    // While it is claimed, nothing else changes the identity — not even a
    // preview — since it may already have revealed the key (CONVENTIONS §6.4).
    let other = h.call(h.change(&did, 2).await).await;
    assert_eq!(other["payload"]["details"]["reason"], "conflict", "{other}");

    // The same request resumes it.
    let b = h.call(apply.clone()).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
    // Spent: sending it again appends nothing.
    let again = h.call(apply).await;
    assert_eq!(code(&again), "vta/dids:previewStale", "{again}");
    // And the identity is free again.
    let mut dry = h.change(&did, 2).await;
    dry["dryRun"] = json!(true);
    let b = h.call(dry).await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
}

#[tokio::test]
async fn a_claim_within_its_lease_is_not_resumed() {
    let h = H::new().await;
    let (did, at) = h.create().await;
    let apply = h.approved(h.change(&did, 1).await).await;
    let preview_id = apply["previewId"].as_str().unwrap().to_string();
    let digest = request_digest(UPDATE, &apply).unwrap();
    h.plans()
        .claim(
            &preview_id,
            &ApplyRequest {
                type_uri: UPDATE,
                caller: &h.admin,
                request_digest: &digest,
                current_version_id: Some(&at),
            },
            affinidi_time::unix_seconds(crate::clock::now()),
        )
        .await
        .unwrap();
    let b = h.call(apply).await;
    assert_eq!(b["payload"]["details"]["reason"], "conflict", "{b}");
}

/// VTI-KEY-228, VTI-KEY-231: a document that newly advertises the hybrid profile has senders use
/// a key the holder of the DID may not have.
#[tokio::test]
async fn vti_key_228_advertising_the_hybrid_profile_of_a_held_identity_is_acknowledged() {
    let h = H::new().await;
    let (did, _) = h.create().await;
    let mut document = h.document(&did).await;
    document["service"] = json!([{
        "id": format!("{did}#didcomm"), "type": "DIDCommMessaging",
        "serviceEndpoint": [{ "uri": "https://m.example", "accept": ["didcomm/v2"] }],
    }]);
    let plain = json!({ "did": did, "document": document });
    crate::operations::collection::mark_provisioned(&h.state.collection_ks, &did)
        .await
        .unwrap();
    // A service alone touches no key.
    h.update(UPDATE, plain).await;

    let mut document = h.document(&did).await;
    assert!(vta_sdk::did_templates::set_pq_hybrid_accept(
        &mut document,
        true
    ));
    let hybrid = json!({ "did": did, "document": document });
    let b = h.call(hybrid.clone()).await;
    assert!(b.to_string().contains("vta/dids:heldElsewhere:"), "{b}");
    let mut acknowledged = hybrid;
    acknowledged["ext"] = json!({ "org.openvtc.holder-break": { "acknowledge": true } });
    let messaging = serde_json::from_value(json!({ "mediator_did": did })).unwrap();
    h.state.config.write().await.messaging = Some(messaging);
    let b = h.call(acknowledged.clone()).await;
    assert!(
        b.to_string().contains("vta/dids:wouldStrandTransport:"),
        "{b}"
    );
    h.state.config.write().await.messaging = None;
    h.update(UPDATE, acknowledged).await;
}

// ---- The in-flight rule: a plan holding a signed entry (review of #3227) ----

/// Count the history entries signed through the chokepoint.
async fn signatures(h: &H) -> usize {
    h.audit_text().await.matches("historyEntry did=").count()
}

/// A signed entry and the keys it names are on the disk before the host gets
/// it: after a power failure the host may have the entry, and this VTA must
/// still hold it and the records of its keys.
#[tokio::test]
async fn an_entry_and_its_keys_are_on_the_disk_before_they_are_sent() {
    let h = H::hosted().await;
    let (did, _) = h.create().await;
    let image = h._dir.path().with_extension("left");
    vti_common::store::test_fixture::keep_synced(h._dir.path(), &image).unwrap();
    let apply = h.approved(h.change(&did, 1).await).await;
    let preview_id = apply["previewId"].as_str().unwrap().to_string();

    h.host().fail_next_publishes(1);
    h.call(apply).await;
    let live = h.plans().get(&preview_id).await.unwrap().unwrap();
    assert!(live.holds_signed_entry());

    let left = crate::store::Store::open(&vti_common::config::StoreConfig {
        data_dir: image.clone(),
    })
    .unwrap();
    let keys = left.keyspace(crate::keyspaces::KEYS).unwrap();
    let all = h.state.keys_ks.prefix_keys("").await.unwrap();
    let kept = keys.prefix_keys("").await.unwrap();
    for key in all {
        assert!(kept.contains(&key), "{}", String::from_utf8_lossy(&key));
    }
    let plans = left.keyspace(crate::keyspaces::DIDS_PLANS).unwrap();
    let plan = PlanStore::new(&plans).get(&preview_id).await.unwrap();
    let plan = plan.expect("the plan is left");
    assert_eq!(plan.prepared, live.prepared, "the signed entry is left");
    drop((plans, keys, left));
    std::fs::remove_dir_all(image).unwrap();
}

/// If the disk does not take the entry, the host does not get it, and the
/// caller is told.
#[tokio::test]
async fn an_entry_the_disk_does_not_take_is_not_sent() {
    let h = H::hosted().await;
    let (did, at) = h.create().await;
    let slot = h.head(&did).await.record.mnemonic;
    let apply = h.approved(h.change(&did, 1).await).await;
    let preview_id = apply["previewId"].as_str().unwrap().to_string();

    vti_common::store::test_fixture::fail_syncs(h._dir.path());
    let b = h.call(apply).await;
    assert!(b["payload"]["outcome"].is_null(), "{b}");
    let plan = h.plans().get(&preview_id).await.unwrap().unwrap();
    assert!(plan.holds_signed_entry(), "it stopped at the send");
    assert_eq!(h.host().served_version(&slot).as_deref(), Some(&*at));
    assert_eq!(h.head(&did).await.version_id, at);
}

/// An apply whose publish was not confirmed keeps its plan claimed, holding
/// the entry it signed: never released, never swept, blocking every other
/// change — whose refusal names no other administrator — until the same
/// request resumes it after the lease and publishes **that** entry, never a
/// second signature (R1.1, R2.1; CONVENTIONS §6.4).
#[tokio::test]
async fn an_unconfirmed_publish_keeps_the_plan_and_resumes_the_same_entry_r1_1_r2_1() {
    let h = H::hosted().await;
    let (did, at) = h.create().await;
    let record = h.head(&did).await.record;
    assert_eq!(
        h.host().served_version(&record.mnemonic).as_deref(),
        Some(at.as_str())
    );

    let apply = h.approved(h.change(&did, 1).await).await;
    let preview_id = apply["previewId"].as_str().unwrap().to_string();
    let signed_before = signatures(&h).await;

    // The host refuses the publish and goes on serving the base version.
    h.host().fail_next_publishes(1);
    let b = h.call(apply.clone()).await;
    assert_eq!(b["payload"]["details"]["reason"], "conflict", "{b}");
    assert_eq!(signatures(&h).await, signed_before + 1);
    let plan = h.plans().get(&preview_id).await.unwrap().unwrap();
    assert!(
        matches!(plan.state, vta_key_roles::plan::PlanState::Applying { .. }),
        "{:?}",
        plan.state
    );
    let entry = plan.prepared.clone().expect("the signed entry is held");
    assert!(plan.holds_signed_entry() && plan.is_in_flight());
    assert_eq!(
        h.head(&did).await.version_id,
        at,
        "nothing committed locally"
    );
    assert_eq!(
        h.host().served_version(&record.mnemonic).as_deref(),
        Some(at.as_str())
    );

    // Never swept, however long ago it lapsed: its successor is committed in
    // the signed entry.
    let report = crate::operations::dids::plans::sweep(
        &h.state.dids_plans_ks,
        &h.state.keys_ks,
        &h.state.audit_sink,
        affinidi_time::unix_seconds(crate::clock::now()) + 86_400 * 365,
    )
    .await
    .unwrap();
    assert!(report.reaped.is_empty(), "{report:?}");
    assert!(h.plans().get(&preview_id).await.unwrap().is_some());

    // Every other change is refused, and the refusal does not name the
    // administrator whose change is in flight.
    let other = other_admin(&h);
    let b = other.call(other.change(&did, 2).await).await;
    assert_eq!(b["payload"]["details"]["reason"], "conflict", "{b}");
    assert!(!b.to_string().contains(&h.admin), "{b}");
    assert!(!b.to_string().contains(&preview_id), "{b}");

    // Within the lease the same request is not resumed.
    let b = h.call(apply.clone()).await;
    assert_eq!(b["payload"]["details"]["reason"], "conflict", "{b}");

    // After it, the same request resumes and publishes the held entry.
    let mut lapsed = h.plans().get(&preview_id).await.unwrap().unwrap();
    lapsed.state = vta_key_roles::plan::PlanState::Applying {
        since: affinidi_time::unix_seconds(crate::clock::now()) - 600,
    };
    h.state
        .dids_plans_ks
        .insert(format!("plan:{preview_id}"), &lapsed)
        .await
        .unwrap();
    let b = h.call(apply).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
    let new_version = b["payload"]["newVersionId"].as_str().unwrap();
    assert_eq!(
        entry["versionId"], new_version,
        "the held entry, not another"
    );
    assert_eq!(signatures(&h).await, signed_before + 1, "signed once");
    assert_eq!(h.head(&did).await.version_id, new_version);
    assert_eq!(
        h.host().served_version(&record.mnemonic).as_deref(),
        Some(new_version)
    );
}

/// An added key whose entry is signed when a service takes the identity's keys
/// is finished by the same request: the entry may be published already, and the
/// plan would otherwise hold up every other change.
#[tokio::test]
async fn an_added_key_with_a_signed_entry_is_finished_after_a_release() {
    const ADD: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ADD_1_4;
    let h = H::hosted().await;
    let (did, _) = h.create().await;
    let auth = h.admin();
    let call = |payload: Value| async {
        body(
            &super::super::dids_keys_add::handle_keys_add(
                &h.state,
                &auth,
                doc_with(&auth.did, ADD, payload),
            )
            .await,
        )
    };
    let mut apply = json!({ "did": did, "role": "operational", "keyType": "ed25519" });
    let b = call(apply.clone()).await;
    let preview_id = b["payload"]["expects"][0]["hint"]["preview"]["previewId"]
        .as_str()
        .unwrap()
        .to_string();
    apply["previewId"] = json!(preview_id);
    let held = call(apply.clone()).await;
    h.approve(&held).await;
    h.host().fail_next_publishes(1);
    let b = call(apply.clone()).await;
    assert_eq!(b["payload"]["details"]["reason"], "conflict", "{b}");
    let mut plan = h.plans().get(&preview_id).await.unwrap().unwrap();
    assert!(plan.holds_signed_entry());

    vta_webvh::webvh_store::mark_secrets_exported(&h.state.webvh_ks, &did, "trust-task")
        .await
        .unwrap();
    plan.state = vta_key_roles::plan::PlanState::Applying {
        since: affinidi_time::unix_seconds(crate::clock::now()) - 600,
    };
    h.state
        .dids_plans_ks
        .insert(format!("plan:{preview_id}"), &plan)
        .await
        .unwrap();
    let b = call(apply).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
}

/// A publish that lands but whose reply is lost is confirmed by reading the
/// host's head back: it serves the entry, so the apply goes on.
#[tokio::test]
async fn a_publish_whose_reply_is_lost_is_confirmed_by_the_read_back() {
    let h = H::hosted().await;
    let (did, _) = h.create().await;
    let record = h.head(&did).await.record;
    let apply = h.approved(h.change(&did, 1).await).await;
    h.host().lose_next_publish_replies(1);
    let b = h.call(apply).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
    let new_version = b["payload"]["newVersionId"].as_str().unwrap();
    assert_eq!(b["payload"]["publication"]["selfPublish"], false);
    assert_eq!(
        h.host().served_version(&record.mnemonic).as_deref(),
        Some(new_version)
    );
    assert_eq!(h.head(&did).await.version_id, new_version);
}

/// A host whose answers cannot be read — the publish reply and the read-back
/// alike — confirms nothing: unknown is not "not landed". The plan stays
/// claimed with its entry, and nothing is committed locally.
#[tokio::test]
async fn an_unknown_read_back_is_unconfirmed_not_released() {
    let h = H::hosted().await;
    let (did, at) = h.create().await;
    let apply = h.approved(h.change(&did, 1).await).await;
    let preview_id = apply["previewId"].as_str().unwrap().to_string();
    h.host().forge_replies();
    let b = h.call(apply).await;
    assert_eq!(b["payload"]["details"]["reason"], "conflict", "{b}");
    let plan = h.plans().get(&preview_id).await.unwrap().unwrap();
    assert!(plan.holds_signed_entry(), "{plan:?}");
    assert!(matches!(
        plan.state,
        vta_key_roles::plan::PlanState::Applying { .. }
    ));
    assert_eq!(h.head(&did).await.version_id, at);
}

/// What a resolver reads of `did`'s log URL: the log the stub host serves for
/// `slot` at that moment.
fn resolve_from_host(h: &H, did: &str, slot: &str) {
    let host = h.host.clone().unwrap();
    let slot = slot.to_string();
    crate::operations::did_webvh::own_raise::public_log_hook::set_with(did, move || {
        Ok(host.served_log(&slot))
    });
}

/// A host that takes the entry and then signs no answer the VTA can take — a
/// hosting service whose own DID the entry changes — is confirmed by the log
/// resolvers read, which is exactly the one the VTA published.
#[tokio::test]
async fn an_entry_the_public_log_shows_is_confirmed_when_the_host_cannot_answer() {
    let h = H::hosted().await;
    let (did, at) = h.create().await;
    let record = h.head(&did).await.record;
    let apply = h.approved(h.change(&did, 1).await).await;
    h.host().forge_replies();
    resolve_from_host(&h, &did, &record.mnemonic);
    let b = h.call(apply).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
    let head = h.head(&did).await;
    assert_ne!(head.version_id, at);
    assert_eq!(
        h.host().served_log(&record.mnemonic).unwrap().trim(),
        head.log.trim()
    );
}

/// The same after the request is gone: the service finishes the change by
/// itself from the public log. While that log shows anything else — the base,
/// another log, nothing — the change waits, and nothing is sent.
#[tokio::test]
async fn the_reconciler_finishes_a_change_the_public_log_shows_r2_1() {
    let h = H::hosted().await;
    let (did, at) = h.create().await;
    let record = h.head(&did).await.record;
    let apply = h.approved(h.change(&did, 1).await).await;
    let preview_id = apply["previewId"].as_str().unwrap().to_string();
    h.host().forge_replies();
    let b = h.call(apply).await;
    assert_eq!(b["payload"]["details"]["reason"], "conflict", "{b}");
    let base = h.head(&did).await.log;
    let taken = h.host().served_log(&record.mnemonic).unwrap();
    let config = h.state.config.read().await.clone();
    let deps = deps_of(&h, &config);
    let skew = Skew::default();
    let clock = skew.clock();
    for other in [None, Some(base), Some(format!("{taken}{{}}\n"))] {
        crate::operations::did_webvh::own_raise::public_log_hook::set_with(&did, move || {
            Ok(other.clone())
        });
        skew.advance(1_000);
        let done = reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
        assert!(
            matches!(
                done.as_slice(),
                [(id, reconcile::Reconciled::Waiting { host_version_id: None, attempts: 1 })]
                    if *id == preview_id
            ),
            "{done:?}"
        );
        assert_eq!(h.head(&did).await.version_id, at);
    }
    resolve_from_host(&h, &did, &record.mnemonic);
    skew.advance(1_000);
    let done = reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
    assert!(
        matches!(
            done.as_slice(),
            [(_, reconcile::Reconciled::Completed { .. })]
        ),
        "{done:?}"
    );
    assert_eq!(h.head(&did).await.log.trim(), taken.trim());
    assert!(h.plans().get(&preview_id).await.unwrap().is_none());
}

/// A hosted update publishes and commits, and installs no webvh key handle for
/// the identity: its update keys are custodian-bound role keys, and a handle
/// is what the single-key update path signs with. The base version's handles,
/// if any, are superseded.
#[tokio::test]
async fn a_hosted_update_publishes_and_leaves_no_webvh_key_handle() {
    let h = H::hosted().await;
    let (did, at) = h.create().await;
    let record = h.head(&did).await.record;
    let active = || async {
        h.state
            .keys_ks
            .prefix_keys(format!("webvh:{}:", record.scid).into_bytes())
            .await
            .unwrap()
    };
    assert!(active().await.is_empty(), "creation installs no handle");
    let mut payload = h.change(&did, 1).await;
    payload["expectedVersionId"] = json!(at);
    let applied = h.update(UPDATE, payload).await;
    let new_version = applied["newVersionId"].as_str().unwrap();
    assert_eq!(applied["publication"]["selfPublish"], false);
    assert_eq!(
        h.host().served_version(&record.mnemonic).as_deref(),
        Some(new_version)
    );
    assert!(active().await.is_empty(), "the update installs no handle");
}

// ---- The single-key update path refuses a key-role identity (review of #3227) ----

/// The single-key `did:webvh` update path — `update_did_webvh`, through which
/// the passkey-VM enrolment and revocation and the room anchor write, the key
/// rotation and the agent names — refuses a key-role identity in the
/// operation, audited, and leaves its log as it was: its keys change only
/// through the key-role tasks, under the `HistoryEntry` gate, a bound step-up
/// and the in-flight rule (VTI-KEY-113, VTI-KEY-180).
#[tokio::test]
async fn the_single_key_update_path_refuses_a_key_role_identity() {
    use crate::operations::did_webvh::{
        AgentNameVerb, RotateDidWebvhKeysOptions, UpdateDidWebvhError, UpdateDidWebvhOptions,
        WebvhDeps, agent_name_op, rotate_did_webvh_keys, update_did_webvh,
    };
    let h = H::hosted().await;
    let (did, at) = h.create().await;
    let log_before = h.head(&did).await.log;
    let resolver = h.state.did_resolver.clone().unwrap();
    let deps = WebvhDeps::from_app_state(&h.state, &resolver);
    let auth = h.admin();
    let refused = |r: Result<_, UpdateDidWebvhError>, what: &str| match r {
        Err(UpdateDidWebvhError::KeyRoleIdentity(_)) => {}
        Err(e) => panic!("{what}: refused for another reason: {e}"),
        Ok(_) => panic!("{what}: not refused"),
    };

    // As the passkey-VM enrolment and the room anchor call it: a document.
    let doc = with_service(h.document(&did).await, &did, 1);
    refused(
        update_did_webvh(
            &deps,
            &auth,
            &did,
            UpdateDidWebvhOptions {
                document: Some(doc),
                label: Some("enroll passkey VM".into()),
                ..Default::default()
            },
            None,
            "test",
        )
        .await,
        "update_did_webvh",
    );
    // And with no document: a bare parameter change.
    refused(
        update_did_webvh(
            &deps,
            &auth,
            &did,
            UpdateDidWebvhOptions {
                ttl: Some(60),
                ..Default::default()
            },
            None,
            "test",
        )
        .await,
        "update_did_webvh (ttl)",
    );
    refused(
        agent_name_op(
            &deps,
            &auth,
            &did,
            "example",
            AgentNameVerb::Set,
            None,
            "test",
        )
        .await,
        "agent_name_op",
    );
    refused(
        rotate_did_webvh_keys(
            &deps,
            &auth,
            &did,
            RotateDidWebvhKeysOptions::default(),
            None,
            None,
            "test",
        )
        .await,
        "rotate_did_webvh_keys",
    );

    let head = h.head(&did).await;
    assert_eq!(head.version_id, at);
    assert_eq!(head.log, log_before, "the log is unchanged");
    assert_eq!(
        h.host().served_version(&head.record.mnemonic).as_deref(),
        Some(at.as_str())
    );
    let audit = h.audit_text().await;
    assert!(
        audit.contains("code=keyRoleIdentity path=single-key"),
        "{audit}"
    );
}

// ---- The reconciler and the operator escape (key-roles plan, step 8c) ----

use crate::operations::did_webvh::key_role_reconcile as reconcile;

fn deps_of<'a>(
    h: &'a H,
    config: &'a crate::config::AppConfig,
) -> crate::operations::did_webvh::key_role_append::AppendDeps<'a> {
    crate::operations::did_webvh::key_role_append::AppendDeps::from_app_state(
        &h.state,
        config,
        h.state.did_resolver.as_ref().unwrap(),
    )
}

/// The wall clock moved on by a settable number of seconds: each stamp reads
/// it, as the reconciler's do.
#[derive(Clone, Default)]
struct Skew(std::sync::Arc<std::sync::atomic::AtomicI64>);

impl Skew {
    fn advance(&self, secs: i64) {
        self.0.fetch_add(secs, std::sync::atomic::Ordering::SeqCst);
    }
    fn now(&self) -> i64 {
        affinidi_time::unix_seconds(crate::clock::now())
            + self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn clock(&self) -> impl Fn() -> i64 + Send + Sync + 'static {
        let s = self.clone();
        move || s.now()
    }
}

/// An apply the host refused: the plan is left claimed holding its signed
/// entry. Returns the apply request and its `previewId`.
async fn stalled_with_entry(h: &H, did: &str, failures: u32) -> (Value, String) {
    let apply = h.approved(h.change(did, 1).await).await;
    let preview_id = apply["previewId"].as_str().unwrap().to_string();
    h.host().fail_next_publishes(failures as usize);
    let b = h.call(apply.clone()).await;
    assert_eq!(b["payload"]["details"]["reason"], "conflict", "{b}");
    assert!(
        h.plans()
            .get(&preview_id)
            .await
            .unwrap()
            .unwrap()
            .holds_signed_entry()
    );
    (apply, preview_id)
}

fn stores(h: &H) -> reconcile::DiscardStores<'_> {
    reconcile::DiscardStores {
        plans_ks: &h.state.dids_plans_ks,
        webvh_ks: &h.state.webvh_ks,
        keys_ks: &h.state.keys_ks,
        audit: &h.state.audit_sink,
    }
}

/// Run the reconciler's passes until its attempts are spent and it has read
/// the host long enough after the last one; the time of the last pass.
async fn spend_attempts(h: &H, preview_id: &str, at: &str, skew: &Skew) {
    let config = h.state.config.read().await.clone();
    let deps = deps_of(h, &config);
    let clock = skew.clock();
    for n in 2..=reconcile::REPUBLISH_ATTEMPTS {
        skew.advance(1_000);
        let done = reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
        assert_eq!(
            done,
            vec![(
                preview_id.to_string(),
                reconcile::Reconciled::Waiting {
                    host_version_id: Some(at.to_string()),
                    attempts: n
                }
            )]
        );
    }
}

/// R2.1: a change whose request never came back is finished by the service
/// itself, once the apply lease has passed — the same signed entry, published
/// again, never a second signature — and the caller's resend finds it spent.
#[tokio::test]
async fn the_reconciler_publishes_a_stalled_entry_and_completes_it_r2_1() {
    let h = H::hosted().await;
    let (did, _) = h.create().await;
    let record = h.head(&did).await.record;
    let (apply, preview_id) = stalled_with_entry(&h, &did, 1).await;
    let entry = h
        .plans()
        .get(&preview_id)
        .await
        .unwrap()
        .unwrap()
        .prepared
        .unwrap();
    let signed = signatures(&h).await;
    let config = h.state.config.read().await.clone();
    let deps = deps_of(&h, &config);
    let skew = Skew::default();
    let clock = skew.clock();

    // Within the lease nothing is taken over: the apply may still be running.
    assert!(
        reconcile::reconcile_stalled(&deps, &clock)
            .await
            .unwrap()
            .is_empty()
    );

    skew.advance(600);
    let done = reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
    assert_eq!(
        done,
        vec![(
            preview_id.clone(),
            reconcile::Reconciled::Completed {
                version_id: entry["versionId"].as_str().unwrap().to_string()
            }
        )]
    );
    assert_eq!(signatures(&h).await, signed, "nothing more was signed");
    assert_eq!(h.head(&did).await.version_id, entry["versionId"]);
    assert_eq!(
        h.host().served_version(&record.mnemonic).as_deref(),
        entry["versionId"].as_str()
    );
    assert!(h.plans().get(&preview_id).await.unwrap().is_none());
    assert!(h.audit_text().await.contains("did.keys.reconcile"));
    // The caller's resend finds the plan spent; the identity is free.
    let again = h.call(apply).await;
    assert_eq!(code(&again), "vta/dids:previewStale", "{again}");
    let mut dry = h.change(&did, 2).await;
    dry["dryRun"] = json!(true);
    assert_eq!(h.call(dry).await["payload"]["outcome"], "preview");
}

/// A claim that signed nothing published nothing: the reconciler hands it
/// back with its approval, and its request applies it.
#[tokio::test]
async fn the_reconciler_releases_a_claim_that_signed_nothing() {
    let h = H::new().await;
    let (did, at) = h.create().await;
    let apply = h.approved(h.change(&did, 1).await).await;
    let preview_id = apply["previewId"].as_str().unwrap().to_string();
    let digest = request_digest(UPDATE, &apply).unwrap();
    h.plans()
        .claim(
            &preview_id,
            &ApplyRequest {
                type_uri: UPDATE,
                caller: &h.admin,
                request_digest: &digest,
                current_version_id: Some(&at),
            },
            affinidi_time::unix_seconds(crate::clock::now()),
        )
        .await
        .unwrap();
    let config = h.state.config.read().await.clone();
    let skew = Skew::default();
    skew.advance(600);
    let done = reconcile::reconcile_stalled(&deps_of(&h, &config), &skew.clock())
        .await
        .unwrap();
    assert_eq!(
        done,
        vec![(preview_id.clone(), reconcile::Reconciled::Released)]
    );
    let plan = h.plans().get(&preview_id).await.unwrap().unwrap();
    assert_eq!(plan.state, vta_key_roles::plan::PlanState::Pending);
    assert!(plan.approval.is_some(), "the approval stays");
    let b = h.call(apply).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
}

/// VTI-KEY-182, R1.1: when the host keeps refusing the entry, the reconciler
/// stops sending after its attempts and alerts once; only an operator then
/// discards the change, only on a read of the host serving the base version
/// taken long enough after the last attempt. The discard frees the identity
/// but **quarantines** the keys; they are destroyed only once the identity has
/// moved past that version.
#[tokio::test]
async fn a_discard_quarantines_until_the_identity_moves_on_vti_key_182() {
    let h = H::hosted().await;
    let (did, at) = h.create().await;
    let record = h.head(&did).await.record;
    let (_, preview_id) = stalled_with_entry(&h, &did, reconcile::REPUBLISH_ATTEMPTS).await;
    let plan = h.plans().get(&preview_id).await.unwrap().unwrap();
    let successor = plan
        .pending_keys
        .iter()
        .find(|k| k.role == "update")
        .unwrap()
        .public_key_multibase
        .clone();
    let skew = Skew::default();
    spend_attempts(&h, &preview_id, &at, &skew).await;

    // Right after the last attempt there is no evidence it did not land.
    skew.advance(200);
    let refused = reconcile::discard(
        &stores(&h),
        &preview_id,
        "operator",
        "host refuses",
        skew.now(),
        false,
    )
    .await;
    assert!(
        matches!(
            refused,
            Err(reconcile::DiscardError::Refused(
                reconcile::DiscardRefusal::NoHostEvidence(_)
            ))
        ),
        "{refused:?}"
    );
    // The attempts are spent: passes only read the host, and the stuck plan
    // alerts and is audited once, not on every pass.
    let config = h.state.config.read().await.clone();
    let deps = deps_of(&h, &config);
    let clock = skew.clock();
    let stuck_rows = || async {
        h.audit_text()
            .await
            .matches(&format!(
                "previewId={preview_id} outcome=waiting hostVersionId={at} publishAttempts=5"
            ))
            .count()
    };
    let before = stuck_rows().await;
    for _ in 0..2 {
        skew.advance(reconcile::DISCARD_QUIESCENCE_SECS + 1);
        reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
    }
    // The pass that spent the last attempt alerted; the two after it did not.
    assert_eq!(before, 1);
    assert_eq!(stuck_rows().await, before, "alerted once");
    assert_eq!(
        h.host().served_version(&record.mnemonic).as_deref(),
        Some(at.as_str())
    );

    skew.advance(200);
    let discarded = reconcile::discard(
        &stores(&h),
        &preview_id,
        "operator",
        "host refuses",
        skew.now(),
        false,
    )
    .await
    .unwrap();
    assert!(matches!(discarded, reconcile::Discarded::Quarantined(_)));
    assert!(h.plans().get(&preview_id).await.unwrap().is_none());
    assert_eq!(h.plans().quarantined().await.unwrap().len(), 1);
    let text = h.audit_text().await;
    assert!(text.contains("did.keys.discard"));
    assert!(
        text.contains("pendingKeys=[update:"),
        "the paths are recorded"
    );
    assert!(
        !text.contains(&format!("publicKeyMultibase={successor}")),
        "the successor is not destroyed"
    );
    // A pass while the identity has not moved keeps it.
    skew.advance(60);
    assert!(
        reconcile::reconcile_stalled(&deps, &clock)
            .await
            .unwrap()
            .is_empty()
    );

    // The identity can change again; once it has, the quarantine is
    // superseded and its keys destroyed.
    let mut payload = h.change(&did, 2).await;
    payload["expectedVersionId"] = json!(at);
    h.update(UPDATE, payload).await;
    skew.advance(60);
    let done = reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
    assert!(
        matches!(
            done.as_slice(),
            [(id, reconcile::Reconciled::Superseded { base, head, .. })]
                if *id == preview_id && *base == at && *head != at
        ),
        "{done:?}"
    );
    assert!(
        h.audit_text()
            .await
            .contains(&format!("outcome=superseded base={at} entry=")),
        "the base, entry and head are audited"
    );
    assert!(h.plans().quarantined().await.unwrap().is_empty());
    assert!(
        h.audit_text()
            .await
            .contains(&format!("publicKeyMultibase={successor}")),
        "the successor's destruction is audited"
    );
}

/// R1.1: an entry that lands after its change was discarded is adopted, not
/// left committing the identity to a successor nobody holds.
#[tokio::test]
async fn a_discarded_entry_that_lands_late_is_adopted_r1_1() {
    let h = H::hosted().await;
    let (did, at) = h.create().await;
    let record = h.head(&did).await.record;
    let (_, preview_id) = stalled_with_entry(&h, &did, reconcile::REPUBLISH_ATTEMPTS).await;
    let entry = h
        .plans()
        .get(&preview_id)
        .await
        .unwrap()
        .unwrap()
        .prepared
        .unwrap();
    let entry_version = entry["versionId"].as_str().unwrap().to_string();
    let skew = Skew::default();
    spend_attempts(&h, &preview_id, &at, &skew).await;
    let config = h.state.config.read().await.clone();
    let deps = deps_of(&h, &config);
    let clock = skew.clock();
    skew.advance(reconcile::DISCARD_QUIESCENCE_SECS + 1);
    reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
    skew.advance(200);
    reconcile::discard(
        &stores(&h),
        &preview_id,
        "operator",
        "host refuses",
        skew.now(),
        false,
    )
    .await
    .unwrap();

    // The publish lands after all: the host serves the log with the entry.
    h.host()
        .serve_log_late(&record.mnemonic, &landed_log(&h, &did, &entry).await);
    skew.advance(60);
    assert_eq!(
        reconcile::reconcile_stalled(&deps, &clock).await.unwrap(),
        vec![(
            preview_id.clone(),
            reconcile::Reconciled::Adopted {
                version_id: entry_version.clone()
            }
        )]
    );
    assert_eq!(h.head(&did).await.version_id, entry_version);
    assert!(h.plans().quarantined().await.unwrap().is_empty());
    assert!(h.plans().get(&preview_id).await.unwrap().is_none());
    // The successor the entry committed is the identity's: it changes again.
    let mut payload = h.change(&did, 2).await;
    payload["expectedVersionId"] = json!(entry_version);
    h.update(UPDATE, payload).await;
}

/// A plan whose entry the identity's history — here or at its host — holds
/// is never discarded; one with no recorded attempt is not either; a missing
/// identity needs the operator to say so.
#[tokio::test]
async fn a_published_or_committed_entry_is_never_discarded() {
    use reconcile::{DiscardRefusal, Observation, discardable};
    let h = H::hosted().await;
    let (did, at) = h.create().await;
    let (_, preview_id) = stalled_with_entry(&h, &did, 1).await;
    let mut plan = h.plans().get(&preview_id).await.unwrap().unwrap();
    plan.state = vta_key_roles::plan::PlanState::Applying { since: 0 };
    let entry = plan.prepared.clone().unwrap();
    let entry_version = entry["versionId"].as_str().unwrap().to_string();
    let head = h.head(&did).await;
    let now = affinidi_time::unix_seconds(crate::clock::now());

    assert!(matches!(
        discardable(&plan, Some(&head), &Observation::default(), now, false),
        Err(DiscardRefusal::NoHostEvidence(_))
    ));
    let served = |v: &str| Observation {
        publish_attempts: 1,
        last_publish_at: Some(0),
        host_version_id: Some(v.to_string()),
        host_read_at: Some(now),
        alerted_at: None,
        step_up_held_at: None,
    };
    assert_eq!(
        discardable(&plan, Some(&head), &served(&entry_version), now, false),
        Err(DiscardRefusal::EntryCommitted(entry_version.clone()))
    );
    // A host serving neither the base nor the entry is the exit of its own
    // stuck state (#3240): the plan is quarantined, its keys kept.
    assert_eq!(
        discardable(&plan, Some(&head), &served("9-QmElsewhere"), now, false),
        Ok(())
    );
    let mut committed = head.clone();
    committed.version_id = entry_version.clone();
    assert_eq!(
        discardable(&plan, Some(&committed), &served(&at), now, false),
        Err(DiscardRefusal::EntryCommitted(entry_version))
    );
    let mut live = plan.clone();
    live.state = vta_key_roles::plan::PlanState::Applying { since: now };
    assert!(matches!(
        discardable(&live, Some(&head), &served(&at), now, false),
        Err(DiscardRefusal::WithinLease(..))
    ));
    // An entry with no recorded attempt (signed before attempts were
    // recorded) has no window to measure.
    let mut unrecorded = served(&at);
    unrecorded.last_publish_at = None;
    assert!(matches!(
        discardable(&plan, Some(&head), &unrecorded, now, false),
        Err(DiscardRefusal::NoHostEvidence(_))
    ));
    // A missing identity only with the operator's flag.
    assert_eq!(
        discardable(&plan, None, &Observation::default(), now, false),
        Err(DiscardRefusal::IdentityMissing)
    );
    assert_eq!(
        discardable(&plan, None, &Observation::default(), now, true),
        Ok(())
    );
    // The base, read long enough after the last attempt: discardable.
    assert_eq!(
        discardable(&plan, Some(&head), &served(&at), now, false),
        Ok(())
    );
}

/// #3237, VTI-KEY-182: a change built on the same base while a discarded
/// entry sat in quarantine is superseded once that entry lands late and is
/// adopted — the host can never serve it — rather than left `Diverged` for
/// ever, holding the identity against every change. Its keys are destroyed,
/// and the identity changes again.
#[tokio::test]
async fn a_change_built_beside_an_adopted_entry_is_superseded_3237() {
    let h = H::hosted().await;
    let (did, at) = h.create().await;
    let record = h.head(&did).await.record;
    let (_, q) = stalled_with_entry(&h, &did, reconcile::REPUBLISH_ATTEMPTS).await;
    let q_entry = h.plans().get(&q).await.unwrap().unwrap().prepared.unwrap();
    let q_version = q_entry["versionId"].as_str().unwrap().to_string();
    let q_log = landed_log(&h, &did, &q_entry).await;
    let skew = Skew::default();
    spend_attempts(&h, &q, &at, &skew).await;
    let config = h.state.config.read().await.clone();
    let deps = deps_of(&h, &config);
    let clock = skew.clock();
    skew.advance(reconcile::DISCARD_QUIESCENCE_SECS + 1);
    reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
    skew.advance(200);
    reconcile::discard(
        &stores(&h),
        &q,
        "operator",
        "host refuses",
        skew.now(),
        false,
    )
    .await
    .unwrap();

    // A quarantined plan holds nothing: change B is built on the same base,
    // and its publish is refused.
    let (_, b) = stalled_with_entry(&h, &did, 1).await;
    let b_plan = h.plans().get(&b).await.unwrap().unwrap();
    assert_eq!(b_plan.base_version_id.as_deref(), Some(at.as_str()));
    let b_successor = b_plan
        .pending_keys
        .iter()
        .find(|k| k.role == "update")
        .unwrap()
        .public_key_multibase
        .clone();

    // Q lands late, and is adopted.
    h.host().serve_log_late(&record.mnemonic, &q_log);
    let mut outcomes = Vec::new();
    for _ in 0..3 {
        skew.advance(600);
        outcomes.extend(reconcile::reconcile_stalled(&deps, &clock).await.unwrap());
    }
    assert!(
        outcomes.contains(&(
            q.clone(),
            reconcile::Reconciled::Adopted {
                version_id: q_version.clone()
            }
        )),
        "{outcomes:?}"
    );
    assert!(
        outcomes.iter().any(|(id, o)| *id == b
            && matches!(o, reconcile::Reconciled::Superseded { head, .. } if *head == q_version)),
        "{outcomes:?}"
    );
    assert_eq!(h.head(&did).await.version_id, q_version);
    assert!(h.plans().get(&b).await.unwrap().is_none());
    assert!(h.plans().quarantined().await.unwrap().is_empty());
    assert!(
        h.audit_text()
            .await
            .contains(&format!("publicKeyMultibase={b_successor}")),
        "B's successor is destroyed through key custody"
    );
    // Nothing holds the identity: it changes again.
    let mut payload = h.change(&did, 2).await;
    payload["expectedVersionId"] = json!(q_version);
    h.update(UPDATE, payload).await;
}

/// #3237 (low): a quarantined plan whose held entry this build cannot read
/// is not "nothing signed" — the entry may still land — so it is kept with
/// its keys even once the identity has moved on.
#[tokio::test]
async fn an_unreadable_quarantined_entry_keeps_its_keys_3237() {
    let h = H::hosted().await;
    let (did, at) = h.create().await;
    let (_, preview_id) = stalled_with_entry(&h, &did, reconcile::REPUBLISH_ATTEMPTS).await;
    let successor = h
        .plans()
        .get(&preview_id)
        .await
        .unwrap()
        .unwrap()
        .pending_keys
        .iter()
        .find(|k| k.role == "update")
        .unwrap()
        .public_key_multibase
        .clone();
    let skew = Skew::default();
    spend_attempts(&h, &preview_id, &at, &skew).await;
    let config = h.state.config.read().await.clone();
    let deps = deps_of(&h, &config);
    let clock = skew.clock();
    skew.advance(reconcile::DISCARD_QUIESCENCE_SECS + 1);
    reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
    skew.advance(200);
    reconcile::discard(
        &stores(&h),
        &preview_id,
        "operator",
        "host refuses",
        skew.now(),
        false,
    )
    .await
    .unwrap();

    // A later build cannot read the held entry.
    let key = format!("quarantine:{preview_id}");
    let raw = h
        .state
        .dids_plans_ks
        .get_raw(key.clone())
        .await
        .unwrap()
        .unwrap();
    let mut plan: Value = serde_json::from_slice(&raw).unwrap();
    plan["prepared"] = json!({ "unreadable": true });
    h.state
        .dids_plans_ks
        .insert_raw(key, serde_json::to_vec(&plan).unwrap())
        .await
        .unwrap();

    // The identity moves on, which would supersede a readable one.
    let mut payload = h.change(&did, 2).await;
    payload["expectedVersionId"] = json!(at);
    h.update(UPDATE, payload).await;
    skew.advance(60);
    assert!(
        reconcile::reconcile_stalled(&deps, &clock)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(h.plans().quarantined().await.unwrap().len(), 1);
    assert!(
        !h.audit_text()
            .await
            .contains(&format!("publicKeyMultibase={successor}")),
        "the successor is kept"
    );
}

/// The identity's local log with `entry` (a plan's held entry) on top: what
/// its host serves once that entry has landed.
async fn landed_log(h: &H, did: &str, entry: &Value) -> String {
    let log = h.head(did).await.log;
    format!(
        "{}\n{}\n",
        log.trim_end(),
        entry["logEntry"].as_str().unwrap()
    )
}

/// #3239 review: a host's bare word for its head is not taken. One that names
/// a discarded entry Q as its head while it serves another change's entry B
/// gets nothing adopted, and nothing is destroyed: Q stays quarantined with
/// its keys, and B stays claimed with its own.
#[tokio::test]
async fn a_host_naming_an_entry_it_does_not_serve_is_not_believed() {
    let h = H::hosted().await;
    let (did, at) = h.create().await;
    let record = h.head(&did).await.record;
    let (_, q) = stalled_with_entry(&h, &did, reconcile::REPUBLISH_ATTEMPTS).await;
    let q_plan = h.plans().get(&q).await.unwrap().unwrap();
    let q_version = q_plan.prepared.as_ref().unwrap()["versionId"]
        .as_str()
        .unwrap()
        .to_string();
    let q_successor = q_plan
        .pending_keys
        .iter()
        .find(|k| k.role == "update")
        .unwrap()
        .public_key_multibase
        .clone();
    let skew = Skew::default();
    spend_attempts(&h, &q, &at, &skew).await;
    let config = h.state.config.read().await.clone();
    let deps = deps_of(&h, &config);
    let clock = skew.clock();
    skew.advance(reconcile::DISCARD_QUIESCENCE_SECS + 1);
    reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
    skew.advance(200);
    reconcile::discard(
        &stores(&h),
        &q,
        "operator",
        "host refuses",
        skew.now(),
        false,
    )
    .await
    .unwrap();

    // Change B on the same base; the host takes it but says it failed.
    let (_, b) = stalled_with_entry(&h, &did, 1).await;
    let b_plan = h.plans().get(&b).await.unwrap().unwrap();
    let b_successor = b_plan
        .pending_keys
        .iter()
        .find(|k| k.role == "update")
        .unwrap()
        .public_key_multibase
        .clone();
    let b_log = landed_log(&h, &did, b_plan.prepared.as_ref().unwrap()).await;
    h.host().serve_log(&record.mnemonic, &b_log);
    // And names Q as its head.
    h.host().serve_version_late(&record.mnemonic, &q_version);

    let mut outcomes = Vec::new();
    for _ in 0..3 {
        skew.advance(600);
        outcomes.extend(reconcile::reconcile_stalled(&deps, &clock).await.unwrap());
    }
    assert!(
        outcomes.iter().all(|(_, o)| !matches!(
            o,
            reconcile::Reconciled::Adopted { .. } | reconcile::Reconciled::Superseded { .. }
        )),
        "{outcomes:?}"
    );
    assert_eq!(h.head(&did).await.version_id, at, "nothing was committed");
    assert_eq!(h.plans().quarantined().await.unwrap().len(), 1, "Q is kept");
    assert!(h.plans().get(&b).await.unwrap().is_some(), "B is kept");
    let audit = h.audit_text().await;
    for key in [&q_successor, &b_successor] {
        assert!(
            !audit.contains(&format!("publicKeyMultibase={key}")),
            "no key was destroyed"
        );
    }
}

/// #3239 review: an unreadable quarantined entry is alerted and audited once,
/// then at most every `REALERT_SECS`, not on every pass.
#[tokio::test]
async fn an_unreadable_quarantined_entry_is_audited_once_per_realert() {
    let h = H::hosted().await;
    let (did, at) = h.create().await;
    let (_, preview_id) = stalled_with_entry(&h, &did, reconcile::REPUBLISH_ATTEMPTS).await;
    let skew = Skew::default();
    spend_attempts(&h, &preview_id, &at, &skew).await;
    let config = h.state.config.read().await.clone();
    let deps = deps_of(&h, &config);
    let clock = skew.clock();
    skew.advance(reconcile::DISCARD_QUIESCENCE_SECS + 1);
    reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
    skew.advance(200);
    reconcile::discard(
        &stores(&h),
        &preview_id,
        "operator",
        "host refuses",
        skew.now(),
        false,
    )
    .await
    .unwrap();
    let key = format!("quarantine:{preview_id}");
    let raw = h
        .state
        .dids_plans_ks
        .get_raw(key.clone())
        .await
        .unwrap()
        .unwrap();
    let mut plan: Value = serde_json::from_slice(&raw).unwrap();
    plan["prepared"] = json!({ "unreadable": true });
    h.state
        .dids_plans_ks
        .insert_raw(key, serde_json::to_vec(&plan).unwrap())
        .await
        .unwrap();

    let rows = || async {
        h.audit_text()
            .await
            .matches(&format!(
                "previewId={preview_id} outcome=kept reason=unreadableEntry"
            ))
            .count()
    };
    for _ in 0..3 {
        skew.advance(60);
        reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
    }
    assert_eq!(rows().await, 1, "audited once");
    skew.advance(reconcile::REALERT_SECS);
    reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
    assert_eq!(rows().await, 2, "and again after REALERT_SECS");
}

// ---- A revocation for compromise past a stuck plan (#3240, VTI-KEY-182) ----

use crate::operations::did_webvh::key_role_append::{
    self as append, ApplyArgs, ApplyOutcome, ChangePurpose, EntryAuthority, EntryChange,
};

/// What step 10's `keys/revoke` builds on: a change applied as a revocation
/// for compromise ([`ChangePurpose::CompromiseRevocation`]), previewed past
/// every plan in flight and applied past them, setting them aside. Its entry
/// changes the document (service `n`) and moves the update authority, as
/// every entry does.
async fn compromise_change(
    h: &H,
    did: &str,
    n: u32,
) -> Result<append::Appended, append::ApplyError> {
    compromise_change_on(h, did, n, None).await
}

/// [`compromise_change`], previewed on `base` rather than the head when
/// given — as a revocation the identity has moved past since its preview.
async fn compromise_change_on(
    h: &H,
    did: &str,
    n: u32,
    base: Option<&str>,
) -> Result<append::Appended, append::ApplyError> {
    use vta_key_roles::plan::{PlanDraft, PlanSubject, new_preview_id};
    use vta_sdk::key_assurance::KeyAssuranceLevel;
    use vta_sdk::specs::vta::dids::create::v1_5::IdentityKeyRole;
    let config = h.state.config.read().await.clone();
    let deps = deps_of(h, &config);
    let auth = h.admin();
    let mut head = h.head(did).await;
    if let Some(base) = base {
        head.version_id = base.to_string();
    }
    let successor = append::mint_successor(&deps, &auth, CONTEXT, KeyAssuranceLevel::RoleSeparated)
        .await
        .map_err(|e| append::ApplyError::App(AppError::Internal(format!("{e:?}"))))?;
    let document = with_service(head.document.clone(), did, n);
    let digest = format!("compromise-{n}");
    let plan = h
        .plans()
        .preview_with_id_for(
            PlanDraft {
                type_uri: UPDATE.to_string(),
                subject: PlanSubject::Identity {
                    did: did.to_string(),
                },
                caller: h.admin.clone(),
                roles: vec![IdentityKeyRole::Update],
                assurance_level: KeyAssuranceLevel::RoleSeparated,
                request_digest: digest.clone(),
                base_version_id: Some(head.version_id.clone()),
                identity_keys: vec![],
                preview: json!({ "document": document }),
                pending_keys: vec![successor],
            },
            new_preview_id(),
            None,
            affinidi_time::unix_seconds(crate::clock::now()),
            600,
            // Held past a plan in flight, as a revocation's preview is.
            true,
        )
        .await
        .map_err(|e| append::ApplyError::App(AppError::Internal(e.to_string())))?;
    let outcome = append::claim_and_append_for(
        &deps,
        &auth,
        ApplyArgs {
            type_uri: UPDATE,
            did,
            preview_id: &plan.preview_id,
            request_digest: &digest,
            head_version_id: &head.version_id,
            step_up: false,
            authority: EntryAuthority::RoleKey,
            holder_break: None,
        },
        ChangePurpose::CompromiseRevocation,
        move |_| {
            Ok(EntryChange {
                document: Some(document),
            })
        },
        "test",
    )
    .await?;
    match outcome {
        ApplyOutcome::Applied { appended, .. } => Ok(appended),
        other => panic!("not applied: {other:?}"),
    }
}

/// The update successor a plan holds.
fn successor_key(plan: &vta_key_roles::plan::Plan) -> String {
    plan.pending_keys
        .iter()
        .find(|k| k.role == "update")
        .unwrap()
        .public_key_multibase
        .clone()
}

/// Nothing forked: the identity's local log verifies, numbers its entries
/// 1, 2, 3 … with none skipped or repeated, and does not hold `stuck` (the
/// set-aside plan's entry); its host names the same head.
async fn assert_linear(h: &H, did: &str, stuck: Option<&str>) {
    let head = h.head(did).await;
    let ids: Vec<String> = head
        .log
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            serde_json::from_str::<Value>(l).unwrap()["versionId"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    for (i, id) in ids.iter().enumerate() {
        assert!(id.starts_with(&format!("{}-", i + 1)), "{ids:?}");
    }
    if let Some(stuck) = stuck {
        assert!(!ids.iter().any(|id| id == stuck), "{ids:?}");
    }
    if let Some(host) = &h.host {
        assert_eq!(
            host.served_version(&head.record.mnemonic).as_deref(),
            Some(head.version_id.as_str())
        );
    }
}

/// Write the raw `plan:<previewId>` row through `edit`.
async fn edit_plan(h: &H, preview_id: &str, edit: impl FnOnce(&mut Value)) {
    let key = format!("plan:{preview_id}");
    let raw = h
        .state
        .dids_plans_ks
        .get_raw(key.clone())
        .await
        .unwrap()
        .unwrap();
    let mut plan: Value = serde_json::from_slice(&raw).unwrap();
    edit(&mut plan);
    h.state
        .dids_plans_ks
        .insert_raw(key, serde_json::to_vec(&plan).unwrap())
        .await
        .unwrap();
}

async fn destroyed(h: &H, key: &str) -> bool {
    h.audit_text()
        .await
        .contains(&format!("publicKeyMultibase={key}"))
}

/// #3240 state 1, VTI-KEY-182: a host that names a version which is neither
/// the stuck change's base nor its entry — a lying or broken host can do so
/// whenever it likes — holds routine changes, but not a revocation for
/// compromise. The revocation sets the stuck change aside, quarantined with
/// its keys, and publishes. Those keys are destroyed only once the host is
/// read serving exactly the local log: a host serving the stuck entry's log
/// instead keeps them.
#[tokio::test]
async fn a_compromise_revocation_proceeds_past_a_host_serving_another_version_vti_key_182() {
    let h = H::hosted().await;
    let (did, at) = h.create().await;
    let base_log = h.head(&did).await.log;
    let record = h.head(&did).await.record;
    let (_, stuck) = stalled_with_entry(&h, &did, 1).await;
    let plan = h.plans().get(&stuck).await.unwrap().unwrap();
    let entry = plan.prepared.clone().unwrap();
    let entry_version = entry["versionId"].as_str().unwrap().to_string();
    let successor = successor_key(&plan);
    h.host()
        .serve_version_late(&record.mnemonic, "9-QmElsewhere");
    let config = h.state.config.read().await.clone();
    let deps = deps_of(&h, &config);
    let skew = Skew::default();
    let clock = skew.clock();
    skew.advance(600);
    assert_eq!(
        reconcile::reconcile_stalled(&deps, &clock).await.unwrap(),
        vec![(
            stuck.clone(),
            reconcile::Reconciled::Diverged {
                head: "host:9-QmElsewhere".into()
            }
        )]
    );
    // A routine change is still held by it.
    let mut dry = h.change(&did, 2).await;
    dry["dryRun"] = json!(true);
    assert_ne!(h.call(dry).await["payload"]["outcome"], "preview");

    let appended = compromise_change(&h, &did, 3).await.expect("not blocked");
    assert_eq!(appended.entry.base_version_id, at);
    assert_eq!(h.head(&did).await.version_id, appended.entry.version_id);
    assert_linear(&h, &did, Some(&entry_version)).await;
    assert!(h.plans().get(&stuck).await.unwrap().is_none());
    assert_eq!(h.plans().quarantined().await.unwrap().len(), 1);
    let audit = h.audit_text().await;
    assert!(
        audit.contains(&format!(
            "previewId={stuck} reason=compromiseRevocation supersededBy="
        )),
        "{audit}"
    );
    assert!(
        !destroyed(&h, &successor).await,
        "quarantined, not destroyed"
    );

    // A hostile host serving the stuck entry's log: its keys are kept.
    h.host().serve_log(
        &record.mnemonic,
        &format!(
            "{}\n{}\n",
            base_log.trim_end(),
            entry["logEntry"].as_str().unwrap()
        ),
    );
    skew.advance(60);
    let done = reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
    assert!(done.is_empty(), "{done:?}");
    assert!(
        !destroyed(&h, &successor).await,
        "the host's log commits to it"
    );
    assert_eq!(h.plans().quarantined().await.unwrap().len(), 1);

    // Serving exactly the local log: superseded, and its keys destroyed.
    h.host()
        .serve_log(&record.mnemonic, &h.head(&did).await.log);
    skew.advance(60);
    let done = reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
    assert!(
        matches!(done.as_slice(), [(id, reconcile::Reconciled::Superseded { .. })] if *id == stuck),
        "{done:?}"
    );
    assert!(destroyed(&h, &successor).await);
    assert!(h.plans().quarantined().await.unwrap().is_empty());
    // And the identity changes again, routinely.
    let mut payload = h.change(&did, 4).await;
    payload["expectedVersionId"] = json!(appended.entry.version_id);
    h.update(UPDATE, payload).await;
    assert_linear(&h, &did, Some(&entry_version)).await;
}

/// #3240 state 2, VTI-KEY-182: a stuck change built on a version this VTA's
/// log no longer holds (a restore took the log back). The reconciler records
/// what the host serves. A revocation for compromise goes ahead past it once
/// the host is read serving exactly the local log; while the host serves any
/// other log the local one may be behind what was published, and the
/// revocation is refused with nothing signed rather than fork it.
#[tokio::test]
async fn a_compromise_revocation_proceeds_past_a_plan_whose_base_is_missing_vti_key_182() {
    let h = H::hosted().await;
    let (did, at) = h.create().await;
    let record = h.head(&did).await.record;
    let (_, stuck) = stalled_with_entry(&h, &did, 1).await;
    let plan = h.plans().get(&stuck).await.unwrap().unwrap();
    let successor = successor_key(&plan);
    let entry_version = plan.prepared.as_ref().unwrap()["versionId"]
        .as_str()
        .unwrap()
        .to_string();
    edit_plan(&h, &stuck, |p| {
        p["baseVersionId"] = json!("9-QmRestored");
        p["prepared"]["baseVersionId"] = json!("9-QmRestored");
    })
    .await;
    let config = h.state.config.read().await.clone();
    let deps = deps_of(&h, &config);
    let skew = Skew::default();
    let clock = skew.clock();
    skew.advance(600);
    assert_eq!(
        reconcile::reconcile_stalled(&deps, &clock).await.unwrap(),
        vec![(
            stuck.clone(),
            reconcile::Reconciled::Diverged { head: at.clone() }
        )]
    );
    let obs = h.plans().observation(&stuck).await.unwrap();
    assert_eq!(
        obs.host_version_id.as_deref(),
        Some(at.as_str()),
        "recorded"
    );

    // The host serves another log: refused, nothing signed or set aside.
    h.host()
        .serve_log(&record.mnemonic, "{\"versionId\":\"9-QmAhead\"}\n");
    let signed = signatures(&h).await;
    let refused = compromise_change(&h, &did, 3).await;
    assert!(
        matches!(refused, Err(append::ApplyError::App(AppError::Conflict(_)))),
        "{refused:?}"
    );
    assert_eq!(signatures(&h).await, signed, "nothing was signed");
    assert_eq!(h.head(&did).await.version_id, at);
    assert!(h.plans().get(&stuck).await.unwrap().is_some());

    // The host serves exactly the local log: it goes ahead.
    h.host()
        .serve_log(&record.mnemonic, &h.head(&did).await.log);
    let appended = compromise_change(&h, &did, 4).await.expect("not blocked");
    assert_eq!(appended.entry.base_version_id, at);
    assert_linear(&h, &did, Some(&entry_version)).await;
    assert!(h.plans().get(&stuck).await.unwrap().is_none());
    // Its base is in no log here, so it is never "moved past": kept, with
    // its keys, holding nothing.
    for _ in 0..2 {
        skew.advance(600);
        reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
    }
    assert_eq!(h.plans().quarantined().await.unwrap().len(), 1);
    assert!(!destroyed(&h, &successor).await);
}

/// #3240 state 3, VTI-KEY-182: a claimed change whose held entry this build
/// cannot read. The reconciler no longer errors on it every pass: it reports
/// it `Unreadable`, alerted, with what the host serves recorded. A revocation
/// for compromise goes ahead past it; the stuck change is quarantined, and its
/// keys are kept — its entry may still land.
#[tokio::test]
async fn a_compromise_revocation_proceeds_past_an_unreadable_entry_vti_key_182() {
    let h = H::hosted().await;
    let (did, at) = h.create().await;
    let (_, stuck) = stalled_with_entry(&h, &did, 1).await;
    let successor = successor_key(&h.plans().get(&stuck).await.unwrap().unwrap());
    edit_plan(&h, &stuck, |p| {
        p["prepared"] = json!({ "unreadable": true })
    })
    .await;
    let config = h.state.config.read().await.clone();
    let deps = deps_of(&h, &config);
    let skew = Skew::default();
    let clock = skew.clock();
    skew.advance(600);
    assert_eq!(
        reconcile::reconcile_stalled(&deps, &clock).await.unwrap(),
        vec![(
            stuck.clone(),
            reconcile::Reconciled::Unreadable {
                host_version_id: Some(at.clone())
            }
        )]
    );
    assert!(h.audit_text().await.contains(&format!(
        "previewId={stuck} outcome=unreadable hostVersionId={at}"
    )));
    let mut dry = h.change(&did, 2).await;
    dry["dryRun"] = json!(true);
    assert_ne!(h.call(dry).await["payload"]["outcome"], "preview");

    let appended = compromise_change(&h, &did, 3).await.expect("not blocked");
    assert_eq!(appended.entry.base_version_id, at);
    assert_linear(&h, &did, None).await;
    assert!(h.plans().get(&stuck).await.unwrap().is_none());
    for _ in 0..2 {
        skew.advance(600);
        reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
    }
    assert_eq!(h.plans().quarantined().await.unwrap().len(), 1);
    assert!(!destroyed(&h, &successor).await, "kept: it may still land");
}

/// #3240: each stuck state has an operator exit (`vta key-roles plans
/// discard`), on the evidence the module docs state, and the reconciler
/// records that evidence. Self-published, none needs a host.
#[tokio::test]
async fn each_stuck_state_has_an_operator_exit_3240() {
    use reconcile::{DiscardRefusal, Observation, discardable};
    let h = H::hosted().await;
    let (did, at) = h.create().await;
    let (_, stuck) = stalled_with_entry(&h, &did, 1).await;
    let mut plan = h.plans().get(&stuck).await.unwrap().unwrap();
    plan.state = vta_key_roles::plan::PlanState::Applying { since: 0 };
    let entry_version = plan.prepared.as_ref().unwrap()["versionId"]
        .as_str()
        .unwrap()
        .to_string();
    let head = h.head(&did).await;
    let now = affinidi_time::unix_seconds(crate::clock::now());
    let served = |v: &str| Observation {
        publish_attempts: 1,
        last_publish_at: Some(0),
        host_version_id: Some(v.to_string()),
        host_read_at: Some(now),
        alerted_at: None,
        step_up_held_at: None,
    };
    // 1. The host serves another version.
    assert_eq!(
        discardable(&plan, Some(&head), &served("9-QmElsewhere"), now, false),
        Ok(())
    );
    // 2. The base is missing from the local log (or ahead of it).
    let mut behind = plan.clone();
    behind.base_version_id = Some("9-QmRestored".into());
    behind.prepared.as_mut().unwrap()["baseVersionId"] = json!("9-QmRestored");
    assert_eq!(
        discardable(&behind, Some(&head), &served(&at), now, false),
        Ok(())
    );
    assert!(matches!(
        discardable(&behind, Some(&head), &Observation::default(), now, false),
        Err(DiscardRefusal::NoHostEvidence(_))
    ));
    assert_eq!(
        discardable(&behind, Some(&head), &served(&entry_version), now, false),
        Err(DiscardRefusal::EntryCommitted(entry_version.clone()))
    );
    // 3. The held entry is unreadable: only the host serving exactly the
    // local head is evidence.
    let mut unreadable = plan.clone();
    unreadable.prepared = Some(json!({ "unreadable": true }));
    assert_eq!(
        discardable(&unreadable, Some(&head), &served(&at), now, false),
        Ok(())
    );
    assert!(matches!(
        discardable(
            &unreadable,
            Some(&head),
            &served("9-QmElsewhere"),
            now,
            false
        ),
        Err(DiscardRefusal::NoHostEvidence(_))
    ));
    let mut unrecorded = served(&at);
    unrecorded.last_publish_at = None;
    assert!(matches!(
        discardable(&unreadable, Some(&head), &unrecorded, now, false),
        Err(DiscardRefusal::NoHostEvidence(_))
    ));
    // What can be read of it still counts: its entry in the local history.
    let mut half = plan.clone();
    half.prepared = Some(json!({ "versionId": at, "unknownMember": 1 }));
    assert_eq!(
        discardable(&half, Some(&head), &served(&at), now, false),
        Err(DiscardRefusal::EntryCommitted(at.clone()))
    );
    // Self-published: no host to read.
    let mut self_published = head.clone();
    self_published.record.server_id = "serverless".into();
    for p in [&behind, &unreadable] {
        assert_eq!(
            discardable(
                p,
                Some(&self_published),
                &Observation::default(),
                now,
                false
            ),
            Ok(())
        );
    }

    // End to end for the unreadable entry: the reconciler records the read,
    // and the discard quarantines it.
    edit_plan(&h, &stuck, |p| {
        p["prepared"] = json!({ "unreadable": true })
    })
    .await;
    let config = h.state.config.read().await.clone();
    let deps = deps_of(&h, &config);
    let skew = Skew::default();
    let clock = skew.clock();
    skew.advance(reconcile::DISCARD_QUIESCENCE_SECS + 1);
    reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
    skew.advance(crate::operations::did_webvh::key_roles::APPLY_LEASE_SECS);
    let discarded = reconcile::discard(
        &stores(&h),
        &stuck,
        "operator",
        "unreadable entry",
        skew.now(),
        false,
    )
    .await
    .unwrap();
    assert!(matches!(discarded, reconcile::Discarded::Quarantined(_)));
    // The identity changes again, routinely.
    let mut payload = h.change(&did, 2).await;
    payload["expectedVersionId"] = json!(at);
    h.update(UPDATE, payload).await;
}

/// #3242 review: a revocation for compromise that is refused sets nothing
/// aside. Refused as `VersionMovedPast` — the identity moved past the version
/// it was previewed on — it leaves the stuck change in flight, not
/// quarantined, its keys intact through the reconciler's passes.
#[tokio::test]
async fn a_refused_compromise_revocation_sets_nothing_aside() {
    let h = H::hosted().await;
    let (did, first) = h.create().await;
    let mut payload = h.change(&did, 1).await;
    payload["expectedVersionId"] = json!(first);
    h.update(UPDATE, payload).await;
    let (_, stuck) = stalled_with_entry(&h, &did, 1).await;
    let successor = successor_key(&h.plans().get(&stuck).await.unwrap().unwrap());

    let refused = compromise_change_on(&h, &did, 5, Some(&first)).await;
    assert!(
        matches!(
            refused,
            Err(append::ApplyError::Stale(
                vta_key_roles::plan::StaleReason::VersionMovedPast
            ))
        ),
        "{refused:?}"
    );
    let still = h.plans().get(&stuck).await.unwrap().expect("not set aside");
    assert!(still.holds_signed_entry());
    assert!(h.plans().quarantined().await.unwrap().is_empty());
    assert!(
        !h.audit_text().await.contains("reason=compromiseRevocation"),
        "nothing was set aside"
    );
    let config = h.state.config.read().await.clone();
    let deps = deps_of(&h, &config);
    let skew = Skew::default();
    let clock = skew.clock();
    for _ in 0..2 {
        skew.advance(600);
        reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
    }
    assert!(!destroyed(&h, &successor).await, "its keys are intact");
}

/// #3242 review: a change in flight whose entry is already in the local log,
/// but not at its head, is committed here: it is never quarantined (it would
/// be kept for ever, its keys never activated). The revocation is refused,
/// setting nothing aside.
#[tokio::test]
async fn a_change_whose_entry_the_log_holds_is_never_set_aside() {
    let h = H::hosted().await;
    let (did, first) = h.create().await;
    let mut payload = h.change(&did, 1).await;
    payload["expectedVersionId"] = json!(first);
    h.update(UPDATE, payload).await;
    let (_, stuck) = stalled_with_entry(&h, &did, 1).await;
    // Its entry, as far as it can be read, is the identity's first version.
    edit_plan(&h, &stuck, |p| p["prepared"]["versionId"] = json!(first)).await;
    let signed = signatures(&h).await;
    let refused = compromise_change(&h, &did, 5).await;
    assert!(
        matches!(refused, Err(append::ApplyError::App(AppError::Conflict(_)))),
        "{refused:?}"
    );
    assert_eq!(signatures(&h).await, signed, "nothing was signed");
    assert!(h.plans().get(&stuck).await.unwrap().is_some());
    assert!(h.plans().quarantined().await.unwrap().is_empty());
}

// ---- #3242 re-review: the set-aside's undo, and the stale copy ----

/// A change claimed for `did` that signed nothing — the plan the quarantine
/// rules would destroy the keys of (`(_, None)`) — as its `previewId`.
async fn claimed_unsigned(h: &H, did: &str, at: &str) -> String {
    let apply = h.approved(h.change(did, 1).await).await;
    let preview_id = apply["previewId"].as_str().unwrap().to_string();
    let digest = request_digest(UPDATE, &apply).unwrap();
    h.plans()
        .claim(
            &preview_id,
            &ApplyRequest {
                type_uri: UPDATE,
                caller: &h.admin,
                request_digest: &digest,
                current_version_id: Some(at),
            },
            affinidi_time::unix_seconds(crate::clock::now()),
        )
        .await
        .unwrap();
    preview_id
}

/// The outstanding-plan rows (`open:`), as stored.
async fn open_rows(h: &H) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    let mut rows = Vec::new();
    for key in h
        .state
        .dids_plans_ks
        .prefix_keys(b"open:".to_vec())
        .await
        .unwrap()
    {
        let value = h.state.dids_plans_ks.get_raw(key.clone()).await.unwrap();
        rows.push((key, value));
    }
    rows
}

/// An audit trail that refuses every write and, as it does, occupies `jam`
/// with a row no build reads as a plan: the storage failure that keeps a
/// quarantined plan from being put back.
struct Jamming {
    ks: vti_common::store::KeyspaceHandle,
    jam: String,
}

#[async_trait::async_trait]
impl vta_audit::AuditSink for Jamming {
    async fn record(
        &self,
        _entry: &vta_sdk::protocols::audit_management::list::AuditLogEntry,
    ) -> Result<(), AppError> {
        self.ks
            .insert_raw(self.jam.clone(), b"jammed".to_vec())
            .await?;
        Err(AppError::Internal("audit down".into()))
    }
}

/// #3242 re-review: a set-aside whose audit row cannot be written is undone;
/// a plan the undo cannot put back is kept quarantined, marked as set aside
/// for the revocation, and its keys are never destroyed — though it signed
/// nothing, the case the quarantine rules otherwise destroy at once. The
/// reconciler keeps it while it still cannot be put back, and puts it back,
/// exactly as it was, once it can.
#[tokio::test]
async fn a_set_aside_the_undo_cannot_put_back_keeps_its_keys_until_the_reconciler_does() {
    let h = H::new().await;
    let (did, at) = h.create().await;
    let stuck = claimed_unsigned(&h, &did, &at).await;
    let plan = h.plans().get(&stuck).await.unwrap().unwrap();
    let successor = successor_key(&plan);
    let rows = open_rows(&h).await;
    assert!(!rows.is_empty());
    let own = "pv_revocation_not_held_000";

    let config = h.state.config.read().await.clone();
    let sink: vta_audit::SharedAuditSink = std::sync::Arc::new(Jamming {
        ks: h.state.dids_plans_ks.clone(),
        jam: format!("plan:{stuck}"),
    });
    let mut deps = deps_of(&h, &config);
    deps.audit = &sink;
    let head = h.head(&did).await;
    let clearance = reconcile::prepare_for_compromise(&deps, &head, own)
        .await
        .unwrap();
    let refused =
        reconcile::set_aside_for_compromise(&deps, &head, own, &h.admin, "test", clearance).await;
    assert!(
        matches!(&refused, Err(AppError::Internal(m)) if m.contains(&stuck)),
        "{refused:?}"
    );
    assert_eq!(
        h.plans().set_aside_for(&stuck).await.unwrap().as_deref(),
        Some(own),
        "kept, marked as owed an undo"
    );
    assert_eq!(
        h.plans().get_quarantined(&stuck).await.unwrap().as_ref(),
        Some(&plan)
    );

    // Still jammed: kept with its keys, pass after pass.
    let deps = deps_of(&h, &config);
    let skew = Skew::default();
    let clock = skew.clock();
    for _ in 0..2 {
        skew.advance(600);
        let done = reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
        assert!(done.is_empty(), "{done:?}");
    }
    assert!(!destroyed(&h, &successor).await, "never destroyed");

    // Unjammed: put back, as it was.
    h.state
        .dids_plans_ks
        .remove(format!("plan:{stuck}"))
        .await
        .unwrap();
    skew.advance(600);
    let done = reconcile::reconcile_stalled(&deps, &clock).await.unwrap();
    assert_eq!(
        done.first(),
        Some(&(
            stuck.clone(),
            reconcile::Reconciled::Restored {
                superseded_by: own.into()
            }
        )),
        "{done:?}"
    );
    assert!(h.plans().get_quarantined(&stuck).await.unwrap().is_none());
    assert!(h.plans().set_aside_for(&stuck).await.unwrap().is_none());
    assert!(!destroyed(&h, &successor).await);
    assert_eq!(
        open_rows(&h).await,
        rows,
        "its outstanding-plan rows are back"
    );
}

/// #3242 re-review: a set-aside the revocation's own undo puts back is exact
/// — the plan, its outstanding-plan rows, and what was recorded of it.
#[tokio::test]
async fn an_undone_set_aside_puts_the_plan_back_exactly() {
    let h = H::new().await;
    let (did, at) = h.create().await;
    let stuck = claimed_unsigned(&h, &did, &at).await;
    let plan = h.plans().get(&stuck).await.unwrap().unwrap();
    let rows = open_rows(&h).await;
    let now = affinidi_time::unix_seconds(crate::clock::now());
    let obs = h.plans().record_publish_attempt(&stuck, now).await.unwrap();
    let own = "pv_revocation_not_held_001";

    let config = h.state.config.read().await.clone();
    let deps = deps_of(&h, &config);
    let head = h.head(&did).await;
    let clearance = reconcile::prepare_for_compromise(&deps, &head, own)
        .await
        .unwrap();
    let set_aside =
        reconcile::set_aside_for_compromise(&deps, &head, own, &h.admin, "test", clearance)
            .await
            .unwrap();
    assert_eq!(set_aside, vec![plan.clone()]);
    assert!(open_rows(&h).await.is_empty(), "unindexed while set aside");
    // The sweep, which runs without the lock, keeps what was recorded of a
    // quarantined plan.
    crate::operations::dids::plans::sweep(
        &h.state.dids_plans_ks,
        &h.state.keys_ks,
        &h.state.audit_sink,
        now,
    )
    .await
    .unwrap();
    assert_eq!(h.plans().observation(&stuck).await.unwrap(), obs);

    reconcile::undo_set_aside(&deps, &h.plans(), &set_aside, &did, own, &h.admin, "test")
        .await
        .unwrap();
    assert_eq!(h.plans().get(&stuck).await.unwrap().as_ref(), Some(&plan));
    assert_eq!(open_rows(&h).await, rows);
    assert_eq!(h.plans().observation(&stuck).await.unwrap(), obs);
    assert!(h.plans().set_aside_for(&stuck).await.unwrap().is_none());
    // A routine change is held by it again (`rotationInProgress`).
    let mut dry = h.change(&did, 2).await;
    dry["dryRun"] = json!(true);
    assert_ne!(h.call(dry).await["payload"]["outcome"], "preview");
}

/// #3242 re-review: the reconciler lists the quarantined plans before it
/// takes an identity's update lock. A plan put back in between — an undone
/// set-aside or discard — is judged as it is under the lock, not from the
/// copy listed: it is not quarantined, and nothing of it is destroyed.
#[tokio::test]
async fn a_quarantined_plan_put_back_before_the_lock_is_not_destroyed() {
    let h = H::new().await;
    let (did, at) = h.create().await;
    let stuck = claimed_unsigned(&h, &did, &at).await;
    let plan = h.plans().get(&stuck).await.unwrap().unwrap();
    let successor = successor_key(&plan);
    assert!(h.plans().quarantine(&plan).await.unwrap());
    let listed = h.plans().quarantined().await.unwrap();
    assert_eq!(listed, vec![plan.clone()]);
    // Put back while the reconciler waited for the lock.
    h.plans().unquarantine(&plan).await.unwrap();

    let config = h.state.config.read().await.clone();
    let deps = deps_of(&h, &config);
    let skew = Skew::default();
    let settled = reconcile::settle_quarantined(&deps, &listed[0], &skew.clock())
        .await
        .unwrap();
    assert_eq!(settled, None);
    assert!(!destroyed(&h, &successor).await, "its keys are intact");
    assert_eq!(h.plans().get(&stuck).await.unwrap().as_ref(), Some(&plan));
}

/// #3244 fourth review, should-fix 3 (a), and #3252 review, should-fix 2: a
/// pending retirement whose plan is gone, on a key the restored (stale) head
/// still lists, is never lifted by what the host serves. A host publishing
/// past the local head may hold the entry removing the key; a withholding
/// host serving exactly the stale log may hold it too, and publish it later.
/// The mark stays, its key refused, until an operator lifts it.
#[tokio::test]
async fn an_orphaned_mark_on_a_listed_key_is_kept_whatever_the_host_serves() {
    use crate::operations::did_webvh::key_role_reconcile::{
        MarkResolution, resolve_orphaned_marks,
    };
    use crate::operations::dids::role_keys::{RetirementMark, retirement_pending};
    let h = H::hosted().await;
    let (did, _) = h.create().await;
    // The restored head, older than an entry the plan published.
    let head = h.head(&did).await;
    let vm = head.document["verificationMethod"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let key_id = if vm.starts_with('#') {
        format!("{did}{vm}")
    } else {
        vm
    };
    h.state
        .keys_ks
        .insert(
            format!("retire_pending:{key_id}"),
            &RetirementMark {
                preview_id: "pv_restored".into(),
                did: did.clone(),
                marked_at: None,
                also: Vec::new(),
            },
        )
        .await
        .unwrap();
    let slot = head.record.mnemonic.clone();
    let config = h.state.config.read().await.clone();
    let deps = deps_of(&h, &config);

    // The host publishes an entry past the restored head.
    let past = format!(
        "{}\n{}\n",
        head.log.trim_end(),
        json!({ "versionId": "99-zpast", "state": {} })
    );
    h.host().serve_log_late(&slot, &past);
    let resolved = resolve_orphaned_marks(&deps, "test").await.unwrap();
    assert_eq!(resolved, vec![(key_id.clone(), MarkResolution::Kept)]);
    assert!(retirement_pending(&h.state.keys_ks, &key_id).await.unwrap());

    // A withholding host serves exactly the stale log: still kept.
    h.host().serve_log_late(&slot, &head.log);
    let resolved = resolve_orphaned_marks(&deps, "test").await.unwrap();
    assert_eq!(resolved, vec![(key_id.clone(), MarkResolution::Kept)]);
    assert!(retirement_pending(&h.state.keys_ks, &key_id).await.unwrap());
}
