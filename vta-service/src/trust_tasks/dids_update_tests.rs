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
        session_id: "sess".into(),
        access_expires_at: 0,
        issued_at: 0,
        amr: vec![],
        acr: String::new(),
    }
}

fn doc_with(caller: &str, type_uri: &str, payload: Value) -> TrustTask<Value> {
    serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuedAt": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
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
    doc.proof = Some(serde_json::from_value::<Proof>(serde_json::to_value(&di).unwrap()).unwrap());
    doc
}

struct H {
    state: AppState,
    _dir: tempfile::TempDir,
    sk: SigningKey,
    admin: String,
}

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
        }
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

    /// A level-2 key-role identity, created by `vta/dids/create/1.3`,
    /// self-published. Returns its DID and the version it is at.
    async fn create(&self) -> (String, String) {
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
            "methodParameters": { "url": "https://vtc.example/" },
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

    /// The identity's document as it stands, through a dry run.
    async fn document(&self, did: &str) -> Value {
        let b = self
            .call(json!({ "did": did, "methodParameters": { "ttlSeconds": 61 }, "dryRun": true }))
            .await;
        b["payload"]["preview"]["document"].clone()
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
    let applied = h
        .update(
            UPDATE_1_1,
            json!({ "did": did, "methodParameters": { "ttlSeconds": 120 }, "expectedVersionId": at }),
        )
        .await;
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
    let b = h
        .call(json!({
            "did": did,
            "methodParameters": { "ttlSeconds": 120 },
            "expectedVersionId": "1-QmNotTheHead",
        }))
        .await;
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
    let payload = json!({ "did": did, "methodParameters": { "ttlSeconds": 120 } });
    let outsider = auth_as("did:key:z6MkOutsider", Role::Admin, &["other"]);
    let b = h.call_as(&outsider, UPDATE, payload.clone()).await;
    assert_eq!(code(&b), "vta/dids:notFound", "{b}");
    let unknown = h
        .call(json!({ "did": "did:webvh:QmNothing:nowhere.example", "methodParameters": { "ttlSeconds": 120 } }))
        .await;
    assert_eq!(code(&unknown), "vta/dids:notFound", "{unknown}");
    let reader = auth_as("did:key:z6MkReader", Role::Reader, &[CONTEXT]);
    let b = h.call_as(&reader, UPDATE, payload).await;
    assert_eq!(code(&b), "permissionDenied", "{b}");
    assert!(h.audit_text().await.contains("code=vta/dids:notFound"));
}

#[tokio::test]
async fn a_preview_of_an_identity_that_moved_is_stale() {
    let h = H::new().await;
    let (did, at) = h.create().await;
    // Previewed and approved, then the identity moves (another caller's
    // change), then the first is applied.
    let first = json!({ "did": did, "methodParameters": { "ttlSeconds": 120 } });
    let b = h.call(first.clone()).await;
    let mut apply = first;
    apply["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let held = h.call(apply.clone()).await;
    h.approve(&held).await;

    let other_sk = SigningKey::from_bytes(&[0x63; 32]);
    let other = H {
        state: h.state.clone(),
        _dir: tempfile::tempdir().unwrap(),
        admin: did_key(&other_sk).0,
        sk: other_sk,
    };
    other
        .update(
            UPDATE,
            json!({ "did": did, "methodParameters": { "ttlSeconds": 240 }, "expectedVersionId": at }),
        )
        .await;

    let b = h.call(apply).await;
    assert_eq!(code(&b), "vta/dids:previewStale", "{b}");
}

#[tokio::test]
async fn an_interrupted_apply_is_resumed_and_blocks_every_other_change_r2_1() {
    let h = H::new().await;
    let (did, at) = h.create().await;
    let payload = json!({ "did": did, "methodParameters": { "ttlSeconds": 120 } });
    let b = h.call(payload.clone()).await;
    let preview_id = b["payload"]["expects"][0]["hint"]["preview"]["previewId"]
        .as_str()
        .unwrap()
        .to_string();
    let mut apply = payload;
    apply["previewId"] = json!(preview_id);
    let held = h.call(apply.clone()).await;
    h.approve(&held).await;

    // A claim whose apply died before it got anywhere, older than the lease.
    let plans = PlanStore::new(&h.state.dids_plans_ks);
    let digest = request_digest(UPDATE, &apply).unwrap();
    let then = chrono::Utc::now().timestamp() - 600;
    plans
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
    let other = h
        .call(json!({ "did": did, "methodParameters": { "ttlSeconds": 300 } }))
        .await;
    assert_eq!(other["payload"]["details"]["reason"], "conflict", "{other}");

    // The same request resumes it.
    let b = h.call(apply.clone()).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
    // Spent: sending it again appends nothing.
    let again = h.call(apply).await;
    assert_eq!(code(&again), "vta/dids:previewStale", "{again}");
    // And the identity is free again.
    let b = h
        .call(json!({ "did": did, "methodParameters": { "ttlSeconds": 300 }, "dryRun": true }))
        .await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
}

#[tokio::test]
async fn a_claim_within_its_lease_is_not_resumed() {
    let h = H::new().await;
    let (did, at) = h.create().await;
    let payload = json!({ "did": did, "methodParameters": { "ttlSeconds": 120 } });
    let b = h.call(payload.clone()).await;
    let preview_id = b["payload"]["expects"][0]["hint"]["preview"]["previewId"]
        .as_str()
        .unwrap()
        .to_string();
    let mut apply = payload;
    apply["previewId"] = json!(preview_id);
    let held = h.call(apply.clone()).await;
    h.approve(&held).await;
    let digest = request_digest(UPDATE, &apply).unwrap();
    PlanStore::new(&h.state.dids_plans_ks)
        .claim(
            &preview_id,
            &ApplyRequest {
                type_uri: UPDATE,
                caller: &h.admin,
                request_digest: &digest,
                current_version_id: Some(&at),
            },
            chrono::Utc::now().timestamp(),
        )
        .await
        .unwrap();
    let b = h.call(apply).await;
    assert_eq!(b["payload"]["details"]["reason"], "conflict", "{b}");
}
