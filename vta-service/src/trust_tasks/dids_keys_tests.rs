//! `vta/dids/keys/list/1.1` end to end through its handler, over an identity
//! `vta/dids/create/1.3` created (key-roles plan, step 8; CONVENTIONS §7, §11).

use std::sync::Arc;

use affinidi_data_integrity::crypto_suites::CryptoSuite;
use affinidi_data_integrity::{DataIntegrityProof, prepare_sign_input};
use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
use affinidi_tdk::secrets_resolver::secrets::Secret;
use didwebvh_rs::create::{CreateDIDConfig, create_did};
use didwebvh_rs::log_entry::LogEntryMethods;
use didwebvh_rs::parameters::Parameters as WebVHParameters;
use ed25519_dalek::{Signer, SigningKey};
use multibase::Base;
use serde_json::{Value, json};
use trust_tasks_rs::Proof;
use vta_sdk::specs::vta::dids::keys::list::v1_2 as spec;

use super::*;
use crate::acl::Role;

const CREATE: &str = "https://trusttasks.org/spec/vta/dids/create/1.4";
const LIST: &str = "https://trusttasks.org/spec/vta/dids/keys/list/1.2";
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
        let sk = SigningKey::from_bytes(&[0x61; 32]);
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

    async fn create_call(&self, payload: Value) -> Value {
        let out = super::super::dids_create::handle_create(
            &self.state,
            &self.admin(),
            doc_with(&self.admin, CREATE, payload),
        )
        .await;
        body(&out)
    }

    /// A level-2 key-role identity, created by `vta/dids/create/1.4` through
    /// its preview, its plan-bound step-up and its apply, self-published.
    /// Returns the DID and the applied response.
    async fn create(&self) -> (String, Value) {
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
        let b = self.create_call(dry).await;
        let preview_id = b["payload"]["preview"]["previewId"]
            .as_str()
            .unwrap_or_else(|| panic!("{b}"))
            .to_string();
        let mut apply = payload;
        apply["previewId"] = json!(preview_id);
        let held = self.create_call(apply.clone()).await;
        let hint = held["payload"]["expects"][0]["hint"].clone();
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
        let b = self.create_call(apply).await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        (
            b["payload"]["did"].as_str().unwrap().to_string(),
            b["payload"].clone(),
        )
    }

    async fn list_as(&self, auth: &AuthClaims, payload: Value) -> (axum::http::StatusCode, Value) {
        let out = handle_keys_list(&self.state, auth, doc_with(&auth.did, LIST, payload)).await;
        (out.status, body(&out))
    }
}

#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
fn conforms(r: &Value) {
    serde_json::from_value::<spec::Response>(r.clone())
        .unwrap_or_else(|e| panic!("not a vta/dids/keys/list/1.2 response: {e}\n{r:#}"));
}

fn role<'a>(r: &'a Value, name: &str) -> &'a Value {
    r["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["role"] == name)
        .unwrap_or_else(|| panic!("no {name} in {r:#}"))
}

#[tokio::test]
async fn an_administrator_sees_the_custody_projection_conventions_7_11() {
    let h = H::new().await;
    let (did, applied) = h.create().await;
    let (status, b) = h.list_as(&h.admin(), json!({ "did": did })).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{b}");
    let r = &b["payload"];
    conforms(r);
    assert_eq!(r["projection"], "custody");
    assert_eq!(r["method"], "webvh");
    assert_eq!(r["versionId"], applied["newVersionId"]);
    // VTI-KEY-199: the level a verifier would establish.
    assert_eq!(r["assuranceLevel"], 2);
    // Every role, including one with no keys.
    assert_eq!(r["roles"].as_array().unwrap().len(), 5);
    assert_eq!(role(r, "authenticator")["keys"], json!([]));

    // The listing agrees with what the creation applied, key for key.
    for created in applied["keys"].as_array().unwrap() {
        let listed = role(r, created["role"].as_str().unwrap())["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| {
                k["publicKeyMultibase"] == created["publicKeyMultibase"]
                    && k["commitment"] == created["commitment"]
            })
            .unwrap_or_else(|| panic!("{created} not listed in {r:#}"));
        assert_eq!(listed["state"], created["state"], "{listed}");
        assert_eq!(listed["custody"]["keyId"], created["custody"]["keyId"]);
        assert_eq!(
            listed["custody"]["neverExportable"],
            created["custody"]["neverExportable"]
        );
        assert_eq!(listed["custody"]["inBackups"], true);
        assert_eq!(listed["custody"]["origin"], "derived");
        assert_eq!(listed["publishedInVersionId"], applied["newVersionId"]);
    }

    let update = role(r, "update");
    // Level 2 commits no recovery key (CONVENTIONS §3.4.1).
    assert_eq!(update["recoveryCommitted"], false);
    assert_eq!(update["relationships"], json!([]));
    let committed = update["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["state"] == "committed")
        .unwrap();
    // A commitment does not reveal its key, in either projection.
    assert!(committed.get("publicKeyMultibase").is_none());
    assert!(committed.get("verificationMethod").is_none());

    // includeHistory: present exactly when asked, and no rotation yet.
    let (_, b) = h
        .list_as(&h.admin(), json!({ "did": did, "includeHistory": true }))
        .await;
    conforms(&b["payload"]);
    assert_eq!(b["payload"]["rotations"], json!([]));
    assert!(r.get("rotations").is_none());
}

#[tokio::test]
async fn any_role_reaching_the_context_sees_only_the_public_projection_conventions_11() {
    let h = H::new().await;
    let (did, _) = h.create().await;
    let reader = auth_as("did:key:z6MkReader", Role::Reader, &[CONTEXT]);
    let (status, b) = h
        .list_as(
            &reader,
            json!({ "did": did, "roles": ["attestation", "update"] }),
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{b}");
    let r = &b["payload"];
    conforms(r);
    assert_eq!(r["projection"], "public");
    assert_eq!(r["roles"].as_array().unwrap().len(), 2);
    let text = r.to_string();
    for withheld in ["custody", "label", "keyId", "\"pending\""] {
        assert!(!text.contains(withheld), "{withheld} in {text}");
    }
}

#[tokio::test]
async fn an_unreachable_or_unknown_identity_is_not_found_conventions_7() {
    let h = H::new().await;
    let (did, _) = h.create().await;
    let outsider = auth_as("did:key:z6MkOutsider", Role::Admin, &["other"]);
    let (_, b) = h.list_as(&outsider, json!({ "did": did })).await;
    assert_eq!(code(&b), "vta/dids:notFound", "{b}");
    let (_, unknown) = h
        .list_as(
            &h.admin(),
            json!({ "did": "did:webvh:QmNothing:nowhere.example" }),
        )
        .await;
    // Alike: the refusal does not confirm the VTA holds the identity.
    assert_eq!(code(&unknown), "vta/dids:notFound", "{unknown}");

    // The refusal is audited (CONVENTIONS §12).
    let rows = h.state.audit_ks.prefix_iter_raw("").await.unwrap();
    let text: String = rows
        .iter()
        .map(|(_, raw)| String::from_utf8_lossy(raw).into_owned())
        .collect();
    assert!(
        text.contains("did.keys.list") && text.contains("code=vta/dids:notFound"),
        "no did.keys.list refusal in the audit trail"
    );
}

#[tokio::test]
async fn the_monitor_role_reads_no_keys() {
    let h = H::new().await;
    let (did, _) = h.create().await;
    let monitor = auth_as("did:key:z6MkMonitor", Role::Monitor, &[CONTEXT]);
    let (_, b) = h.list_as(&monitor, json!({ "did": did })).await;
    // It reaches the context, so it is told the identity exists and refused
    // the cell this VTA narrows (CONVENTIONS §7: a VTA MAY narrow any cell).
    assert_eq!(code(&b), "permissionDenied", "{b}");
}

/// A level-1 did:webvh this VTA holds: one Ed25519 key in `authentication`
/// and `assertionMethod`, which also holds the update authority.
async fn level_one(state: &AppState) -> String {
    let mut secret = Secret::generate_ed25519(None, Some(&[0x51; 32]));
    let mb = secret.get_public_keymultibase().unwrap();
    secret.id = format!("did:key:{mb}#{mb}");
    let document = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": "{DID}",
        "verificationMethod": [{ "id": "{DID}#key-0", "type": "Multikey",
            "controller": "{DID}", "publicKeyMultibase": mb }],
        "authentication": ["{DID}#key-0"],
        "assertionMethod": ["{DID}#key-0"],
    });
    let config = CreateDIDConfig::builder()
        .address("https://legacy.example/")
        .authorization_key(secret)
        .did_document(document)
        .parameters(WebVHParameters {
            update_keys: Some(Arc::new(vec![mb.clone().into()])),
            portable: Some(false),
            ..Default::default()
        })
        .also_known_as_scid(false)
        .build()
        .unwrap();
    let created = create_did(config).await.unwrap();
    let did = created.did().to_string();
    let now = chrono::Utc::now();
    vta_webvh::webvh_store::store_did(
        &state.webvh_ks,
        &vta_sdk::webvh::WebvhDidRecord {
            did: did.clone(),
            server_id: "serverless".into(),
            mnemonic: String::new(),
            scid: created
                .log_entry()
                .get_scid()
                .unwrap_or_default()
                .to_string(),
            context_id: CONTEXT.into(),
            portable: false,
            log_entry_count: 1,
            pre_rotation_count: 0,
            next_fragment_id: 1,
            created_at: std::time::SystemTime::from(now),
            updated_at: std::time::SystemTime::from(now),
        },
    )
    .await
    .unwrap();
    let line = serde_json::to_string(created.log_entry()).unwrap();
    vta_webvh::webvh_store::store_did_log(&state.webvh_ks, &did, &format!("{line}\n"))
        .await
        .unwrap();
    did
}

#[tokio::test]
async fn a_level_one_identity_is_not_a_key_role_identity_conventions_3_1() {
    let h = H::new().await;
    let did = level_one(&h.state).await;
    let (_, b) = h.list_as(&h.admin(), json!({ "did": did })).await;
    assert_eq!(code(&b), "vta/dids:notKeyRoleIdentity", "{b}");
    // Worded as the instruction CONVENTIONS §3.1 fixes, not a failure to retry.
    assert!(
        b["payload"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("dids upgrade"),
        "{b}"
    );
}

#[tokio::test]
async fn an_identity_under_an_ineligible_method_is_refused_vti_key_171() {
    let h = H::new().await;
    // A did:key this VTA minted and holds: ineligible by construction
    // (CONVENTIONS §3.2: criteria 1 – 6).
    let mb = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    let did = format!("did:key:{mb}");
    let now = chrono::Utc::now();
    let record = vta_sdk::keys::KeyRecord {
        owner: None,
        owner_handle: None,
        key_id: format!("{did}#{mb}"),
        derivation_path: "m/26'/2'/0'/9'".into(),
        key_type: vta_sdk::keys::KeyType::Ed25519,
        status: vta_sdk::keys::KeyStatus::Active,
        public_key: mb.into(),
        label: None,
        context_id: Some(CONTEXT.into()),
        seed_id: Some(0),
        exportable: None,
        origin: vta_sdk::keys::KeyOrigin::Derived,
        purpose: None,
        created_at: std::time::SystemTime::from(now),
        updated_at: std::time::SystemTime::from(now),
    };
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&record.key_id), &record)
        .await
        .unwrap();
    let (_, b) = h.list_as(&h.admin(), json!({ "did": did })).await;
    assert_eq!(code(&b), "vta/dids:methodNotEligible", "{b}");
    assert_eq!(
        b["payload"]["details"]["missing"],
        json!([1, 2, 3, 4, 5, 6]),
        "{b}"
    );
}
