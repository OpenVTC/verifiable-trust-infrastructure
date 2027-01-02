//! `vta/dids/keys/add/1.1` and `1.2` end to end through the handler, over an
//! identity `vta/dids/create/1.3` created (key-roles plan, step 8c;
//! `vta/dids/keys/add/1.2`, *Conformance*; CONVENTIONS §2, §6, §7, §12, §14).

use affinidi_data_integrity::crypto_suites::CryptoSuite;
use affinidi_data_integrity::{DataIntegrityProof, prepare_sign_input};
use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
use ed25519_dalek::{Signer, SigningKey};
use multibase::Base;
use serde_json::{Value, json};
use trust_tasks_rs::Proof;
use vta_sdk::keys::{KeyPurpose, KeyRecord};

use super::*;
use crate::acl::Role;
use crate::operations::did_webvh::key_role_append::read_head;

const CREATE: &str = "https://trusttasks.org/spec/vta/dids/create/1.3";
const ADD: &str = "https://trusttasks.org/spec/vta/dids/keys/add/1.2";
const ADD_1_1: &str = "https://trusttasks.org/spec/vta/dids/keys/add/1.1";
const ADD_1_3: &str = "https://trusttasks.org/spec/vta/dids/keys/add/1.3";
const UPDATE: &str = "https://trusttasks.org/spec/vta/dids/update/1.2";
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

/// One caller: its key (to answer its own step-ups) and its ACL claims.
struct Caller {
    sk: SigningKey,
    auth: AuthClaims,
}

impl Caller {
    /// A super-admin: an admin unrestricted in context.
    fn super_admin() -> Self {
        let sk = SigningKey::from_bytes(&[0x72; 32]);
        let did = did_key(&sk).0;
        Self {
            auth: auth_as(&did, Role::Admin, &[]),
            sk,
        }
    }

    /// An admin of [`CONTEXT`] only.
    fn context_admin() -> Self {
        let sk = SigningKey::from_bytes(&[0x73; 32]);
        let did = did_key(&sk).0;
        Self {
            auth: auth_as(&did, Role::Admin, &[CONTEXT]),
            sk,
        }
    }
}

struct H {
    state: AppState,
    _dir: tempfile::TempDir,
}

impl H {
    async fn new() -> Self {
        let (mut state, dir) = crate::test_support::build_signing_test_app_state().await;
        state.did_resolver = Some(
            DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .unwrap(),
        );
        crate::contexts::create_context(&state.contexts_ks, CONTEXT, "VTC")
            .await
            .unwrap();
        Self { state, _dir: dir }
    }

    async fn approve(&self, caller: &Caller, held: &Value) {
        let hint = held["payload"]["expects"][0]["hint"].clone();
        assert!(hint["challenge"].is_string(), "not a step-up hold: {held}");
        let out = super::super::step_up::handle_approve_response(
            &self.state,
            &caller.auth,
            answer_doc(
                &caller.sk,
                json!({
                    "subject": caller.auth.did,
                    "challenge": hint["challenge"],
                    "decision": "approved",
                }),
            ),
        )
        .await;
        assert_eq!(body(&out)["payload"]["status"], "recorded");
    }

    /// A level-2 key-role identity, self-published; its DID and version.
    async fn create(&self, caller: &Caller) -> (String, String) {
        let call = |payload: Value| async {
            body(
                &super::super::dids_create::handle_create(
                    &self.state,
                    &caller.auth,
                    doc_with(&caller.auth.did, CREATE, payload),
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
        self.approve(caller, &held).await;
        let b = call(apply).await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        (
            b["payload"]["did"].as_str().unwrap().to_string(),
            b["payload"]["newVersionId"].as_str().unwrap().to_string(),
        )
    }

    async fn call(&self, caller: &Caller, type_uri: &str, payload: Value) -> Value {
        body(
            &handle_keys_add(
                &self.state,
                &caller.auth,
                doc_with(&caller.auth.did, type_uri, payload),
            )
            .await,
        )
    }

    /// Preview, hold, approve and apply `payload`; the applied response.
    async fn add(&self, caller: &Caller, type_uri: &str, payload: Value) -> Value {
        let b = self.call(caller, type_uri, payload.clone()).await;
        assert_eq!(
            b["payload"]["expects"][0]["hint"]["outcome"], "preview",
            "{b}"
        );
        let mut apply = payload;
        apply["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
        let held = self.call(caller, type_uri, apply.clone()).await;
        self.approve(caller, &held).await;
        let b = self.call(caller, type_uri, apply).await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        b["payload"].clone()
    }

    async fn document(&self, did: &str) -> Value {
        read_head(&self.state.webvh_ks, did)
            .await
            .unwrap()
            .unwrap()
            .document
    }

    async fn list(&self, caller: &Caller, payload: Value) -> Value {
        let out = super::super::dids_keys::handle_keys_list(
            &self.state,
            &caller.auth,
            doc_with(&caller.auth.did, LIST, payload),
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

/// `doc` with a service added, so an update has something to change.
fn with_site(mut doc: Value) -> Value {
    let did = doc["id"].as_str().unwrap().to_string();
    doc["service"] = json!([{
        "id": format!("{did}#site"),
        "type": "LinkedDomains",
        "serviceEndpoint": "https://vtc.example/",
    }]);
    doc
}

fn role_keys<'a>(listing: &'a Value, role: &str) -> &'a Vec<Value> {
    listing["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["role"] == role)
        .unwrap()["keys"]
        .as_array()
        .unwrap()
}

/// VTI-KEY-103, CONVENTIONS §14: a post-quantum attestation key joins beside
/// the classical one, by one entry that also moves the update key; the preview
/// names every change (VTI-KEY-180); the key is minted at preview, published
/// in exactly its role, and recorded with its custodian record and purpose on
/// activation.
#[tokio::test]
async fn an_ml_dsa_attestation_key_joins_beside_the_classical_one_vti_key_103() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, at) = h.create(&sa).await;
    let payload = json!({
        "did": did,
        "role": "attestation",
        "keyType": "mldsa44",
        "label": "post-quantum seal",
        "expectedVersionId": at,
    });

    let mut dry = payload.clone();
    dry["dryRun"] = json!(true);
    let b = h.call(&sa, ADD, dry).await;
    let preview = &b["payload"]["preview"];
    let ops: Vec<&str> = preview["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["op"].as_str().unwrap())
        .collect();
    assert_eq!(ops, ["addKey", "rotateUpdateKey", "commitUpdateKey"], "{b}");
    assert_eq!(preview["updateKeyRotates"], true);
    let added_vm = preview["changes"][0]["verificationMethod"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        preview["document"]["assertionMethod"]
            .as_array()
            .unwrap()
            .contains(&json!(added_vm))
    );
    assert_eq!(b["payload"]["keys"][0]["state"], "pending");
    assert_eq!(b["payload"]["keys"][1]["state"], "committed");
    // The label is custody data: never in the preview.
    assert!(!b.to_string().contains("post-quantum seal"));

    let applied = h.add(&sa, ADD, payload).await;
    assert!(
        applied["newVersionId"].as_str().unwrap().starts_with("2-"),
        "{applied}"
    );
    assert_eq!(applied["keys"][0]["state"], "active");
    // Minted afresh by the apply's own preview (the dry run's plan was
    // superseded, and its key is destroyed with it).
    let added_vm = applied["keys"][0]["verificationMethod"]
        .as_str()
        .unwrap()
        .to_string();

    // Published in its role, beside the Ed25519 key.
    let doc = h.document(&did).await;
    assert_eq!(
        doc["keyRoles"]["attestation"]
            .as_array()
            .unwrap()
            .last()
            .unwrap(),
        added_vm.as_str()
    );
    let listing = h
        .list(&sa, json!({ "did": did, "roles": ["attestation"] }))
        .await;
    let keys = role_keys(&listing, "attestation");
    let last = keys.last().unwrap();
    assert_eq!(last["verificationMethod"], added_vm.as_str(), "{listing:#}");
    assert_eq!(last["keyType"], "mldsa44");
    assert_eq!(last["label"], "post-quantum seal");
    assert_eq!(last["custody"]["neverExportable"], true);

    // Its key record: the identity's verification method, its role bound.
    let record: KeyRecord = h
        .state
        .keys_ks
        .get(crate::keys::store_key(&added_vm))
        .await
        .unwrap()
        .expect("the added key is recorded");
    assert_eq!(record.purpose, Some(KeyPurpose::DidVerificationMethod));
    let binding = crate::operations::dids::role_keys::binding(&h.state.keys_ks, &added_vm)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(binding.role, "attestation");

    // The successor was recorded too: the identity changes again.
    let again = h
        .add(
            &sa,
            ADD,
            json!({ "did": did, "role": "operational", "keyType": "ed25519" }),
        )
        .await;
    assert!(again["newVersionId"].as_str().unwrap().starts_with("3-"));

    let text = h.audit_text().await;
    assert!(text.contains("did.keys.preview"));
    assert!(text.contains("did.keys.add"));
    assert!(text.contains("historyEntry did="));
}

/// CONVENTIONS §2.2 (0.3): ML-DSA-87 is a signing algorithm 1.2 can name and
/// 1.1 cannot, so 1.1 is refused one rather than answered with a type its
/// response could not carry.
#[tokio::test]
async fn ml_dsa_87_is_added_by_1_2_and_refused_by_1_1() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let payload =
        json!({ "did": did, "role": "operational", "keyType": "mldsa87", "dryRun": true });
    let b = h.call(&sa, ADD_1_1, payload.clone()).await;
    assert!(
        matches!(
            code(&b).as_str(),
            "vta/dids:unsupportedKeyType" | "malformedRequest"
        ),
        "{b}"
    );
    let b = h.call(&sa, ADD, payload).await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
    assert_eq!(b["payload"]["keys"][0]["keyType"], "mldsa87");
}

#[tokio::test]
async fn version_1_1_adds_alike() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let applied = h
        .add(
            &sa,
            ADD_1_1,
            json!({ "did": did, "role": "operational", "keyType": "mldsa65" }),
        )
        .await;
    assert!(applied["newVersionId"].as_str().unwrap().starts_with("2-"));
}

/// CONVENTIONS §7: a context administrator adds `operational` and `messaging`
/// keys; `attestation` is a super-admin's.
#[tokio::test]
async fn an_attestation_key_is_a_super_admins_conventions_7() {
    let h = H::new().await;
    let ca = Caller::context_admin();
    let (did, _) = h.create(&ca).await;
    let b = h
        .call(
            &ca,
            ADD,
            json!({ "did": did, "role": "attestation", "keyType": "ed25519", "dryRun": true }),
        )
        .await;
    assert_eq!(code(&b), "permissionDenied", "{b}");
    let applied = h
        .add(
            &ca,
            ADD,
            json!({ "did": did, "role": "messaging", "keyType": "x25519" }),
        )
        .await;
    assert_eq!(applied["keys"][0]["relationships"], json!(["keyAgreement"]));
    let outsider = Caller {
        sk: SigningKey::from_bytes(&[0x74; 32]),
        auth: auth_as("did:key:z6MkOutsider", Role::Admin, &["other"]),
    };
    let b = h
        .call(
            &outsider,
            ADD,
            json!({ "did": did, "role": "messaging", "keyType": "x25519" }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:notFound", "{b}");
    assert!(h.audit_text().await.contains("code=permissionDenied"));
}

#[tokio::test]
async fn update_and_authenticator_keys_are_not_added_not_applicable_to_role() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    for role in ["update", "authenticator"] {
        let b = h
            .call(
                &sa,
                ADD,
                json!({ "did": did, "role": role, "keyType": "ed25519", "dryRun": true }),
            )
            .await;
        assert_eq!(code(&b), "vta/dids:notApplicableToRole", "{role}: {b}");
    }
}

/// CONVENTIONS §2.2, VTI-KEY-184: an algorithm the role does not take is
/// refused, never substituted, and nothing is minted or planned.
#[tokio::test]
async fn an_algorithm_the_role_does_not_take_is_unsupported_key_type() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    for (role, key_type) in [
        ("messaging", "ed25519"),
        ("messaging", "mldsa44"),
        ("operational", "x25519"),
    ] {
        let b = h
            .call(
                &sa,
                ADD,
                json!({ "did": did, "role": role, "keyType": key_type, "dryRun": true }),
            )
            .await;
        assert_eq!(
            code(&b),
            "vta/dids:unsupportedKeyType",
            "{role} {key_type}: {b}"
        );
    }
    assert!(
        h.state
            .dids_plans_ks
            .prefix_iter_raw("plan:")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_stale_expected_version_is_a_version_conflict() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let b = h
        .call(
            &sa,
            ADD,
            json!({ "did": did, "role": "operational", "keyType": "ed25519", "expectedVersionId": "1-QmNotTheHead" }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:versionConflict", "{b}");
}

/// CONVENTIONS §6.4: while a change to the identity is being applied, another
/// is `rotationInProgress` — the claimed one may have revealed the key this
/// one would.
#[tokio::test]
async fn a_change_in_flight_is_rotation_in_progress_conventions_6_4() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, at) = h.create(&sa).await;
    let payload = json!({ "did": did, "role": "operational", "keyType": "ed25519" });
    let b = h.call(&sa, ADD, payload.clone()).await;
    let mut apply = payload;
    apply["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let held = h.call(&sa, ADD, apply.clone()).await;
    h.approve(&sa, &held).await;
    // Claimed and not finished.
    let digest = vta_key_roles::plan::request_digest(ADD, &apply).unwrap();
    crate::operations::dids::plans::PlanStore::new(&h.state.dids_plans_ks)
        .claim(
            apply["previewId"].as_str().unwrap(),
            &vta_key_roles::plan::ApplyRequest {
                type_uri: ADD,
                caller: &sa.auth.did,
                request_digest: &digest,
                current_version_id: Some(&at),
            },
            affinidi_time::unix_seconds(crate::clock::now()),
        )
        .await
        .unwrap();
    let b = h
        .call(
            &sa,
            ADD,
            json!({ "did": did, "role": "messaging", "keyType": "x25519", "dryRun": true }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:rotationInProgress", "{b}");
    // And an update of the same identity is refused too.
    let update = body(
        &super::super::dids_update::handle_update(
            &h.state,
            &sa.auth,
            doc_with(
                &sa.auth.did,
                UPDATE,
                json!({ "did": did, "document": with_site(h.document(&did).await), "dryRun": true }),
            ),
        )
        .await,
    );
    assert_eq!(
        update["payload"]["details"]["reason"], "conflict",
        "{update}"
    );
}

/// CONVENTIONS §11: a previewed key is `pending`, in the custody projection
/// only, naming its plan; the change records read from the history (newest
/// first) follow the plans not yet published, and the public projection
/// states neither initiator nor pending key.
#[tokio::test]
async fn keys_list_shows_pending_keys_and_the_changes_conventions_11() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let applied = h
        .add(
            &sa,
            ADD,
            json!({ "did": did, "role": "operational", "keyType": "mldsa65" }),
        )
        .await;
    let added = applied["keys"][0]["verificationMethod"].as_str().unwrap();
    let held = h
        .call(
            &sa,
            ADD,
            json!({ "did": did, "role": "messaging", "keyType": "x25519", "label": "second inbox" }),
        )
        .await;
    let preview_id = held["payload"]["expects"][0]["hint"]["preview"]["previewId"]
        .as_str()
        .unwrap()
        .to_string();

    let listing = h
        .list(&sa, json!({ "did": did, "includeHistory": true }))
        .await;
    assert_eq!(listing["projection"], "custody", "{listing:#}");
    let pending: Vec<&Value> = role_keys(&listing, "messaging")
        .iter()
        .filter(|k| k["state"] == "pending")
        .collect();
    assert_eq!(pending.len(), 1, "{listing:#}");
    assert_eq!(pending[0]["rotationId"], preview_id.as_str());
    assert_eq!(pending[0]["label"], "second inbox");
    assert!(pending[0].get("publishedInVersionId").is_none());

    let rotations = listing["rotations"].as_array().unwrap();
    assert_eq!(rotations[0]["state"], "pendingApproval", "{listing:#}");
    assert_eq!(rotations[0]["kind"], "addition");
    assert_eq!(rotations[0]["role"], "messaging");
    assert_eq!(rotations[0]["initiatedBy"], sa.auth.did.as_str());
    let addition = rotations
        .iter()
        .find(|r| r["role"] == "operational" && r["state"] == "completed")
        .expect("the published addition is recorded");
    assert_eq!(addition["kind"], "addition");
    assert_eq!(addition["successors"], json!([added]));
    assert_eq!(
        addition["endedInVersionId"],
        applied["newVersionId"].as_str().unwrap()
    );
    assert!(
        rotations
            .iter()
            .any(|r| r["role"] == "update" && r["kind"] == "planned"),
        "{listing:#}"
    );

    // A context reader sees the public projection: no plan, no initiator.
    let reader = Caller {
        sk: SigningKey::from_bytes(&[0x75; 32]),
        auth: auth_as("did:key:z6MkReader", Role::Reader, &[CONTEXT]),
    };
    let public = h
        .list(&reader, json!({ "did": did, "includeHistory": true }))
        .await;
    assert_eq!(public["projection"], "public", "{public:#}");
    assert!(!public.to_string().contains("pendingApproval"));
    assert!(!public.to_string().contains(&preview_id));
    assert!(!public.to_string().contains("initiatedBy"));
}

/// `pendingApproval` is said only of a plan awaiting its approval. Once its
/// bound step-up is answered the plan is in none of `KeyChangeState`'s
/// states: it leaves `rotations`, and its key stays listed `pending` until
/// the entry is published (#3230 review).
#[tokio::test]
async fn an_approved_plan_is_not_pending_approval() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let payload = json!({ "did": did, "role": "messaging", "keyType": "x25519" });
    let b = h.call(&sa, ADD, payload.clone()).await;
    let preview_id = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let mut apply = payload;
    apply["previewId"] = preview_id.clone();

    let in_rotations = |listing: &Value, state: Option<&str>| {
        listing["rotations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["rotationId"] == preview_id && state.is_none_or(|s| r["state"] == s))
    };
    let listing = h
        .list(&sa, json!({ "did": did, "includeHistory": true }))
        .await;
    assert!(
        in_rotations(&listing, Some("pendingApproval")),
        "{listing:#}"
    );

    let held = h.call(&sa, ADD, apply).await;
    h.approve(&sa, &held).await;
    let listing = h
        .list(&sa, json!({ "did": did, "includeHistory": true }))
        .await;
    assert!(!in_rotations(&listing, None), "{listing:#}");
    assert!(
        role_keys(&listing, "messaging")
            .iter()
            .any(|k| k["state"] == "pending" && k["rotationId"] == preview_id),
        "{listing:#}"
    );
}

/// A did:key this VTA holds, in `CONTEXT`: never a key-role identity
/// (CONVENTIONS §3.2, criteria 1 – 6).
async fn hold_a_did_key(h: &H) -> String {
    let mb = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    let did = format!("did:key:{mb}");
    let now = crate::clock::now();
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
        created_at: now,
        updated_at: now,
    };
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&record.key_id), &record)
        .await
        .unwrap();
    did
}

/// `keys/add/1.3` declares `vta/dids:methodNotEligible` (conformance item 1)
/// and sends it, with the criteria missed; 1.1 and 1.2, which do not declare
/// it, send the code they declare for an identity without key roles
/// (CONVENTIONS §17).
#[tokio::test]
async fn an_ineligible_method_is_method_not_eligible_on_1_3_only() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = hold_a_did_key(&h).await;
    let payload = json!({ "did": did, "role": "operational", "keyType": "ed25519" });

    let b = h.call(&sa, ADD_1_3, payload.clone()).await;
    assert_eq!(code(&b), "vta/dids:methodNotEligible", "{b}");
    assert_eq!(
        b["payload"]["details"]["missing"],
        json!([1, 2, 3, 4, 5, 6]),
        "{b}"
    );
    for older in [ADD, ADD_1_1] {
        let b = h.call(&sa, older, payload.clone()).await;
        assert_eq!(code(&b), "vta/dids:notKeyRoleIdentity", "{older}: {b}");
    }
    assert!(
        h.audit_text()
            .await
            .contains("code=vta/dids:methodNotEligible")
    );
}

/// Rewrite `did`'s head as a level-3 declaration: an entry signed by its
/// committed update key through the log append itself, carrying a
/// `keys/add` plan's successor, so the chain verifies. No task reaches
/// level 3 on this VTA, which has no role-key KEK; this is the only way to
/// hold one in a test.
async fn declare_level_3(h: &H, sa: &Caller, did: &str) {
    use crate::operations::did_webvh::key_role_append::{AppendDeps, EntryChange, apply};
    use crate::operations::dids::plans::PlanStore;

    let b = h
        .call(
            sa,
            ADD,
            json!({ "did": did, "role": "messaging", "keyType": "x25519" }),
        )
        .await;
    let preview_id = b["payload"]["expects"][0]["hint"]["preview"]["previewId"]
        .as_str()
        .unwrap()
        .to_string();
    let plans = PlanStore::new(&h.state.dids_plans_ks);
    let plan = plans.get(&preview_id).await.unwrap().unwrap();
    let claimed = plans
        .claim(
            &preview_id,
            &vta_key_roles::plan::ApplyRequest {
                type_uri: &plan.type_uri,
                caller: &plan.caller,
                request_digest: &plan.request_digest,
                current_version_id: plan.base_version_id.as_deref(),
            },
            affinidi_time::unix_seconds(crate::clock::now()),
        )
        .await
        .unwrap();
    let mut document = h.document(did).await;
    document["keyAssurance"]["level"] = json!(3);
    let config = h.state.config.read().await;
    let resolver = h.state.did_resolver.as_ref().unwrap();
    let deps = AppendDeps::from_app_state(&h.state, &config, resolver);
    apply(
        &deps,
        &sa.auth,
        claimed,
        &EntryChange {
            document: Some(document),
        },
        crate::operations::did_webvh::key_role_append::EntryAuthority::RoleKey,
        "test",
    )
    .await
    .unwrap();
    assert_eq!(h.document(did).await["keyAssurance"]["level"], 3);
}

/// `keys/add/1.3` declares `vta/dids:assuranceLevelMismatch` (conformance
/// item 4): this VTA holds no role-key KEK, so a key it would add to a
/// level-3 identity would be derived from the seed, a lower level. 1.1 and
/// 1.2, which do not declare it, send `unsupportedKeyType`, which they
/// declare for a key that cannot be minted for the role's custody.
#[tokio::test]
async fn a_level_3_identity_is_assurance_level_mismatch_on_1_3_only() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    declare_level_3(&h, &sa, &did).await;
    let payload = json!({ "did": did, "role": "attestation", "keyType": "mldsa44" });

    let b = h.call(&sa, ADD_1_3, payload.clone()).await;
    assert_eq!(code(&b), "vta/dids:assuranceLevelMismatch", "{b}");
    for older in [ADD, ADD_1_1] {
        let b = h.call(&sa, older, payload.clone()).await;
        assert_eq!(code(&b), "vta/dids:unsupportedKeyType", "{older}: {b}");
    }
    assert!(
        h.audit_text()
            .await
            .contains("code=vta/dids:assuranceLevelMismatch")
    );
}

/// The version ids of `did`'s log, to show that nothing was appended.
async fn head_version(h: &H, did: &str) -> String {
    read_head(&h.state.webvh_ks, did)
        .await
        .unwrap()
        .unwrap()
        .version_id
}

fn message(b: &Value) -> &str {
    b["payload"]["message"].as_str().unwrap_or_default()
}

/// VTI-KEY-228, VTI-KEY-233: a service that holds an identity's keys does not
/// have one added to it, so an `operational` or `messaging` key needs the
/// acknowledgement, at the preview and again at the apply. Its use is audited.
#[tokio::test]
async fn vti_key_233_a_key_added_to_a_held_did_needs_the_acknowledgement() {
    let h = H::new().await;
    let admin = Caller::context_admin();
    let (did, at) = h.create(&Caller::super_admin()).await;
    let add = |role: &str, key_type: &str| json!({ "did": did, "role": role, "keyType": key_type });
    let acknowledged = |mut payload: Value| {
        payload["ext"] = json!({ "org.openvtc.holder-break": { "acknowledge": true } });
        payload
    };

    // Previewed while nobody holds the keys, applied once a service does.
    let b = h.call(&admin, ADD_1_4, add("operational", "mldsa65")).await;
    let hint = &b["payload"]["expects"][0]["hint"];
    assert_eq!(hint["outcome"], "preview", "not held: {b}");
    let mut late = add("operational", "mldsa65");
    late["previewId"] = hint["preview"]["previewId"].clone();
    vta_webvh::webvh_store::mark_secrets_exported(&h.state.webvh_ks, &did, "trust-task")
        .await
        .unwrap();

    let mut dry = add("messaging", "x25519");
    dry["dryRun"] = json!(true);
    for payload in [
        late,
        dry,
        add("operational", "ed25519"),
        add("messaging", "mlkem1024"),
    ] {
        let b = h.call(&admin, ADD_1_4, payload.clone()).await;
        assert_eq!(code(&b), "taskFailed", "{payload}: {b}");
        assert_eq!(b["payload"]["details"]["reason"], "conflict", "{b}");
        assert!(message(&b).contains("vta/dids:heldElsewhere:"), "{b}");
        assert!(message(&b).contains("org.openvtc.holder-break"), "{b}");
        // Not "re-send": the plan is bound to the request without the acknowledgement.
        assert!(message(&b).contains("preview again with"), "{b}");
    }
    assert_eq!(head_version(&h, &did).await, at, "nothing was appended");
    assert!(!h.audit_text().await.contains("did.keys.holder_break"));

    h.add(&admin, ADD_1_4, acknowledged(add("messaging", "mlkem1024")))
        .await;
    assert_ne!(head_version(&h, &did).await, at);
    assert!(h.audit_text().await.contains("did.keys.holder_break"));
}

/// An `attestation` key never leaves the VTA, so adding one strands no holder.
#[tokio::test]
async fn an_attestation_key_is_added_to_a_held_did_without_an_acknowledgement() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    crate::operations::collection::mark_provisioned(&h.state.collection_ks, &did)
        .await
        .unwrap();
    h.add(
        &sa,
        ADD_1_4,
        json!({ "did": did, "role": "attestation", "keyType": "mldsa44" }),
    )
    .await;
    assert!(!h.audit_text().await.contains("did.keys.holder_break"));
}

/// The VTA is the holder of its own identity, whatever a marker says: a key is added to it
/// without an acknowledgement.
#[tokio::test]
async fn a_key_is_added_to_the_vtas_own_identity_without_an_acknowledgement() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.create_with_didcomm(&sa).await;
    h.make_own(&did, true).await;
    crate::operations::collection::mark_provisioned(&h.state.collection_ks, &did)
        .await
        .unwrap();
    h.add(
        &sa,
        ADD_1_4,
        json!({ "did": did, "role": "messaging", "keyType": "mlkem1024" }),
    )
    .await;
    assert!(!h.audit_text().await.contains("did.keys.holder_break"));
}

/// VTI-KEY-231: on the mediator this VTA connects through, no acknowledgement
/// lets a key senders use at once be added online; an ML-KEM-1024 key is not
/// used before the hybrid profile is advertised.
#[tokio::test]
async fn vti_key_231_only_an_unused_key_is_added_online_to_the_connected_mediator() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, at) = h.create(&sa).await;
    h.state.config.write().await.messaging =
        Some(serde_json::from_value(json!({ "mediator_did": did })).unwrap());
    let b = h
        .call(
            &sa,
            ADD_1_4,
            json!({
                "did": did, "role": "messaging", "keyType": "x25519",
                "ext": { "org.openvtc.holder-break": { "acknowledge": true } },
            }),
        )
        .await;
    assert_eq!(b["payload"]["details"]["reason"], "conflict", "{b}");
    assert!(
        message(&b).contains("vta/dids:wouldStrandTransport:"),
        "{b}"
    );
    assert_eq!(head_version(&h, &did).await, at);

    let mut add = json!({ "did": did, "role": "messaging", "keyType": "mlkem1024" });
    let b = h.call(&sa, ADD_1_4, add.clone()).await;
    assert!(message(&b).contains("vta/dids:heldElsewhere:"), "{b}");
    add["ext"] = json!({ "org.openvtc.holder-break": { "acknowledge": true } });
    h.add(&sa, ADD_1_4, add).await;
    assert_ne!(head_version(&h, &did).await, at);
}

const ADD_1_4: &str = "https://trusttasks.org/spec/vta/dids/keys/add/1.4";
const UPDATE_1_3: &str = "https://trusttasks.org/spec/vta/dids/update/1.3";
const MEDIATOR: &str = "did:webvh:QmMediator:mediator.example";

/// `doc` with a `LinkedDomains` service appended, the others kept.
fn plus_site(mut doc: Value) -> Value {
    let did = doc["id"].as_str().unwrap().to_string();
    doc["service"].as_array_mut().unwrap().push(json!({
        "id": format!("{did}#site"),
        "type": "LinkedDomains",
        "serviceEndpoint": "https://vtc.example/",
    }));
    doc
}

/// The `accept` lists of `doc`'s `DIDCommMessaging` endpoints, flattened.
fn didcomm_accepts(doc: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for svc in doc["service"].as_array().into_iter().flatten() {
        let types = &svc["type"];
        if types != "DIDCommMessaging"
            && !types
                .as_array()
                .is_some_and(|t| t.contains(&json!("DIDCommMessaging")))
        {
            continue;
        }
        let ep = &svc["serviceEndpoint"];
        for entry in ep.as_array().cloned().unwrap_or_else(|| vec![ep.clone()]) {
            for a in entry["accept"].as_array().into_iter().flatten() {
                out.push(a.as_str().unwrap_or_default().to_string());
            }
        }
    }
    out
}

impl H {
    /// [`Self::create`] with a `DIDCommMessaging` service at [`MEDIATOR`].
    async fn create_with_didcomm(&self, caller: &Caller) -> String {
        let call = |payload: Value| async {
            body(
                &super::super::dids_create::handle_create(
                    &self.state,
                    &caller.auth,
                    doc_with(&caller.auth.did, CREATE, payload),
                )
                .await,
            )
        };
        let payload = json!({
            "contextId": CONTEXT,
            "method": "webvh",
            "template": "vtc-key-roles",
            "templateVars": {
                "URL": "https://vtc.example",
                "SERVICE_DIDCOMM": vta_sdk::did_templates::didcomm_service(MEDIATOR).unwrap(),
            },
            "assuranceLevel": 2,
            "methodParameters": { "url": "https://vtc.example/" },
        });
        let mut dry = payload.clone();
        dry["dryRun"] = json!(true);
        let b = call(dry).await;
        let mut apply = payload;
        apply["previewId"] = b["payload"]["preview"]["previewId"].clone();
        let held = call(apply.clone()).await;
        self.approve(caller, &held).await;
        let b = call(apply).await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        b["payload"]["did"].as_str().unwrap().to_string()
    }

    /// Make `did` this VTA's own identity, with `[crypto] pq_hybrid_didcomm`
    /// as given, and stand in a shared resolver of its own secrets (what boot
    /// installs as the bridge's document signer).
    async fn make_own(
        &self,
        did: &str,
        pq_hybrid: bool,
    ) -> affinidi_tdk::secrets_resolver::ThreadedSecretsResolver {
        let mut config = self.state.config.write().await;
        config.vta_did = Some(did.to_string());
        config.crypto.pq_hybrid_didcomm = pq_hybrid;
        drop(config);
        let (resolver, _) =
            affinidi_tdk::secrets_resolver::ThreadedSecretsResolver::new(None).await;
        self.state.didcomm_bridge.set_document_signer(
            std::sync::Arc::new(resolver.clone()),
            format!("{did}#unused"),
        );
        resolver
    }

    /// Preview, hold, approve and apply a `vta/dids/update/1.3` publishing
    /// `document`; the applied payload, or the refusal.
    async fn update(&self, caller: &Caller, did: &str, document: Value) -> Value {
        let call = |payload: Value| async {
            body(
                &super::super::dids_update::handle_update(
                    &self.state,
                    &caller.auth,
                    doc_with(&caller.auth.did, UPDATE_1_3, payload),
                )
                .await,
            )
        };
        let payload = json!({ "did": did, "document": document });
        let b = call(payload.clone()).await;
        let Some(preview_id) = b
            .pointer("/payload/expects/0/hint/preview/previewId")
            .or_else(|| b.pointer("/payload/preview/previewId"))
            .cloned()
        else {
            return b["payload"].clone();
        };
        let mut apply = payload;
        apply["previewId"] = preview_id;
        let held = call(apply.clone()).await;
        if held["payload"]["expects"][0]["hint"]["challenge"].is_string() {
            self.approve(caller, &held).await;
        }
        let b = call(apply).await;
        b["payload"].clone()
    }
}

/// Post-quantum design note §6.4: the VTA's own identity gains an
/// ML-KEM-1024 `messaging` key and, in the same entry, advertises
/// `didcomm/v2;env=pq-hybrid` beside `didcomm/v2`; the key's secret is held at
/// once, so a later update keeps the profile.
#[tokio::test]
async fn an_ml_kem_key_on_the_vtas_own_identity_advertises_the_hybrid_profile() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.create_with_didcomm(&sa).await;
    assert_eq!(
        didcomm_accepts(&h.document(&did).await),
        Vec::<String>::new()
    );
    let own = h.make_own(&did, true).await;

    let applied = h
        .add(
            &sa,
            ADD_1_4,
            json!({ "did": did, "role": "messaging", "keyType": "mlkem1024" }),
        )
        .await;
    let doc = h.document(&did).await;
    assert_eq!(
        didcomm_accepts(&doc),
        ["didcomm/v2", vta_sdk::did_templates::PQ_HYBRID_ACCEPT],
        "{doc:#}"
    );
    assert_eq!(
        vta_sdk::did_templates::ml_kem_key_agreement_ids(&doc).len(),
        1,
        "{doc:#}"
    );
    // The added key is held under the method id the document publishes.
    let vm = applied["keys"][0]["verificationMethod"].as_str().unwrap();
    use affinidi_tdk::secrets_resolver::SecretsResolver as _;
    let secret = own.get_secret(vm).await.expect("the added key is held");
    assert_eq!(
        secret.get_key_type(),
        affinidi_tdk::secrets_resolver::secrets::KeyType::MlKem1024
    );

    // An update that leaves the services alone keeps the profile.
    let updated = h.update(&sa, &did, plus_site(doc.clone())).await;
    assert_eq!(updated["outcome"], "applied", "{updated}");
    assert_eq!(
        didcomm_accepts(&h.document(&did).await),
        ["didcomm/v2", vta_sdk::did_templates::PQ_HYBRID_ACCEPT]
    );
}

/// The profile is the VTA's own promise: a DID whose DIDComm someone else
/// receives never gets it from the VTA, nor the VTA's own with the setting
/// off, nor one with no ML-KEM key.
#[tokio::test]
async fn the_hybrid_profile_is_not_added_where_the_vta_cannot_open_it() {
    // Not the VTA's own identity.
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.create_with_didcomm(&sa).await;
    h.add(
        &sa,
        ADD_1_4,
        json!({ "did": did, "role": "messaging", "keyType": "mlkem1024" }),
    )
    .await;
    assert_eq!(
        didcomm_accepts(&h.document(&did).await),
        Vec::<String>::new()
    );

    // Its own, with `[crypto] pq_hybrid_didcomm` off (mediator before 0.64).
    let h = H::new().await;
    let did = h.create_with_didcomm(&sa).await;
    h.make_own(&did, false).await;
    h.add(
        &sa,
        ADD_1_4,
        json!({ "did": did, "role": "messaging", "keyType": "mlkem1024" }),
    )
    .await;
    assert_eq!(
        didcomm_accepts(&h.document(&did).await),
        Vec::<String>::new()
    );

    // Its own, setting on, but the key added is classical: refused outright
    // (#3342 review — the own identity takes only an ML-KEM-1024 key here),
    // and the document is left as it was.
    let h = H::new().await;
    let did = h.create_with_didcomm(&sa).await;
    h.make_own(&did, true).await;
    let before = h.document(&did).await;
    let b = h
        .call(
            &sa,
            ADD_1_4,
            json!({ "did": did, "role": "messaging", "keyType": "x25519" }),
        )
        .await;
    assert!(b.to_string().contains("vta/dids/upgrade/1.3"), "{b}");
    assert_eq!(h.document(&did).await, before);
}

/// No automatic republication: an own identity that already carries an
/// ML-KEM key gains the profile at its next update, and only once the VTA
/// holds the key; an update while it does not hold it takes the profile away.
#[tokio::test]
async fn an_existing_ml_kem_key_gains_the_profile_at_the_next_update() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.create_with_didcomm(&sa).await;
    // Added before the VTA was this identity (as before this change).
    h.add(
        &sa,
        ADD_1_4,
        json!({ "did": did, "role": "messaging", "keyType": "mlkem1024" }),
    )
    .await;
    let doc = h.document(&did).await;
    assert_eq!(didcomm_accepts(&doc), Vec::<String>::new());

    // Not held: an update publishes no profile, and a sent profile is removed.
    let own = h.make_own(&did, true).await;
    let mut claimed = doc.clone();
    vta_sdk::did_templates::set_pq_hybrid_accept(&mut claimed, true);
    let updated = h.update(&sa, &did, plus_site(claimed)).await;
    assert_eq!(updated["outcome"], "applied", "{updated}");
    assert_eq!(didcomm_accepts(&h.document(&did).await), ["didcomm/v2"]);

    // Held (as boot loads it): the current document sent back is a change.
    let vm = vta_sdk::did_templates::ml_kem_key_agreement_ids(&doc)[0].clone();
    let fragment = vta_sdk::node_keys::fragment(&vm).unwrap().to_string();
    let key = crate::self_keys::SelfKey {
        record_id: format!("{did}#{fragment}"),
        vm_id: format!("{did}#{fragment}"),
    };
    let secrets = crate::server::load_own_ml_kem_secrets(
        &did,
        &[key],
        &h.state.contexts_ks,
        &h.state.keys_ks,
        &h.state.key_engine,
        &h.state.audit_sink,
        "boot",
    )
    .await;
    assert!(
        !secrets.is_empty(),
        "the published ML-KEM key derives from its record"
    );
    use affinidi_tdk::secrets_resolver::SecretsResolver as _;
    for s in secrets {
        own.insert(s).await;
    }
    let current = h.document(&did).await;
    let updated = h.update(&sa, &did, current).await;
    assert_eq!(updated["outcome"], "applied", "{updated}");
    assert_eq!(
        didcomm_accepts(&h.document(&did).await),
        ["didcomm/v2", vta_sdk::did_templates::PQ_HYBRID_ACCEPT]
    );
}

/// End to end through the messaging SDK: a sender that opts in itself packs
/// authcrypt to the VTA's own identity once it advertises the profile, the
/// SDK picks the hybrid ML-KEM-1024 envelope (`ECDH-1PU+MLKEM1024+A256KW`),
/// and the VTA, holding what `pq_accept` installed and boot loads, opens it.
#[cfg(feature = "didcomm")]
#[tokio::test]
async fn the_vta_opens_a_hybrid_ml_kem_1024_envelope_addressed_to_its_own_did() {
    use affinidi_tdk::common::TDKSharedState;
    use affinidi_tdk::common::config::TDKConfig;
    use affinidi_tdk::messaging::ATM;
    use affinidi_tdk::messaging::config::ATMConfig;
    use affinidi_tdk::secrets_resolver::SecretsResolver as _;
    use affinidi_tdk::secrets_resolver::secrets::Secret;

    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.create_with_didcomm(&sa).await;
    let own = h.make_own(&did, true).await;
    h.add(
        &sa,
        ADD_1_4,
        json!({ "did": did, "role": "messaging", "keyType": "mlkem1024" }),
    )
    .await;
    let vta_doc = h.document(&did).await;

    // The VTA's X25519 messaging secret, as boot loads it from its record.
    let mut vta_secrets = Vec::new();
    for (_, record) in crate::operations::dids::role_keys::bindings_for(&h.state.keys_ks, &did)
        .await
        .unwrap()
    {
        let Some(record) = record else { continue };
        if record.key_type != vta_sdk::keys::KeyType::X25519 {
            continue;
        }
        let key = crate::operations::key_custody::derive_record_key(
            &h.state.contexts_ks,
            &h.state.keys_ks,
            &h.state.key_engine,
            &h.state.audit_sink,
            "test",
            &record,
            "test",
        )
        .await
        .unwrap();
        let mut s = key.x25519_secret().unwrap();
        s.id = record.key_id.clone();
        vta_secrets.push(s);
    }
    assert!(!vta_secrets.is_empty());
    let ml_kem_vm = vta_sdk::did_templates::ml_kem_key_agreement_ids(&vta_doc)[0].clone();
    let ml_kem_vm = if ml_kem_vm.starts_with('#') {
        format!("{did}{ml_kem_vm}")
    } else {
        ml_kem_vm
    };
    vta_secrets.push(
        own.get_secret(&ml_kem_vm)
            .await
            .expect("installed by the add"),
    );

    // A sender that opts in too: X25519 + ML-KEM-1024 and the profile.
    let sender = "did:example:pq-sender";
    let sender_x = Secret::generate_x25519(Some(&format!("{sender}#key-1")), None).unwrap();
    let sender_pq = Secret::generate_ml_kem_1024(Some(&format!("{sender}#key-pq")), None);
    let mut sender_doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": sender,
        "verificationMethod": [
            { "id": format!("{sender}#key-1"), "type": "Multikey", "controller": sender,
              "publicKeyMultibase": sender_x.get_public_keymultibase().unwrap() },
            { "id": format!("{sender}#key-pq"), "type": "Multikey", "controller": sender,
              "publicKeyMultibase": sender_pq.get_public_keymultibase().unwrap() },
        ],
        "keyAgreement": [format!("{sender}#key-1"), format!("{sender}#key-pq")],
        "service": [{ "id": format!("{sender}#didcomm"), "type": "DIDCommMessaging",
                      "serviceEndpoint": MEDIATOR }],
    });
    vta_sdk::did_templates::set_pq_hybrid_accept(&mut sender_doc, true);

    let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .unwrap();
    resolver
        .add_did_document(&did, serde_json::from_value(vta_doc).unwrap())
        .await;
    resolver
        .add_did_document(sender, serde_json::from_value(sender_doc).unwrap())
        .await;
    let atm_with = |secrets: Vec<Secret>| {
        let resolver = resolver.clone();
        async move {
            let tdk = TDKSharedState::new(
                TDKConfig::builder()
                    .with_load_environment(false)
                    .with_did_resolver(resolver)
                    .build()
                    .unwrap(),
            )
            .await
            .unwrap();
            for s in secrets {
                tdk.secrets_resolver().insert(s).await;
            }
            ATM::new(
                ATMConfig::builder().build().unwrap(),
                std::sync::Arc::new(tdk),
            )
            .await
            .unwrap()
        }
    };
    let sender_atm = atm_with(vec![sender_x]).await;
    let vta_atm = atm_with(vta_secrets).await;

    let msg = affinidi_messaging_didcomm::Message::build(
        uuid::Uuid::new_v4().to_string(),
        "https://didcomm.org/trust-ping/2.0/ping",
        json!({ "response_requested": false }),
    )
    .from(sender.to_string())
    .to(did.clone())
    .created_time(affinidi_time::unix_seconds(crate::clock::now()) as u64)
    .finalize();
    let (packed, _) = sender_atm
        .pack_encrypted(&msg, &did, Some(sender), None)
        .await
        .unwrap();
    let envelope: Value = serde_json::from_str(&packed).unwrap();
    let protected = envelope["protected"].as_str().unwrap();
    let header: Value = serde_json::from_slice(
        &base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, protected)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(header["alg"], "ECDH-1PU+MLKEM1024+A256KW", "{header}");

    let (opened, meta) = vta_atm.unpack(&packed).await.expect("the VTA opens it");
    assert_eq!(opened.id, msg.id);
    assert!(meta.encrypted && meta.authenticated, "{meta:?}");
    sender_atm.graceful_shutdown().await;
    vta_atm.graceful_shutdown().await;
}

/// A narrowed administrator changes the keys, the document, the level and the
/// posture of a key-role identity with `key-mint` only
/// (`operations::key_authority`).
#[tokio::test]
async fn every_change_to_a_key_role_identity_needs_key_mint() {
    use crate::auth::standing::{ClaimsSource, with_dispatch};
    use crate::trust_tasks as tt;
    use vti_common::acl::{AclEntry, Capability, store_acl_entry};

    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let head = h.document(&did).await;
    let update_key_free = with_site(head.clone());
    let operational = head["keyRoles"]["operational"][0]
        .as_str()
        .or(head["authentication"][0].as_str())
        .unwrap()
        .to_string();

    // The same caller, on its entry rather than on claims of the node's own.
    let mut me = Caller::super_admin();
    me.auth.session_id = "session-1".into();
    let hold = |rights: Vec<Capability>| {
        let mut entry = AclEntry::new(&me.auth.did, Role::Admin, "test");
        entry.capabilities = [vec![Capability::RoomPresent], rights].concat();
        let acl = h.state.acl_ks.clone();
        async move { store_acl_entry(&acl, &entry).await.unwrap() }
    };

    const UPGRADE: &str = "https://trusttasks.org/spec/vta/dids/upgrade/1.2";
    const POSTURE: &str = "https://trusttasks.org/spec/vta/dids/posture/set/1.0";
    const RETIRE: &str = "https://trusttasks.org/spec/vta/dids/keys/retire/1.2";
    const REVOKE: &str = "https://trusttasks.org/spec/vta/dids/keys/revoke/1.2";
    const ROTATE: &str = "https://trusttasks.org/spec/vta/dids/keys/rotate/1.2";
    let asked = |uri: &'static str, payload: Value| {
        let (state, auth) = (&h.state, &me.auth);
        async move {
            let doc = doc_with(&auth.did, uri, payload);
            let handled = async {
                match uri {
                    ADD => handle_keys_add(state, auth, doc).await,
                    RETIRE => tt::dids_keys_retire::handle_keys_retire(state, auth, doc).await,
                    REVOKE => tt::dids_keys_revoke::handle_keys_revoke(state, auth, doc).await,
                    ROTATE => tt::dids_keys_rotate::handle_keys_rotate(state, auth, doc).await,
                    UPDATE => tt::dids_update::handle_update(state, auth, doc).await,
                    UPGRADE => tt::dids_upgrade::handle_upgrade(state, auth, doc).await,
                    _ => tt::dids_posture::handle_posture_set(state, auth, doc).await,
                }
            };
            body(&with_dispatch(state, ClaimsSource::Unbacked, auth, Vec::new(), handled).await)
        }
    };
    let asks = [
        (
            ADD,
            json!({ "did": did, "role": "operational", "keyType": "ed25519" }),
        ),
        (
            RETIRE,
            json!({ "did": did, "verificationMethod": operational }),
        ),
        (
            REVOKE,
            json!({ "did": did, "role": "operational", "verificationMethod": operational,
                    "compromisedSince": "2026-01-01T00:00:00Z" }),
        ),
        (ROTATE, json!({ "did": did, "role": "operational" })),
        (UPDATE, json!({ "did": did, "document": update_key_free })),
        (
            UPGRADE,
            json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
        ),
        (POSTURE, json!({ "did": did, "posture": "hybrid" })),
    ];
    for (rights, open) in [
        (vec![], false),
        (vec![Capability::KeyExport], false),
        (vec![Capability::KeyMint], true),
    ] {
        hold(rights).await;
        for (uri, payload) in &asks {
            let b = asked(uri, payload.clone()).await.to_string();
            assert_eq!(!b.contains("is not open to"), open, "{uri}: {b}");
            assert_eq!(!b.contains("key-mint"), open, "{uri}: {b}");
        }
    }
    assert_eq!(h.document(&did).await, head);
}
