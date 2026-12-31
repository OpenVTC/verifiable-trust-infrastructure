//! `vta/dids/create/1.3` (and 1.2) end to end through its handler: preview, the two
//! holds, the plan-bound step-up, the apply, and the refusals the
//! specification declares (key-roles plan, step 7).

use super::*;
use affinidi_data_integrity::crypto_suites::CryptoSuite;
use affinidi_data_integrity::{DataIntegrityProof, prepare_sign_input};
use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
use ed25519_dalek::{Signer, SigningKey};
use multibase::Base;
use serde_json::json;
use trust_tasks_rs::Proof;
use vta_key_roles::plan::PlanState;

use crate::operations::did_webvh::key_roles::APPLY_LEASE_SECS;
use crate::operations::dids::plans::PlanStore;
use crate::trust_tasks::step_up::handle_approve_response;

const CREATE: &str = "https://trusttasks.org/spec/vta/dids/create/1.4";
const CREATE_1_3: &str = "https://trusttasks.org/spec/vta/dids/create/1.3";
const CREATE_1_2: &str = "https://trusttasks.org/spec/vta/dids/create/1.2";
const NEXT_STEP: &str = "https://trusttasks.org/spec/trust-task-next-step/0.1";
const APPROVE_RESPONSE: &str = "https://trusttasks.org/spec/auth/step-up/approve-response/0.7";
const CONTEXT: &str = "vtc-example";

fn did_key(sk: &SigningKey) -> (String, String) {
    let mut mc = vec![0xed, 0x01];
    mc.extend_from_slice(sk.verifying_key().as_bytes());
    let mb = multibase::encode(Base::Base58Btc, mc);
    (format!("did:key:{mb}"), mb)
}

fn auth_for(did: &str, contexts: &[&str]) -> AuthClaims {
    AuthClaims {
        did: did.to_string(),
        role: crate::acl::Role::Admin,
        allowed_contexts: contexts.iter().map(|c| c.to_string()).collect(),
        session_id: "internal:test".into(),
        access_expires_at: 0,
        issued_at: 0,
        amr: vec!["internal".into()],
        acr: String::new(),
    }
}

fn payload() -> Value {
    json!({
        "contextId": CONTEXT,
        "method": "webvh",
        "template": "vtc-key-roles",
        "templateVars": { "URL": "https://vtc.example" },
        "assuranceLevel": 2,
        "methodParameters": { "url": "https://vtc.example/" },
    })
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

fn body(out: &TrustTaskOutcome) -> Value {
    serde_json::from_slice(&out.body).unwrap()
}

struct H {
    state: AppState,
    _dir: tempfile::TempDir,
    sk: SigningKey,
    caller: String,
}

impl H {
    async fn new(seed: u8) -> Self {
        let (mut state, dir) = crate::test_support::build_signing_test_app_state().await;
        state.did_resolver = Some(
            DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .unwrap(),
        );
        crate::contexts::create_context(&state.contexts_ks, CONTEXT, "VTC")
            .await
            .unwrap();
        crate::contexts::create_context(&state.contexts_ks, "other", "Other")
            .await
            .unwrap();
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let caller = did_key(&sk).0;
        Self {
            state,
            _dir: dir,
            sk,
            caller,
        }
    }

    fn auth(&self) -> AuthClaims {
        auth_for(&self.caller, &[CONTEXT])
    }

    async fn send(&self, payload: Value) -> (axum::http::StatusCode, Value) {
        self.send_as(&self.auth(), payload).await
    }

    async fn send_as(&self, auth: &AuthClaims, payload: Value) -> (axum::http::StatusCode, Value) {
        let out = handle_create(&self.state, auth, doc_with(&auth.did, CREATE, payload)).await;
        (out.status, body(&out))
    }

    /// Preview (dry run): the response's `previewId`.
    async fn preview(&self) -> Value {
        let mut p = payload();
        p["dryRun"] = json!(true);
        let (status, b) = self.send(p).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{b}");
        b["payload"].clone()
    }

    /// Send the apply and return the inline approve-request it is held for.
    async fn held_for_step_up(&self, preview_id: &str) -> Value {
        let mut p = payload();
        p["previewId"] = json!(preview_id);
        let (status, b) = self.send(p).await;
        assert_eq!(status, axum::http::StatusCode::ACCEPTED, "{b}");
        assert_eq!(b["type"], NEXT_STEP, "{b}");
        assert_eq!(b["payload"]["expects"][0]["typeUri"], APPROVE_RESPONSE);
        b["payload"]["expects"][0]["hint"].clone()
    }

    async fn approve(&self, hint: &Value) {
        let out = handle_approve_response(
            &self.state,
            &self.auth(),
            answer_doc(
                &self.sk,
                json!({
                    "subject": self.caller,
                    "challenge": hint["challenge"],
                    "decision": "approved",
                }),
            ),
        )
        .await;
        let b = body(&out);
        assert_eq!(b["payload"]["status"], "recorded", "{b}");
    }

    async fn apply(&self, preview_id: &str) -> (axum::http::StatusCode, Value) {
        let mut p = payload();
        p["previewId"] = json!(preview_id);
        self.send(p).await
    }

    async fn approved_preview(&self) -> String {
        let preview = self.preview().await;
        let id = preview["preview"]["previewId"]
            .as_str()
            .unwrap()
            .to_string();
        let hint = self.held_for_step_up(&id).await;
        self.approve(&hint).await;
        id
    }
}

/// The response is the specification's: every member it declares, none it
/// does not (the generated type denies unknown members).
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
fn conforms(r: &Value) {
    serde_json::from_value::<vta_sdk::specs::vta::dids::create::v1_4::Response>(r.clone())
        .unwrap_or_else(|e| panic!("not a vta/dids/create/1.4 response: {e}\n{r:#}"));
}

fn code(b: &Value) -> String {
    b["payload"]["code"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

/// CONVENTIONS §4 items 2 – 5, §6.1: the preview names the DID, renders every
/// key from the layout, commits an update successor, declares level 2, warns
/// `noWitnesses`, and stores a plan — nothing published, no key usable.
#[tokio::test]
async fn vti_key_110_a_preview_renders_fresh_role_keys_and_commits_a_successor() {
    let h = H::new(91).await;
    let r = h.preview().await;
    assert_eq!(r["outcome"], "preview", "{r}");
    conforms(&r);
    let did = r["did"].as_str().unwrap();
    assert!(did.starts_with("did:webvh:"), "{did}");
    let doc = &r["preview"]["document"];
    assert_eq!(doc["id"], did);
    assert!(
        doc["keyRoles"].is_object() || doc["keyRoles"].is_array(),
        "{doc}"
    );
    let keys = r["keys"].as_array().unwrap();
    let roles: Vec<&str> = keys.iter().map(|k| k["role"].as_str().unwrap()).collect();
    for role in ["attestation", "operational", "messaging", "update"] {
        assert!(roles.contains(&role), "{roles:?}");
    }
    assert!(
        keys.iter()
            .any(|k| k["role"] == "update" && k["state"] == "committed"),
        "the update successor: {r}"
    );
    assert!(
        keys.iter()
            .filter(|k| k["state"] != "committed")
            .all(|k| k["state"] == "pending"),
        "{r}"
    );
    let warnings = r["preview"]["warnings"].as_array().unwrap();
    assert!(warnings.contains(&json!("noWitnesses")), "{warnings:?}");

    let plan = PlanStore::new(&h.state.dids_plans_ks)
        .get(r["preview"]["previewId"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(plan.prepared.is_some());
    assert!(
        crate::webvh_store::get_did(&h.state.webvh_ks, did)
            .await
            .unwrap()
            .is_none(),
        "a preview commits no identity"
    );
}

/// `vta/dids/create/1.2`, *A step-up hold is a next step*, item 2: a request
/// to apply with no `previewId` is held with the preview as its hint.
#[tokio::test]
async fn create_1_2_an_apply_without_a_preview_is_held_with_one() {
    let h = H::new(92).await;
    let (status, b) = h.send(payload()).await;
    assert_eq!(status, axum::http::StatusCode::ACCEPTED, "{b}");
    assert_eq!(b["type"], NEXT_STEP);
    assert_eq!(b["payload"]["expects"][0]["typeUri"], CREATE);
    assert_eq!(b["payload"]["expects"][0]["hint"]["outcome"], "preview");
}

/// VTI-KEY-180, CONVENTIONS §6.1 – 6.2: the approved plan applies, the DID is
/// recorded with its log, the keys activate, and `did.create` is audited.
/// Sent again, the spent preview is stale.
#[tokio::test]
async fn vti_key_180_an_approved_creation_applies_once() {
    let h = H::new(93).await;
    let id = h.approved_preview().await;
    let (status, b) = h.apply(&id).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{b}");
    let r = &b["payload"];
    assert_eq!(r["outcome"], "applied", "{r}");
    conforms(r);
    let did = r["did"].as_str().unwrap();
    assert_eq!(r["publication"]["selfPublish"], true);
    assert!(
        r["publication"]["artifacts"][0]["content"]
            .as_str()
            .unwrap()
            .contains(did)
    );
    assert!(
        r["keys"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|k| k["state"] != "committed")
            .all(|k| k["state"] == "active"),
        "{r}"
    );
    let record = crate::webvh_store::get_did(&h.state.webvh_ks, did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.context_id, CONTEXT);
    // As stored, not as read: `vta/webvh/dids/get` answers at least 1.
    let row = h
        .state
        .webvh_ks
        .get_raw(format!("did:{did}"))
        .await
        .unwrap();
    let row: Value = serde_json::from_slice(&row.unwrap()).unwrap();
    assert_eq!(row["nextFragmentId"], 1, "{row}");
    assert!(
        PlanStore::new(&h.state.dids_plans_ks)
            .get(&id)
            .await
            .unwrap()
            .is_none_or(|p| p.state != PlanState::Pending)
    );

    // Apply twice.
    let (_, again) = h.apply(&id).await;
    assert_eq!(code(&again), "vta/dids:previewStale", "{again}");
}

/// CONVENTIONS §6.1 item 1: an unknown or altered preview is stale.
#[tokio::test]
async fn vti_key_180_a_stale_or_altered_preview_is_refused() {
    let h = H::new(94).await;
    let (_, b) = h.apply("pv_00000000000000000000000000000000").await;
    assert_eq!(code(&b), "vta/dids:previewStale", "{b}");

    let id = h.approved_preview().await;
    let mut altered = payload();
    altered["previewId"] = json!(id);
    altered["label"] = json!("not what was approved");
    let (_, b) = h.send(altered).await;
    assert_eq!(code(&b), "vta/dids:previewStale", "{b}");
}

/// CONVENTIONS §6.2: a step-up approved for one plan does not apply another.
#[tokio::test]
async fn vti_key_180_a_step_up_for_another_plan_does_not_apply_this_one() {
    let h = H::new(95).await;
    let first = h.approved_preview().await;
    let second = h.preview().await["preview"]["previewId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(first, second);
    let (status, b) = h.apply(&second).await;
    assert_eq!(status, axum::http::StatusCode::ACCEPTED, "{b}");
    assert_eq!(b["payload"]["expects"][0]["typeUri"], APPROVE_RESPONSE);
}

/// CONVENTIONS §7: a caller without the context is told the context is not
/// found, before anything is minted; a different caller cannot apply
/// another's preview.
#[tokio::test]
async fn vti_key_110_a_caller_of_another_context_is_refused_not_found() {
    let h = H::new(96).await;
    let outsider = auth_for(&h.caller, &["other"]);
    let mut p = payload();
    p["dryRun"] = json!(true);
    let (_, b) = h.send_as(&outsider, p).await;
    assert_eq!(code(&b), "vta/dids:notFound", "{b}");

    let id = h.approved_preview().await;
    let stranger = auth_for(&did_key(&SigningKey::from_bytes(&[7u8; 32])).0, &[CONTEXT]);
    let mut p = payload();
    p["previewId"] = json!(id);
    let (_, b) = h.send_as(&stranger, p).await;
    assert_eq!(code(&b), "vta/dids:previewStale", "{b}");
}

/// R2.1: an apply that published and died before committing is resumed by the
/// same request once its lease runs out, with the same identity.
#[tokio::test]
async fn r2_1_an_apply_interrupted_after_publishing_resumes() {
    let h = H::new(97).await;
    let id = h.approved_preview().await;
    let plans = PlanStore::new(&h.state.dids_plans_ks);
    let plan = plans.get(&id).await.unwrap().unwrap();
    let did = plan.preview["document"]["id"].as_str().unwrap().to_string();

    // Claim as the dead apply did, a lease ago.
    let digest = vta_key_roles::plan::request_digest(CREATE, &{
        let mut p = payload();
        p["previewId"] = json!(id);
        p
    })
    .unwrap();
    let request = vta_key_roles::plan::ApplyRequest {
        type_uri: CREATE,
        caller: &h.caller,
        request_digest: &digest,
        current_version_id: None,
    };
    let past = affinidi_time::unix_seconds(crate::clock::now()) - APPLY_LEASE_SECS - 1;
    let _claimed = plans.claim(&id, &request, past).await.unwrap();

    let (status, b) = h.apply(&id).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{b}");
    assert_eq!(b["payload"]["did"], json!(did));
}

/// A live claim is not resumed: two applies never publish together.
#[tokio::test]
async fn r2_1_a_live_apply_is_not_resumed() {
    let h = H::new(98).await;
    let id = h.approved_preview().await;
    let plans = PlanStore::new(&h.state.dids_plans_ks);
    let mut p = payload();
    p["previewId"] = json!(id);
    let digest = vta_key_roles::plan::request_digest(CREATE, &p).unwrap();
    let request = vta_key_roles::plan::ApplyRequest {
        type_uri: CREATE,
        caller: &h.caller,
        request_digest: &digest,
        current_version_id: None,
    };
    let _claimed = plans
        .claim(
            &id,
            &request,
            affinidi_time::unix_seconds(crate::clock::now()),
        )
        .await
        .unwrap();
    let (_, b) = h.apply(&id).await;
    assert_eq!(code(&b), "vta/dids:previewStale", "{b}");
}

/// CONVENTIONS §5.1, VTI-KEY-118: level 3 is refused `unsupportedKeyType`;
/// a recovery commitment at level 2 is `assuranceLevelMismatch`.
#[tokio::test]
async fn vti_key_118_level_3_is_refused_and_level_2_takes_no_commitment() {
    let h = H::new(99).await;
    let mut p = payload();
    p["assuranceLevel"] = json!(3);
    p["dryRun"] = json!(true);
    let (_, b) = h.send(p).await;
    assert_eq!(code(&b), "vta/dids:unsupportedKeyType", "{b}");

    let mut p = payload();
    p["dryRun"] = json!(true);
    p["recoveryCommitment"] = json!({
        "keyType": "ed25519",
        "publicKeyMultibase": did_key(&SigningKey::from_bytes(&[3u8; 32])).1,
    });
    let (_, b) = h.send(p).await;
    assert_eq!(code(&b), "vta/dids:assuranceLevelMismatch", "{b}");
}

/// CONVENTIONS §4 items 1 and 7: a template that is not a key-role template is
/// refused `templateNotKeyRole`; an unknown one `templateNotFound`.
#[tokio::test]
async fn create_1_2_only_a_key_role_template_creates() {
    let h = H::new(100).await;
    let mut p = payload();
    p["dryRun"] = json!(true);
    p["template"] = json!("did-host-http");
    let (_, b) = h.send(p).await;
    assert_eq!(code(&b), "vta/dids/create:templateNotKeyRole", "{b}");

    let mut p = payload();
    p["dryRun"] = json!(true);
    p["template"] = json!("no-such-template");
    let (_, b) = h.send(p).await;
    assert_eq!(code(&b), "vta/dids/create:templateNotFound", "{b}");
}

/// CONVENTIONS §17: an ineligible method is refused before anything else.
#[tokio::test]
async fn vti_key_170_an_ineligible_method_is_refused() {
    let h = H::new(101).await;
    let mut p = payload();
    p["dryRun"] = json!(true);
    p["method"] = json!("key");
    let (_, b) = h.send(p).await;
    assert_eq!(code(&b), "vta/dids:methodNotEligible", "{b}");
}

/// A global copy of `vtc-key-roles` named `name`, changed by `edit`.
async fn store_variant(h: &H, name: &str, edit: impl FnOnce(&mut Value)) {
    let mut tpl =
        serde_json::to_value(vta_sdk::did_templates::load_embedded("vtc-key-roles").unwrap())
            .unwrap();
    tpl["name"] = json!(name);
    edit(&mut tpl);
    let record = vta_sdk::did_templates::DidTemplateRecord {
        template: serde_json::from_value(tpl).unwrap(),
        scope: vta_sdk::did_templates::Scope::Global,
        created_at: 0,
        updated_at: 0,
        created_by: "test".into(),
    };
    vta_support::did_templates::store_global_template(&h.state.did_templates_ks, &record)
        .await
        .unwrap();
}

/// CONVENTIONS §4 item 7: a template's `keyAssurance.minimum` is a floor.
#[tokio::test]
async fn create_1_2_a_template_floor_refuses_a_lower_level() {
    let h = H::new(102).await;
    store_variant(&h, "vtc-floor-3", |t| {
        t["defaults"]["keyAssurance"]["minimum"] = json!(3);
    })
    .await;
    let mut p = payload();
    p["dryRun"] = json!(true);
    p["template"] = json!("vtc-floor-3");
    let (_, b) = h.send(p).await;
    assert_eq!(
        code(&b),
        "vta/dids/create:assuranceLevelBelowTemplate",
        "{b}"
    );
}

/// A controller a template names, other than the DID, needs the rights for a key
/// of the caller's.
#[tokio::test]
async fn a_template_with_another_controller_needs_the_rights_for_a_key() {
    use crate::auth::standing;
    use vti_common::acl::{AclEntry, Capability, Role};
    let h = H::new(103).await;
    for (name, controller) in [("vtc-own", "{DID}"), ("vtc-other", "{URL}")] {
        store_variant(&h, name, |t| {
            t["document"]["controller"] = json!(controller)
        })
        .await;
    }
    let auth = AuthClaims {
        session_id: "session".into(),
        amr: vec!["did".into()],
        ..h.auth()
    };
    let mint = vec![Capability::KeyMint];
    let both = vec![Capability::KeyMint, Capability::KeyExport];
    for (template, rights, refused) in [
        ("vtc-own", &mint, false),
        ("vtc-other", &mint, true),
        ("vtc-other", &both, false),
    ] {
        let entry = AclEntry::new(h.caller.clone(), Role::Admin, "test")
            .with_contexts(vec![CONTEXT.into()])
            .with_capabilities(rights.clone());
        vti_common::acl::store_acl_entry(&h.state.acl_ks, &entry)
            .await
            .unwrap();
        let mut p = payload();
        p["dryRun"] = json!(true);
        p["template"] = json!(template);
        let ask = h.send_as(&auth, p);
        let (status, b) = standing::with_dispatch(
            &h.state,
            standing::ClaimsSource::Entry,
            &auth,
            Vec::new(),
            ask,
        )
        .await;
        let text = b.to_string();
        assert_eq!(text.contains("key-export"), refused, "{template}: {b}");
        assert_eq!(!status.is_success(), refused, "{template}: {b}");
    }
}

/// CONVENTIONS §4 item 2: `authenticator` keys are enrolled, never created.
#[tokio::test]
async fn create_1_2_an_authenticator_layout_is_not_applicable() {
    let h = H::new(103).await;
    store_variant(&h, "vtc-authenticator", |t| {
        t["keyRoles"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "role": "authenticator", "algorithms": ["p256"] }));
    })
    .await;
    let mut p = payload();
    p["dryRun"] = json!(true);
    p["template"] = json!("vtc-authenticator");
    let (_, b) = h.send(p).await;
    assert_eq!(code(&b), "vta/dids:notApplicableToRole", "{b}");
}

/// A profile parameter this VTA does not act on is refused, never dropped: a
/// creation that ignored it would publish an identity other than the one
/// approved.
#[tokio::test]
async fn create_1_2_an_unsupported_method_parameter_is_refused() {
    let h = H::new(104).await;
    let mut p = payload();
    p["dryRun"] = json!(true);
    p["methodParameters"] = json!({
        "url": "https://vtc.example/",
        "presentAs": "scid:vh",
        "scidAlsoKnownAs": true,
    });
    let (_, b) = h.send(p).await;
    assert_eq!(code(&b), "vta/dids:methodParameterUnsupported", "{b}");
}

/// A `ttlSeconds` past the ceiling is refused: a replaced key is held for it.
#[tokio::test]
async fn a_ttl_past_the_ceiling_is_refused() {
    let h = H::new(106).await;
    let longest = crate::operations::did_webvh::MAX_DOCUMENT_TTL_SECS;
    let mut p = payload();
    p["dryRun"] = json!(true);
    for (ttl, refused) in [(longest, false), (longest + 1, true)] {
        p["methodParameters"] = json!({ "url": "https://vtc.example/", "ttlSeconds": ttl });
        let (_, b) = h.send(p.clone()).await;
        assert_eq!(
            b.to_string().contains("exceeds the maximum"),
            refused,
            "{b}"
        );
    }
}

/// VTI-KEY-223, CONVENTIONS §2.2 and §14 item 2: a built-in key-role template
/// binds an ML-DSA-44 `attestation` key beside the Ed25519 one. Both are
/// minted, published under `assertionMethod` and `keyRoles.attestation`, held
/// as attestation keys (never exportable, a DID's verification method) and
/// gated alike. The Ed25519 key stays first, because a node signs
/// sealed-transfer assertions and its classical proofs with
/// `keyRoles.attestation[0]` (`vta_sdk::node_keys`).
#[tokio::test]
async fn vti_key_223_a_builtin_template_binds_an_ml_dsa_44_attestation_key_beside_ed25519() {
    use vta_key_roles::key_use::KeyUse;

    let h = H::new(105).await;
    let id = h.approved_preview().await;
    let (status, b) = h.apply(&id).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{b}");
    let r = &b["payload"];
    conforms(r);
    let did = r["did"].as_str().unwrap();

    // Minted and active: one attestation key of each algorithm, each with its
    // verification method and attestation's custody.
    let attestation: Vec<&Value> = r["keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k["role"] == "attestation")
        .collect();
    let types: Vec<&str> = attestation
        .iter()
        .map(|k| k["keyType"].as_str().unwrap())
        .collect();
    assert_eq!(types, ["ed25519", "mldsa44"], "{r}");
    for k in &attestation {
        assert_eq!(k["state"], "active", "{k}");
        assert_eq!(k["relationships"], json!(["assertionMethod"]), "{k}");
        assert_eq!(k["custody"]["neverExportable"], true, "{k}");
    }
    let vm = |k: &Value| k["verificationMethod"].as_str().unwrap().to_string();
    let (classical, pq) = (vm(attestation[0]), vm(attestation[1]));

    // Published: the log's document lists both, Ed25519 first, and a node
    // reading its own keys signs with the Ed25519 one.
    let log = r["publication"]["artifacts"][0]["content"]
        .as_str()
        .unwrap();
    let entry: Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
    let doc = &entry["state"];
    let fragment = |id: &str| format!("#{}", id.rsplit_once('#').unwrap().1);
    let listed = |v: &Value| -> Vec<String> {
        v.as_array()
            .unwrap_or_else(|| panic!("not a list: {v}"))
            .iter()
            .map(|e| fragment(e.as_str().unwrap()))
            .collect()
    };
    let expected = vec![fragment(&classical), fragment(&pq)];
    assert_eq!(listed(&doc["keyRoles"]["attestation"]), expected, "{doc}");
    assert_eq!(listed(&doc["assertionMethod"]), expected, "{doc}");
    let ids = vta_sdk::node_keys::NodeKeyIds::from_document(did, doc).unwrap();
    assert_eq!(ids.signing, classical);
    let method = doc["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| fragment(m["id"].as_str().unwrap()) == fragment(&pq))
        .unwrap_or_else(|| panic!("no method {pq}: {doc}"));
    let (_, bytes) = multibase::decode(method["publicKeyMultibase"].as_str().unwrap()).unwrap();
    assert!(
        bytes.starts_with(vta_sdk::keys::KeyType::MlDsa44.multicodec_public()),
        "an ML-DSA-44 Multikey"
    );
    // VTI-KEY-150: the fragment is derived from the key, and short enough for
    // a DID URL (the key's own multibase is about 1 770 characters).
    assert!(fragment(&pq).len() <= 65, "{pq}");

    // Held as attestation keys, both alike.
    for id in [&classical, &pq] {
        let record: crate::keys::KeyRecord = h
            .state
            .keys_ks
            .get(crate::keys::store_key(id))
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("no key record for {id}"));
        assert_eq!(record.exportable, Some(false), "{id}");
        assert_eq!(
            record.purpose,
            Some(vta_sdk::keys::KeyPurpose::DidVerificationMethod),
            "{id}"
        );
        let bound = crate::operations::dids::role_keys::binding(&h.state.keys_ks, id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (bound.did.as_str(), bound.role.as_str()),
            (did, "attestation")
        );

        // Gated alike (VTI-VTA-009): neither signs through a general door.
        let refused = crate::operations::key_custody::require_key_use(
            &h.state.keys_ks,
            &h.state.audit_sink,
            "did:key:z6MkGateCaller",
            id,
            KeyUse::GeneralSigning,
            "test",
        )
        .await;
        assert!(refused.is_err(), "{id} signed through a general door");
    }
    let pq_record: crate::keys::KeyRecord = h
        .state
        .keys_ks
        .get(crate::keys::store_key(&pq))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pq_record.key_type, vta_sdk::keys::KeyType::MlDsa44);
}

/// CONVENTIONS §2.2 (`vta/dids/_shared/0.3`): the attestation role may hold an
/// ML-DSA-87 key, and 1.3 mints one. 1.2 speaks `vta/dids/_shared/0.2`, whose
/// response cannot name `mldsa87`, so the same layout is
/// `vta/dids:unsupportedKeyType` there, before anything is minted.
#[tokio::test]
async fn vti_key_110_an_ml_dsa_87_attestation_key_is_created_at_1_3_and_later() {
    let h = H::new(104).await;
    store_variant(&h, "vtc-pq-attestation", |t| {
        t["keyRoles"][0] = json!({ "role": "attestation", "algorithms": ["mldsa87"] });
    })
    .await;
    let mut p = payload();
    p["dryRun"] = json!(true);
    p["template"] = json!("vtc-pq-attestation");

    let auth = h.auth();
    let out = handle_create(&h.state, &auth, doc_with(&auth.did, CREATE_1_2, p.clone())).await;
    let b = body(&out);
    assert_eq!(code(&b), "vta/dids:unsupportedKeyType", "{b}");

    let (status, b) = h.send(p).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{b}");
    let r = &b["payload"];
    conforms(r);
    assert!(
        r["keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["role"] == "attestation" && k["keyType"] == "mldsa87"),
        "{r}"
    );
}

/// CONVENTIONS §2.2 (`vta/dids/_shared/0.4`): the messaging role may hold an
/// ML-KEM-1024 key beside its X25519 one, and 1.4 mints it. 1.3's response
/// cannot name `mlkem1024`, so the same layout is refused there.
#[tokio::test]
async fn an_ml_kem_1024_messaging_key_is_created_at_1_4_only() {
    let h = H::new(106).await;
    store_variant(&h, "vtc-pq-messaging", |t| {
        t["keyRoles"][2] = json!({ "role": "messaging", "algorithms": ["x25519", "mlkem1024"] });
    })
    .await;
    let mut p = payload();
    p["dryRun"] = json!(true);
    p["template"] = json!("vtc-pq-messaging");

    let auth = h.auth();
    let out = handle_create(&h.state, &auth, doc_with(&auth.did, CREATE_1_3, p.clone())).await;
    let b = body(&out);
    assert_eq!(code(&b), "vta/dids:unsupportedKeyType", "{b}");

    let (status, b) = h.send(p).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{b}");
    let r = &b["payload"];
    conforms(r);
    let messaging: Vec<&Value> = r["keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k["role"] == "messaging")
        .collect();
    assert!(messaging.iter().any(|k| k["keyType"] == "x25519"), "{r}");
    assert!(messaging.iter().any(|k| k["keyType"] == "mlkem1024"), "{r}");
}

/// A DID from a template whose messaging role names X25519 and ML-KEM-1024
/// publishes both under `keyAgreement`, and the VTA holds both secrets, so
/// either envelope a sender picks opens.
#[tokio::test]
async fn a_pq_messaging_template_publishes_x25519_and_ml_kem_1024_key_agreement() {
    let h = H::new(107).await;
    store_variant(&h, "vtc-pq-messaging", |t| {
        t["keyRoles"][2] = json!({ "role": "messaging", "algorithms": ["x25519", "mlkem1024"] });
    })
    .await;
    let mut p = payload();
    p["template"] = json!("vtc-pq-messaging");
    let mut dry = p.clone();
    dry["dryRun"] = json!(true);
    let (_, b) = h.send(dry).await;
    let preview_id = b["payload"]["preview"]["previewId"].clone();
    p["previewId"] = preview_id;
    let (status, b) = h.send(p.clone()).await;
    assert_eq!(status, axum::http::StatusCode::ACCEPTED, "{b}");
    h.approve(&b["payload"]["expects"][0]["hint"]).await;
    let (status, b) = h.send(p).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{b}");
    let r = &b["payload"];
    conforms(r);

    let log = r["publication"]["artifacts"][0]["content"]
        .as_str()
        .unwrap();
    let entry: Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
    let doc = &entry["state"];
    let methods = doc["verificationMethod"].as_array().unwrap();
    let key_agreement: Vec<vta_sdk::keys::KeyType> = doc["keyAgreement"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| {
            let id = id.as_str().unwrap();
            let m = methods
                .iter()
                .find(|m| {
                    m["id"]
                        .as_str()
                        .unwrap()
                        .ends_with(id.rsplit('#').next().unwrap())
                })
                .unwrap_or_else(|| panic!("no method {id}: {doc}"));
            let (_, bytes) = multibase::decode(m["publicKeyMultibase"].as_str().unwrap()).unwrap();
            [
                vta_sdk::keys::KeyType::X25519,
                vta_sdk::keys::KeyType::MlKem1024,
            ]
            .into_iter()
            .find(|t| bytes.starts_with(t.multicodec_public()))
            .unwrap_or_else(|| panic!("not a key-agreement Multikey: {m}"))
        })
        .collect();
    assert_eq!(
        key_agreement,
        [
            vta_sdk::keys::KeyType::X25519,
            vta_sdk::keys::KeyType::MlKem1024
        ],
        "{doc}"
    );

    for k in r["keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k["role"] == "messaging")
    {
        let id = k["verificationMethod"].as_str().unwrap();
        let record: crate::keys::KeyRecord = h
            .state
            .keys_ks
            .get(crate::keys::store_key(id))
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("no key record for {id}"));
        assert_eq!(record.key_type.to_string(), k["keyType"].as_str().unwrap());
    }
}

/// `h`'s caller as a service entry on [`CONTEXT`] holding `caps`.
async fn service(h: &H, caps: Vec<vti_common::acl::Capability>) -> AuthClaims {
    let entry = crate::acl::AclEntry::new(&h.caller, crate::acl::Role::Initiator, "did:key:zRoot")
        .with_contexts(vec![CONTEXT.into()])
        .with_capabilities(caps);
    vti_common::acl::store_acl_entry(&h.state.acl_ks, &entry)
        .await
        .unwrap();
    AuthClaims {
        role: crate::acl::Role::Initiator,
        ..h.auth()
    }
}

async fn primary_did(h: &H) -> Option<String> {
    crate::contexts::get_context(&h.state.contexts_ks, CONTEXT)
        .await
        .unwrap()
        .unwrap()
        .did
}

/// Preview, then apply, as `auth`: the apply's answer.
async fn preview_and_apply(h: &H, auth: &AuthClaims) -> (axum::http::StatusCode, Value) {
    let (status, b) = h.send_as(auth, payload()).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{b}");
    let mut p = payload();
    p["previewId"] = b["payload"]["preview"]["previewId"].clone();
    h.send_as(auth, p).await
}

/// VTI-CTX-043, VTI-KEY-180: a service owner holding `context-did-create`
/// creates a level-2 identity without a step-up, and it becomes the primary DID
/// of a context that had none. The next creation there names nothing, and waits
/// for a step-up as any other.
#[tokio::test]
async fn vti_ctx_043_a_service_creates_a_level_2_primary_did_without_a_step_up() {
    use vti_common::acl::Capability;
    let h = H::new(120).await;
    let auth = service(
        &h,
        vec![Capability::ServiceOwner, Capability::ContextDidCreate],
    )
    .await;

    let (status, b) = preview_and_apply(&h, &auth).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{b}");
    let r = &b["payload"];
    assert_eq!(r["outcome"], "applied", "{r}");
    conforms(r);
    let did = r["did"].as_str().unwrap().to_string();
    assert_eq!(primary_did(&h).await.as_deref(), Some(did.as_str()));

    let (status, b) = h.send_as(&auth, payload()).await;
    assert_eq!(status, axum::http::StatusCode::ACCEPTED, "{b}");
    assert_eq!(primary_did(&h).await, Some(did));
}

/// VTI-KEY-180: without the capability a service owner's creation waits for a
/// step-up and names nothing; and a grant withdrawn between the preview and the
/// apply no longer stands in for one.
#[tokio::test]
async fn vti_key_180_a_service_without_context_did_create_waits_for_a_step_up() {
    use vti_common::acl::Capability;
    let h = H::new(121).await;
    let auth = service(&h, vec![Capability::ServiceOwner]).await;
    let (status, b) = h.send_as(&auth, payload()).await;
    assert_eq!(status, axum::http::StatusCode::ACCEPTED, "{b}");

    let auth = service(
        &h,
        vec![Capability::ServiceOwner, Capability::ContextDidCreate],
    )
    .await;
    let (_, b) = h.send_as(&auth, payload()).await;
    let mut p = payload();
    p["previewId"] = b["payload"]["preview"]["previewId"].clone();
    service(&h, vec![Capability::ServiceOwner]).await;
    let (status, b) = h.send_as(&auth, p).await;
    assert_eq!(status, axum::http::StatusCode::ACCEPTED, "{b}");
    assert_eq!(primary_did(&h).await, None);
}

/// VTI-CTX-043 item 1: on an entry outside any service the capability confers
/// nothing, and the creation is refused.
#[tokio::test]
async fn vti_ctx_043_context_did_create_outside_a_service_creates_nothing() {
    use vti_common::acl::Capability;
    let h = H::new(122).await;
    let auth = service(&h, vec![Capability::ContextDidCreate]).await;
    let (status, b) = h.send_as(&auth, payload()).await;
    assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{b}");
    assert!(b.to_string().contains("item 1"), "{b}");
    assert_eq!(refusals(&h).await, 1);
    assert_eq!(primary_did(&h).await, None);
}

/// VTI-CTX-028: an administrator's creation names no primary DID, and is
/// approved as before.
#[tokio::test]
async fn vti_key_180_an_administrators_creation_still_names_nothing() {
    let h = H::new(123).await;
    let id = h.approved_preview().await;
    let (status, b) = h.apply(&id).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{b}");
    assert_eq!(primary_did(&h).await, None);
}

/// A service's preview on a context with no primary DID, its plan claimed under
/// the grant a lease ago by an apply that stopped: the apply request, the DID.
async fn interrupted_service_create(h: &H, auth: &AuthClaims) -> (Value, String) {
    interrupted_create_of(h, auth, payload()).await
}

/// [`interrupted_service_create`] of the creation `p` asks for.
async fn interrupted_create_of(h: &H, auth: &AuthClaims, mut p: Value) -> (Value, String) {
    let (status, b) = h.send_as(auth, p.clone()).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{b}");
    let id = b["payload"]["preview"]["previewId"].as_str().unwrap();
    p["previewId"] = json!(id);
    let plans = PlanStore::new(&h.state.dids_plans_ks);
    let plan = plans.get(id).await.unwrap().unwrap();
    let did = plan.preview["document"]["id"].as_str().unwrap().to_string();
    let digest = vta_key_roles::plan::request_digest(CREATE, &p).unwrap();
    let request = vta_key_roles::plan::ApplyRequest {
        type_uri: CREATE,
        caller: &h.caller,
        request_digest: &digest,
        current_version_id: None,
    };
    let past = affinidi_time::unix_seconds(crate::clock::now()) - APPLY_LEASE_SECS - 1;
    let _claimed = plans
        .claim_under(id, &request, Some("entry-1"), past)
        .await
        .unwrap();
    (p, did)
}

fn opener() -> Vec<vti_common::acl::Capability> {
    use vti_common::acl::Capability;
    vec![Capability::ServiceOwner, Capability::ContextDidCreate]
}

/// R2.1: an apply that stopped after setting the primary DID is finished by the
/// same request, though the context now has one and the grant is gone. Held for
/// a step-up instead, its plan would lapse and its keys be destroyed.
#[tokio::test]
async fn r2_1_a_service_create_stopped_after_setting_the_primary_did_resumes() {
    let h = H::new(124).await;
    let auth = service(&h, opener()).await;
    let (request, did) = interrupted_service_create(&h, &auth).await;
    let mut ctx = crate::contexts::get_context(&h.state.contexts_ks, CONTEXT)
        .await
        .unwrap()
        .unwrap();
    // As the commit left it: the record, then the primary DID.
    let now = crate::clock::now();
    crate::webvh_store::store_did(
        &h.state.webvh_ks,
        &vta_sdk::webvh::WebvhDidRecord {
            did: did.clone(),
            server_id: "serverless".into(),
            mnemonic: String::new(),
            scid: did.split(':').nth(2).unwrap().into(),
            context_id: CONTEXT.into(),
            portable: false,
            log_entry_count: 1,
            pre_rotation_count: 1,
            next_fragment_id: 1,
            created_at: now,
            updated_at: now,
        },
    )
    .await
    .unwrap();
    ctx.did = Some(did.clone());
    crate::contexts::store_context(&h.state.contexts_ks, &ctx)
        .await
        .unwrap();
    service(&h, vec![vti_common::acl::Capability::ServiceOwner]).await;

    let (status, b) = h.send_as(&auth, request).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{b}");
    assert_eq!(b["payload"]["did"], json!(did));
    assert_eq!(primary_did(&h).await, Some(did));
}

/// A grant withdrawn while an apply was stopped before publishing no longer
/// stands in for the step-up: the same request waits for one.
#[tokio::test]
async fn vti_key_180_a_grant_withdrawn_before_publishing_is_not_resumed() {
    let h = H::new(128).await;
    let auth = service(&h, opener()).await;
    let (request, did) = interrupted_service_create(&h, &auth).await;
    service(&h, vec![vti_common::acl::Capability::ServiceOwner]).await;
    let (status, b) = h.send_as(&auth, request).await;
    assert_eq!(status, axum::http::StatusCode::ACCEPTED, "{b}");
    assert_eq!(primary_did(&h).await, None);
    assert!(
        crate::webvh_store::get_did(&h.state.webvh_ks, &did)
            .await
            .unwrap()
            .is_none()
    );
}

/// R2.1: a sub-service's creation that stopped once its publishing had started
/// is finished by the same request, though the service owner above it has lost
/// `context-did-create` since. Not yet published, it is refused.
#[tokio::test]
async fn r2_1_a_sub_service_create_resumes_after_its_owner_loses_the_grant() {
    use vti_common::acl::Capability;
    const OWNER: &str = "did:key:zOwner";
    const CHILD: &str = "vtc-example/agent";
    let h = H::new(129).await;
    crate::operations::contexts::create_context(
        &h.state.contexts_ks,
        &h.state.acl_ks,
        &h.auth(),
        "agent",
        "Agent".into(),
        None,
        Some(CONTEXT.into()),
        "test",
    )
    .await
    .unwrap();
    let owner = |caps: Vec<Capability>| {
        let mut e = crate::acl::AclEntry::new(OWNER, crate::acl::Role::Initiator, "did:key:zRoot")
            .with_contexts(vec![CONTEXT.into()])
            .with_capabilities(caps);
        e.entry_id = Some("owner-entry".into());
        e
    };
    let writer = owner(opener());
    let mut sub = crate::acl::AclEntry::new(&h.caller, crate::acl::Role::Initiator, OWNER)
        .with_contexts(vec![CHILD.into()])
        .with_capabilities(vec![Capability::ContextDidCreate])
        .written_by(&writer);
    sub.sub_service = true;
    for entry in [&writer, &sub] {
        vti_common::acl::store_acl_entry(&h.state.acl_ks, entry)
            .await
            .unwrap();
    }
    let auth = AuthClaims {
        role: crate::acl::Role::Initiator,
        allowed_contexts: vec![CHILD.into()],
        ..h.auth()
    };
    let mut create = payload();
    create["contextId"] = json!(CHILD);
    let (request, did) = interrupted_create_of(&h, &auth, create).await;
    let child_did = || async {
        crate::contexts::get_context(&h.state.contexts_ks, CHILD)
            .await
            .unwrap()
            .unwrap()
            .did
    };
    vti_common::acl::store_acl_entry(&h.state.acl_ks, &owner(vec![Capability::ServiceOwner]))
        .await
        .unwrap();

    let (status, b) = h.send_as(&auth, request.clone()).await;
    assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{b}");
    assert_eq!(child_did().await, None);

    PlanStore::new(&h.state.dids_plans_ks)
        .record_publish_attempt(
            request["previewId"].as_str().unwrap(),
            affinidi_time::unix_seconds(crate::clock::now()),
        )
        .await
        .unwrap();
    // Another request under the same plan is still judged by the grant.
    let mut other = request.clone();
    other["label"] = json!("another");
    let (status, b) = h.send_as(&auth, other).await;
    assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{b}");

    let (status, b) = h.send_as(&auth, request).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{b}");
    assert_eq!(b["payload"]["did"], json!(did));
    assert_eq!(child_did().await, Some(did));
}

/// R2.1: the reconciler finishing a service's stopped creation sets the primary
/// DID too, under the grant the claim recorded.
#[tokio::test]
async fn r2_1_the_reconciler_sets_the_primary_did_of_a_service_create() {
    let h = H::new(125).await;
    let auth = service(&h, opener()).await;
    let (request, did) = interrupted_service_create(&h, &auth).await;
    let plans = PlanStore::new(&h.state.dids_plans_ks);
    let claimed = plans
        .take_over(
            request["previewId"].as_str().unwrap(),
            affinidi_time::unix_seconds(crate::clock::now()),
            APPLY_LEASE_SECS,
        )
        .await
        .unwrap()
        .expect("stalled");
    crate::operations::did_webvh::key_roles::finish_creation(
        &h.state.webvh_ks,
        &h.state.contexts_ks,
        &h.state.audit_sink,
        &h.state.keys_ks,
        &plans,
        claimed,
    )
    .await
    .unwrap();
    assert_eq!(primary_did(&h).await, Some(did));
}

/// A context within `h`'s service, and the applies of its owner and of a
/// sub-service there, each previewed while the context has no primary DID.
async fn two_openers(h: &H, name: &str) -> (String, [(AuthClaims, Value); 2]) {
    let child = format!("{CONTEXT}/{name}");
    let owner = service(h, opener()).await;
    crate::operations::contexts::create_context(
        &h.state.contexts_ks,
        &h.state.acl_ks,
        &owner,
        name,
        "Agent".into(),
        None,
        Some(CONTEXT.into()),
        "test",
    )
    .await
    .unwrap();
    let writer = vti_common::acl::get_acl_entry(&h.state.acl_ks, &h.caller)
        .await
        .unwrap()
        .unwrap();
    let sub = AuthClaims {
        did: "did:key:zSubService".into(),
        allowed_contexts: vec![child.clone()],
        ..owner.clone()
    };
    let mut entry = crate::acl::AclEntry::new(&sub.did, crate::acl::Role::Initiator, &h.caller)
        .with_contexts(vec![child.clone()])
        .with_capabilities(vec![vti_common::acl::Capability::ContextDidCreate])
        .written_by(&writer);
    entry.sub_service = true;
    vti_common::acl::store_acl_entry(&h.state.acl_ks, &entry)
        .await
        .unwrap();

    let mut applies = Vec::new();
    for auth in [owner, sub] {
        let mut request = payload();
        request["contextId"] = json!(child);
        let (status, b) = h.send_as(&auth, request.clone()).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{b}");
        request["previewId"] = b["payload"]["preview"]["previewId"].clone();
        applies.push((auth, request));
    }
    (child, applies.try_into().unwrap())
}

async fn did_of(h: &H, context: &str) -> Option<String> {
    crate::contexts::get_context(&h.state.contexts_ks, context)
        .await
        .unwrap()
        .unwrap()
        .did
}

/// How many creations were refused, and alerted on, under `context-did-create`.
async fn refusals(h: &H) -> usize {
    let rows = h.state.audit_ks.prefix_iter_raw("log:").await.unwrap();
    rows.iter()
        .filter(|(_, row)| {
            String::from_utf8_lossy(row)
                .contains(crate::operations::dids::primary::CONTEXT_DID_CREATE_DENIED_ACTION)
        })
        .count()
}

/// VTI-CTX-043: a service owner and its sub-service race for one context: one
/// creation becomes its primary DID, and the other waits for a step-up, creating
/// nothing. The tests after this one force each order.
#[tokio::test]
async fn vti_ctx_043_of_two_racing_creations_one_is_created() {
    let h = H::new(126).await;
    let (child, [one, two]) = two_openers(&h, "agent").await;
    let (a, b) = tokio::join!(h.send_as(&one.0, one.1), h.send_as(&two.0, two.1));
    let mut statuses = [a.0.as_u16(), b.0.as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 202], "{} {}", a.1, b.1);
    let created = if a.0.as_u16() == 200 { a.1 } else { b.1 };
    assert_eq!(
        did_of(&h, &child).await.as_deref(),
        created["payload"]["did"].as_str()
    );
    assert_eq!(refusals(&h).await, 0);
}

/// VTI-CTX-043, VTI-KEY-180: the context got its primary DID before the second
/// creation is judged. That one names nothing, so it waits for a step-up.
#[tokio::test]
async fn vti_ctx_043_a_creation_after_another_waits_for_a_step_up() {
    let h = H::new(132).await;
    let (child, [one, two]) = two_openers(&h, "after").await;
    let (status, b) = h.send_as(&one.0, one.1).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{b}");
    let first = did_of(&h, &child).await;
    assert!(first.is_some());
    let (status, b) = h.send_as(&two.0, two.1).await;
    assert_eq!(status, axum::http::StatusCode::ACCEPTED, "{b}");
    assert_eq!(did_of(&h, &child).await, first);
    assert_eq!(refusals(&h).await, 0);
}

/// The same where the context gets it after the second creation was judged and
/// before it begins: it is judged again, and waits for a step-up.
#[tokio::test]
async fn vti_ctx_043_a_creation_overtaken_before_it_begins_waits_for_a_step_up() {
    use crate::operations::did_webvh::concurrency::DID_UPDATE_LOCKS;
    let h = H::new(130).await;
    let (child, [_, two]) = two_openers(&h, "overtaken").await;
    let lock = format!("context-primary:{child}");
    let applying = DID_UPDATE_LOCKS.acquire(&lock).await;
    let overtake = async {
        // Judged, it waits for the one that is applying.
        while DID_UPDATE_LOCKS.users(&lock) < 2 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let mut ctx = crate::contexts::get_context(&h.state.contexts_ks, &child)
            .await
            .unwrap()
            .unwrap();
        ctx.did = Some("did:key:zFirst".into());
        crate::contexts::store_context(&h.state.contexts_ks, &ctx)
            .await
            .unwrap();
        drop(applying);
    };
    let ((status, b), ()) = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        tokio::join!(h.send_as(&two.0, two.1), overtake)
    })
    .await
    .expect("the creation is judged and waits");
    assert_eq!(status, axum::http::StatusCode::ACCEPTED, "{b}");
    assert_eq!(did_of(&h, &child).await.as_deref(), Some("did:key:zFirst"));
    assert_eq!(refusals(&h).await, 0);
}

/// The same where the context gets it while the second creation is being judged,
/// after the context was read: nothing is refused or alerted on.
#[tokio::test]
async fn vti_ctx_043_a_primary_did_set_while_judging_refuses_nothing() {
    use crate::operations::did_webvh::key_roles::{AFTER_CONTEXT_READ, AfterContextRead};
    let h = H::new(131).await;
    let (child, [_, two]) = two_openers(&h, "judging").await;
    let (contexts, id) = (h.state.contexts_ks.clone(), child.clone());
    let set: AfterContextRead = std::sync::Arc::new(move || {
        let (contexts, id) = (contexts.clone(), id.clone());
        Box::pin(async move {
            let mut ctx = crate::contexts::get_context(&contexts, &id)
                .await
                .unwrap()
                .unwrap();
            ctx.did = Some("did:key:zFirst".into());
            crate::contexts::store_context(&contexts, &ctx)
                .await
                .unwrap();
        })
    });
    let (status, b) = AFTER_CONTEXT_READ
        .scope(set, h.send_as(&two.0, two.1))
        .await;
    assert_eq!(status, axum::http::StatusCode::ACCEPTED, "{b}");
    assert_eq!(did_of(&h, &child).await.as_deref(), Some("did:key:zFirst"));
    assert_eq!(refusals(&h).await, 0);
}

/// A dry run changes nothing, so it is not judged, or alerted on, as a use of
/// the capability.
#[tokio::test]
async fn vti_ctx_043_a_dry_run_is_not_refused() {
    let h = H::new(127).await;
    let auth = service(&h, vec![vti_common::acl::Capability::ContextDidCreate]).await;
    let mut p = payload();
    p["dryRun"] = json!(true);
    let (status, b) = h.send_as(&auth, p).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{b}");
}
