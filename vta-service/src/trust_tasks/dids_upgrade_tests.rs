//! `vta/dids/upgrade/1.1` and `1.2` end to end through the handler, over a
//! single-key identity `create_did_webvh` made (key-roles plan, step 8c-iii;
//! `vta/dids/upgrade/1.2`, *Conformance*; CONVENTIONS §3.5, §6, §7, §9.1,
//! §12), and the one admission of a level-1 update key to sign the raise
//! (`KeyUse::RaiseEntry`).

use affinidi_data_integrity::crypto_suites::CryptoSuite;
use affinidi_data_integrity::{DataIntegrityProof, prepare_sign_input};
use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
use ed25519_dalek::{Signer, SigningKey};
use multibase::Base;
use serde_json::{Value, json};
use trust_tasks_rs::Proof;

use super::*;
use crate::acl::Role;
use crate::operations::did_webvh::key_role_append::{AppendDeps, level_one_authority, read_head};
use crate::operations::key_custody::{RaiseHead, require_raise_key_use};

const UPGRADE: &str = "https://trusttasks.org/spec/vta/dids/upgrade/1.2";
const UPGRADE_1_1: &str = "https://trusttasks.org/spec/vta/dids/upgrade/1.1";
const CREATE: &str = "https://trusttasks.org/spec/vta/dids/create/1.3";
const ADD: &str = "https://trusttasks.org/spec/vta/dids/keys/add/1.2";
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

struct Caller {
    sk: SigningKey,
    auth: AuthClaims,
}

impl Caller {
    fn super_admin() -> Self {
        let sk = SigningKey::from_bytes(&[0x82; 32]);
        let did = did_key(&sk).0;
        Self {
            auth: auth_as(&did, Role::Admin, &[]),
            sk,
        }
    }

    fn context_admin() -> Self {
        let sk = SigningKey::from_bytes(&[0x83; 32]);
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

    /// A single-key did:webvh this VTA minted and holds, self-published,
    /// with `pre_rotation` committed keys (0: none).
    async fn level_one(&self, pre_rotation: u32) -> String {
        use crate::operations::did_webvh::{
            CreateDidWebvhDeps, CreateDidWebvhParams, create_did_webvh,
        };
        let config = self.state.config.read().await;
        let resolver = self.state.did_resolver.as_ref().unwrap();
        let deps = CreateDidWebvhDeps::from_app_state(&self.state, &config, resolver);
        let created = create_did_webvh(
            &deps,
            &Caller::super_admin().auth,
            CreateDidWebvhParams {
                context_id: CONTEXT.into(),
                server_id: None,
                url: Some("https://legacy.example/".into()),
                path_mode: Default::default(),
                domain: None,
                label: Some("legacy".into()),
                portable: false,
                add_mediator_service: false,
                add_tsp_service: Some(false),
                additional_services: None,
                pre_rotation_count: pre_rotation,
                did_document: None,
                did_log: None,
                set_primary: false,
                pre_derived: None,
                signing_key_id: None,
                ka_key_id: None,
                template: None,
                template_context: None,
                template_vars: std::collections::HashMap::new(),
                is_vta_identity: false,
                did_method: None,
                scid_also_known_as: Some(false),
            },
            "test",
        )
        .await
        .expect("a level-1 identity");
        created.did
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

    async fn call(&self, caller: &Caller, type_uri: &str, payload: Value) -> Value {
        body(
            &handle_upgrade(
                &self.state,
                &caller.auth,
                doc_with(&caller.auth.did, type_uri, payload),
            )
            .await,
        )
    }

    /// Preview, hold, approve and apply `payload`; the applied response.
    async fn raise(&self, caller: &Caller, payload: Value) -> Value {
        let b = self.call(caller, UPGRADE, payload.clone()).await;
        assert_eq!(
            b["payload"]["expects"][0]["hint"]["outcome"], "preview",
            "{b}"
        );
        let mut apply = payload;
        apply["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
        let held = self.call(caller, UPGRADE, apply.clone()).await;
        self.approve(caller, &held).await;
        let b = self.call(caller, UPGRADE, apply).await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        b["payload"].clone()
    }

    /// A level-2 key-role identity, created by `vta/dids/create/1.3`.
    async fn level_two(&self, caller: &Caller) -> String {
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
        b["payload"]["did"].as_str().unwrap().to_string()
    }

    async fn document(&self, did: &str) -> Value {
        read_head(&self.state.webvh_ks, did)
            .await
            .unwrap()
            .unwrap()
            .document
    }

    async fn add(&self, caller: &Caller, payload: Value) -> Value {
        let call = |payload: Value| async {
            body(
                &super::super::dids_keys_add::handle_keys_add(
                    &self.state,
                    &caller.auth,
                    doc_with(&caller.auth.did, ADD, payload),
                )
                .await,
            )
        };
        let b = call(payload.clone()).await;
        let mut apply = payload;
        apply["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
        let held = call(apply.clone()).await;
        self.approve(caller, &held).await;
        let b = call(apply).await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        b["payload"].clone()
    }

    async fn list(&self, caller: &Caller, did: &str) -> Value {
        let out = super::super::dids_keys::handle_keys_list(
            &self.state,
            &caller.auth,
            doc_with(&caller.auth.did, LIST, json!({ "did": did })),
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

fn ops(preview: &Value) -> Vec<String> {
    preview["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["op"].as_str().unwrap().to_string())
        .collect()
}

fn role_ids<'a>(doc: &'a Value, role: &str) -> Vec<&'a str> {
    doc["keyRoles"][role]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// A raise from level 1, end to end: the preview names every change, the
/// apply publishes the previewed document at level 2, and the identity is a
/// key-role identity whose update authority is a level-2 key — `keys/add`,
/// which signs only with a bound `update` key, works on it at once
/// (VTI-KEY-147, VTI-KEY-180; CONVENTIONS §3.5).
async fn raises_to_level_2(pre_rotation: u32) {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one(pre_rotation).await;
    let before = h.document(&did).await;
    assert!(vta_key_roles::is_single_key_identity(&before), "{before:#}");

    let payload = json!({ "did": did, "toLevel": 2, "previousKeys": "retire" });
    let mut dry = payload.clone();
    dry["dryRun"] = json!(true);
    let b = h.call(&sa, UPGRADE, dry).await;
    let p = &b["payload"];
    assert_eq!(p["outcome"], "preview", "{b}");
    assert_eq!(p["fromLevel"], 1);
    assert_eq!(p["assuranceLevel"], 2);
    let ops = ops(&p["preview"]);
    for op in [
        "retireKey",
        "addKey",
        "rotateUpdateKey",
        "commitUpdateKey",
        "declareAssuranceLevel",
    ] {
        assert!(ops.iter().any(|o| o == op), "{op} missing: {ops:?}");
    }
    assert_eq!(ops.iter().filter(|o| *o == "addKey").count(), 3, "{ops:?}");
    assert_eq!(p["preview"]["document"]["keyAssurance"]["level"], 2);

    let level_one = level_one_key(&h, &did).await;
    let scid = read_head(&h.state.webvh_ks, &did)
        .await
        .unwrap()
        .unwrap()
        .record
        .scid;
    let applied = h.raise(&sa, payload).await;
    assert_eq!(applied["fromLevel"], 1);
    // No live handle names the level-1 key any more.
    for raw in h
        .state
        .keys_ks
        .prefix_keys(format!("webvh:{scid}:").into_bytes())
        .await
        .unwrap()
    {
        let handle: crate::operations::did_webvh::webvh_keys::WebvhKeyHandle =
            h.state.keys_ks.get(raw).await.unwrap().unwrap();
        assert_ne!(
            handle.public_key, level_one,
            "a live handle of the level-1 key"
        );
    }
    assert_eq!(applied["assuranceLevel"], 2);
    let after = h.document(&did).await;
    let identity = vta_key_roles::check_key_role_identity(&after).expect("a key-role identity");
    assert_eq!(
        identity.declared_level(),
        vta_sdk::key_assurance::KeyAssuranceLevel::RoleSeparated
    );
    // The single key is retired: it is in the document no longer.
    let level_one_key = before["verificationMethod"][0]["publicKeyMultibase"].clone();
    assert!(!after.to_string().contains(level_one_key.as_str().unwrap()));
    for role in ["attestation", "operational", "messaging"] {
        assert_eq!(role_ids(&after, role).len(), 1, "{role}: {after:#}");
    }
    let listing = h.list(&sa, &did).await;
    assert_eq!(listing["assuranceLevel"], 2, "{listing:#}");

    // The change authority is a bound level-2 key now: the next change signs.
    h.add(
        &sa,
        json!({ "did": did, "role": "attestation", "keyType": "mldsa44" }),
    )
    .await;
    let audit = h.audit_text().await;
    assert!(audit.contains("did.upgrade"), "no did.upgrade row");
    assert!(audit.contains("key.raise_use"), "no key.raise_use row");
}

#[tokio::test]
async fn a_single_key_identity_is_raised_to_level_2_vti_key_147() {
    raises_to_level_2(1).await;
}

/// Without pre-rotation the raise is the entry that switches it on: it
/// commits the level-2 successor and restates no update keys.
#[tokio::test]
async fn a_raise_without_pre_rotation_switches_it_on() {
    raises_to_level_2(0).await;
}

/// `keep`: the single key stays in `authentication`, listed under
/// `keyRoles.operational` and nowhere else, and bound to that role; no other
/// `operational` key of its algorithm is minted (upgrade/1.2 item 4).
#[tokio::test]
async fn keep_binds_the_single_key_as_the_operational_key() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one(1).await;
    let before = h.document(&did).await;
    let single = before["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vm| {
            before["authentication"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a == &vm["id"])
        })
        .unwrap()["publicKeyMultibase"]
        .clone();
    h.raise(
        &sa,
        json!({ "did": did, "toLevel": 2, "previousKeys": "keep" }),
    )
    .await;
    let after = h.document(&did).await;
    let operational = role_ids(&after, "operational");
    assert_eq!(operational.len(), 1, "{after:#}");
    let vm = after["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vm| vm["id"] == operational[0])
        .unwrap();
    assert_eq!(vm["publicKeyMultibase"], single);
    assert!(
        role_ids(&after, "attestation")
            .iter()
            .all(|id| *id != operational[0])
    );
    // Bound to the role: the custody projection states it.
    let listing = h.list(&sa, &did).await;
    let key = listing["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["role"] == "operational")
        .unwrap()["keys"][0]
        .clone();
    assert_eq!(key["publicKeyMultibase"], single, "{listing:#}");
    assert!(key["custody"]["keyId"].is_string(), "{listing:#}");
}

/// `revoke`: the replaced keys stay in `verificationMethod` with `revoked`
/// set to `compromisedSince` (CONVENTIONS §9.1); a compromise time after the
/// request is `compromiseTimeInFuture` (VTI-KEY-121).
#[tokio::test]
async fn revoke_marks_the_replaced_keys_revoked() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one(1).await;

    let future = (chrono::Utc::now() + chrono::Duration::days(1))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let b = h
        .call(
            &sa,
            UPGRADE,
            json!({ "did": did, "toLevel": 2, "previousKeys": "revoke",
                    "compromisedSince": future, "dryRun": true }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids/upgrade:compromiseTimeInFuture", "{b}");

    h.raise(
        &sa,
        json!({ "did": did, "toLevel": 2, "previousKeys": "revoke",
                "compromisedSince": "2026-01-01T00:00:00Z" }),
    )
    .await;
    let after = h.document(&did).await;
    let revoked: Vec<&Value> = after["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|vm| vm.get("revoked").is_some())
        .collect();
    assert!(!revoked.is_empty(), "{after:#}");
    assert!(
        revoked
            .iter()
            .all(|vm| vm["revoked"] == "2026-01-01T00:00:00Z"),
        "{after:#}"
    );
}

/// Every refusal `vta/dids/upgrade` declares that this VTA reaches before
/// anything is minted, each audited `did.upgrade`.
#[tokio::test]
async fn refusals_are_the_declared_codes() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one(1).await;
    let level_two = h.level_two(&sa).await;
    let dry = |extra: Value| {
        let mut p = json!({ "did": did, "toLevel": 2, "previousKeys": "retire", "dryRun": true });
        for (k, v) in extra.as_object().unwrap() {
            p[k] = v.clone();
        }
        p
    };

    // Level 3: no role-key KEK, so nothing at level 3 can be minted.
    let b = h.call(&sa, UPGRADE, dry(json!({ "toLevel": 3 }))).await;
    assert_eq!(code(&b), "vta/dids:unsupportedKeyType", "{b}");
    // Not higher than the identity's level.
    let b = h
        .call(
            &sa,
            UPGRADE,
            json!({ "did": level_two, "toLevel": 2, "previousKeys": "retire", "dryRun": true }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:assuranceLevelMismatch", "{b}");
    // A recovery commitment is for level 3 only.
    let b = h
        .call(
            &sa,
            UPGRADE,
            dry(json!({ "recoveryCommitment": {
                "keyType": "ed25519",
                "publicKeyMultibase": "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
                "custodian": { "kind": "vta", "did": "did:web:recovery.example" },
            } })),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:assuranceLevelMismatch", "{b}");
    // Method parameters cannot be shown in a preview.
    let b = h
        .call(
            &sa,
            UPGRADE,
            dry(json!({ "methodParameters": { "ttlSeconds": 60 } })),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:methodParameterUnsupported", "{b}");
    // The layout names neither `update` nor `authenticator`, and always
    // `operational` and `messaging`.
    let b = h
        .call(
            &sa,
            UPGRADE,
            dry(json!({ "layout": [
                { "role": "update", "algorithms": ["ed25519"] },
                { "role": "operational", "algorithms": ["ed25519"] },
                { "role": "messaging", "algorithms": ["x25519"] },
            ] })),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:notApplicableToRole", "{b}");
    let b = h
        .call(
            &sa,
            UPGRADE,
            dry(json!({ "layout": [
                { "role": "attestation", "algorithms": ["ed25519"] },
                { "role": "operational", "algorithms": ["ed25519"] },
            ] })),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:notApplicableToRole", "{b}");
    // An algorithm the role does not take is never substituted.
    let b = h
        .call(
            &sa,
            UPGRADE,
            dry(json!({ "layout": [
                { "role": "attestation", "algorithms": ["x25519"] },
                { "role": "operational", "algorithms": ["ed25519"] },
                { "role": "messaging", "algorithms": ["x25519"] },
            ] })),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:unsupportedKeyType", "{b}");
    // 1.1's schema cannot name mldsa87.
    let b = h
        .call(
            &sa,
            UPGRADE_1_1,
            dry(json!({ "layout": [
                { "role": "attestation", "algorithms": ["mldsa87"] },
                { "role": "operational", "algorithms": ["ed25519"] },
                { "role": "messaging", "algorithms": ["x25519"] },
            ] })),
        )
        .await;
    assert_eq!(code(&b), "malformedRequest", "{b}");
    // A stale precondition.
    let b = h
        .call(
            &sa,
            UPGRADE,
            dry(json!({ "expectedVersionId": "1-QmElsewhere" })),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:versionConflict", "{b}");
    // An unknown plan.
    let mut apply = dry(json!({}));
    apply["dryRun"] = json!(false);
    apply["previewId"] = json!("pv_unknownunknownunknown");
    let b = h.call(&sa, UPGRADE, apply).await;
    assert_eq!(code(&b), "vta/dids:previewStale", "{b}");
    // Not held here.
    let b = h
        .call(
            &sa,
            UPGRADE,
            json!({ "did": "did:webvh:QmNone:none.example", "toLevel": 2,
                    "previousKeys": "retire", "dryRun": true }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:notFound", "{b}");
    // A context admin is not a super-admin (§7).
    let b = h
        .call(&Caller::context_admin(), UPGRADE, dry(json!({})))
        .await;
    assert_eq!(code(&b), "permissionDenied", "{b}");

    let audit = h.audit_text().await;
    for c in [
        "code=vta/dids:unsupportedKeyType",
        "code=vta/dids:assuranceLevelMismatch",
        "code=vta/dids:methodParameterUnsupported",
        "code=vta/dids:notApplicableToRole",
        "code=permissionDenied",
    ] {
        assert!(audit.contains(c), "{c} not audited");
    }
}

/// A held identity whose method has no key-role profile is
/// `methodNotEligible` (item 1).
#[tokio::test]
async fn an_ineligible_method_is_method_not_eligible() {
    let h = H::new().await;
    let sa = Caller::super_admin();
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
        created_at: now,
        updated_at: now,
    };
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&record.key_id), &record)
        .await
        .unwrap();
    let b = h
        .call(
            &sa,
            UPGRADE,
            json!({ "did": did, "toLevel": 2, "previousKeys": "retire", "dryRun": true }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:methodNotEligible", "{b}");
}

// ---- KeyUse::RaiseEntry: the one admission of a level-1 update key ----

/// The level-1 update key of `did`, as the raise resolves it.
async fn level_one_key(h: &H, did: &str) -> String {
    let config = h.state.config.read().await;
    let resolver = h.state.did_resolver.as_ref().unwrap();
    let deps = AppendDeps::from_app_state(&h.state, &config, resolver);
    let head = read_head(&h.state.webvh_ks, did).await.unwrap().unwrap();
    level_one_authority(&deps, &head).await.unwrap().public_key
}

async fn admit(h: &H, did: &str, public_key: &str) -> Result<(), crate::error::AppError> {
    let head = read_head(&h.state.webvh_ks, did).await.unwrap().unwrap();
    require_raise_key_use(
        &h.state.keys_ks,
        &h.state.dids_plans_ks,
        &h.state.audit_sink,
        &Caller::super_admin().auth.did,
        RaiseHead {
            did,
            version_id: &head.version_id,
            document: &head.document,
            next_key_hashes: &head.next_key_hashes,
            active_update_keys: &head.active_update_keys,
        },
        public_key,
        "pv_test_admission_000000",
        "test",
    )
    .await
}

/// The level-1 key is admitted once: a second admission is refused, audited
/// and alerted, whatever became of the first signature.
#[tokio::test]
async fn the_level_one_key_is_admitted_once() {
    let h = H::new().await;
    let did = h.level_one(1).await;
    let key = level_one_key(&h, &did).await;
    admit(&h, &did, &key).await.expect("the first admission");
    let err = admit(&h, &did, &key).await.expect_err("a second admission");
    assert!(
        crate::operations::key_custody::is_key_role_refusal(&err),
        "{err}"
    );
    let audit = h.audit_text().await;
    assert!(audit.contains("key.raise_use"));
    assert!(audit.contains("key.role_use_refused"));
}

/// Only the head's own update authority is admitted.
#[tokio::test]
async fn a_key_other_than_the_heads_authority_is_refused_the_raise() {
    let h = H::new().await;
    let did = h.level_one(1).await;
    let other = did_key(&SigningKey::from_bytes(&[0x91; 32])).1;
    let err = admit(&h, &did, &other)
        .await
        .expect_err("not the authority");
    assert!(
        crate::operations::key_custody::is_key_role_refusal(&err),
        "{err}"
    );
}

/// Once the identity is a key-role identity no head admits a raise, so the
/// level-1 key — never admitted here — cannot sign against it either.
#[tokio::test]
async fn a_key_role_head_admits_no_raise() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one(1).await;
    let key = level_one_key(&h, &did).await;
    h.raise(
        &sa,
        json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
    )
    .await;
    let err = admit(&h, &did, &key).await.expect_err("a level-2 head");
    assert!(
        crate::operations::key_custody::is_key_role_refusal(&err),
        "{err}"
    );
}

/// A key bound to a role answers to its role, which never serves a raise —
/// here the bound `update` key of a level-2 identity, offered against a
/// level-1 head.
#[tokio::test]
async fn a_bound_key_is_refused_the_raise() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one(1).await;
    let level_two = h.level_two(&sa).await;
    let bound = crate::operations::dids::role_keys::bindings_for(&h.state.keys_ks, &level_two)
        .await
        .unwrap()
        .into_iter()
        .find_map(|(b, r)| (b.role == "update").then_some(r).flatten())
        .unwrap();
    let err = admit(&h, &did, &bound.public_key)
        .await
        .expect_err("a bound key");
    assert!(
        crate::operations::key_custody::is_key_role_refusal(&err),
        "{err}"
    );
}

/// `RaiseEntry` is no use a key can be put to through the general gate: an
/// unbound key is refused it by `require_key_use` and `require_bound_key_use`
/// alike, so no door but the raise's own admits it.
#[tokio::test]
async fn the_raise_use_is_admitted_by_no_other_gate() {
    use vta_key_roles::key_use::KeyUse;
    let h = H::new().await;
    let did = h.level_one(1).await;
    // The level-1 document's own key, held here as a record bound to no role.
    let doc = h.document(&did).await;
    let public = doc["verificationMethod"][0]["publicKeyMultibase"]
        .as_str()
        .unwrap()
        .to_string();
    let unbound = crate::operations::keys::find_key_by_public_multibase_in_context(
        &h.state.keys_ks,
        &public,
        CONTEXT,
    )
    .await
    .unwrap()
    .expect("a level-1 key record");
    for bound_only in [false, true] {
        let gate = if bound_only {
            crate::operations::key_custody::require_bound_key_use(
                &h.state.keys_ks,
                &h.state.audit_sink,
                "did:key:z6MkCaller",
                &unbound.key_id,
                KeyUse::RaiseEntry { did: &did },
                "test",
            )
            .await
        } else {
            crate::operations::key_custody::require_key_use(
                &h.state.keys_ks,
                &h.state.audit_sink,
                "did:key:z6MkCaller",
                &unbound.key_id,
                KeyUse::RaiseEntry { did: &did },
                "test",
            )
            .await
        };
        let err = gate.expect_err("RaiseEntry through a general gate");
        assert!(
            crate::operations::key_custody::is_key_role_refusal(&err),
            "{err}"
        );
    }
}

/// Through the signing chokepoint itself: the level-1 key signs once, and a
/// second signature is refused, whatever became of the first. A caller who
/// is not a super-admin is refused before the key is admitted.
#[tokio::test]
async fn the_raise_signs_once_through_the_chokepoint() {
    let h = H::new().await;
    let did = h.level_one(1).await;
    let handle = {
        let config = h.state.config.read().await;
        let resolver = h.state.did_resolver.as_ref().unwrap();
        let deps = AppendDeps::from_app_state(&h.state, &config, resolver);
        let head = read_head(&h.state.webvh_ks, &did).await.unwrap().unwrap();
        level_one_authority(&deps, &head).await.unwrap()
    };
    let head = read_head(&h.state.webvh_ks, &did).await.unwrap().unwrap();
    let key = crate::operations::keys::RaiseKey {
        context_id: CONTEXT,
        public_key: &handle.public_key,
        derivation_path: &handle.derivation_path,
        seed_id: handle.seed_id,
    };
    let sign = |auth: AuthClaims| {
        let head = &head;
        let key = &key;
        let state = &h.state;
        async move {
            crate::operations::keys::sign_raise_entry(
                &state.keys_ks,
                &state.contexts_ks,
                &state.dids_plans_ks,
                &state.key_engine,
                &state.audit_sink,
                &auth,
                RaiseHead {
                    did: &head.record.did,
                    version_id: &head.version_id,
                    document: &head.document,
                    next_key_hashes: &head.next_key_hashes,
                    active_update_keys: &head.active_update_keys,
                },
                key,
                "pv_test_chokepoint_00000",
                b"the raising entry",
                "test",
                "test",
            )
            .await
        }
    };
    let err = sign(Caller::context_admin().auth)
        .await
        .expect_err("not a super-admin");
    assert!(matches!(err, crate::error::AppError::Forbidden(_)), "{err}");
    let signature = sign(Caller::super_admin().auth)
        .await
        .expect("the one signature");
    assert_eq!(signature.len(), 64);
    let err = sign(Caller::super_admin().auth)
        .await
        .expect_err("a second signature");
    assert!(
        crate::operations::key_custody::is_key_role_refusal(&err),
        "{err}"
    );
}
