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
const UPGRADE_1_3: &str = "https://trusttasks.org/spec/vta/dids/upgrade/1.3";
const CREATE: &str = "https://trusttasks.org/spec/vta/dids/create/1.3";
const ADD: &str = "https://trusttasks.org/spec/vta/dids/keys/add/1.3";
const LIST: &str = "https://trusttasks.org/spec/vta/dids/keys/list/1.1";
const DIDS_GET: &str = "https://trusttasks.org/spec/vta/dids/get/0.2";
const DIDS_LIST: &str = "https://trusttasks.org/spec/vta/dids/list/0.1";
const CONTEXT: &str = "vtc-example";
const APPROVE_RESPONSE: &str = "https://trusttasks.org/spec/auth/step-up/approve-response/0.7";

/// `instant` in whole Unix seconds, the unit of a mark's `markedAt`.
fn unix_secs(instant: std::time::SystemTime) -> i64 {
    instant
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs() as i64
}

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
        self.level_one_from(pre_rotation, None).await
    }

    /// [`Self::level_one`], rendered from `template` when one is named.
    async fn level_one_from(&self, pre_rotation: u32, template: Option<&str>) -> String {
        self.level_one_rendered(
            "https://legacy.example/",
            pre_rotation,
            template,
            std::collections::HashMap::new(),
        )
        .await
        .did
    }

    /// [`Self::level_one_from`] at `url`, with the caller's `template_vars`.
    async fn level_one_rendered(
        &self,
        url: &str,
        pre_rotation: u32,
        template: Option<&str>,
        template_vars: std::collections::HashMap<String, Value>,
    ) -> vta_sdk::protocols::did_management::create::CreateDidWebvhResultBody {
        self.try_level_one_rendered(url, pre_rotation, template, template_vars)
            .await
            .expect("a level-1 identity")
    }

    /// [`Self::level_one_rendered`], answering the refusal rather than panicking.
    async fn try_level_one_rendered(
        &self,
        url: &str,
        pre_rotation: u32,
        template: Option<&str>,
        template_vars: std::collections::HashMap<String, Value>,
    ) -> Result<
        vta_sdk::protocols::did_management::create::CreateDidWebvhResultBody,
        crate::error::AppError,
    > {
        use crate::operations::did_webvh::{
            CreateDidWebvhDeps, CreateDidWebvhParams, create_did_webvh,
        };
        let config = self.state.config.read().await;
        let resolver = self.state.did_resolver.as_ref().unwrap();
        let deps = CreateDidWebvhDeps::from_app_state(&self.state, &config, resolver);
        create_did_webvh(
            &deps,
            &Caller::super_admin().auth,
            CreateDidWebvhParams {
                context_id: CONTEXT.into(),
                server_id: None,
                url: Some(url.into()),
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
                template: template.map(str::to_string),
                template_context: None,
                template_vars,
                is_vta_identity: false,
                did_method: None,
                scid_also_known_as: Some(false),
            },
            "test",
        )
        .await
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

    /// The `level` `vta/dids/get/0.2` and `vta/dids/list/0.1` report for
    /// `did`, which must agree.
    async fn summary_level(&self, caller: &Caller, did: &str) -> Value {
        let get = body(
            &super::super::dids::handle_get(
                &self.state,
                &caller.auth,
                doc_with(&caller.auth.did, DIDS_GET, json!({ "did": did })),
            )
            .await,
        );
        let level = get["payload"]["did"]["level"].clone();
        assert!(level.is_u64(), "{get:#}");
        let list = body(
            &super::super::dids::handle_list(
                &self.state,
                &caller.auth,
                doc_with(&caller.auth.did, DIDS_LIST, json!({ "contextId": CONTEXT })),
            )
            .await,
        );
        let listed = list["payload"]["dids"]
            .as_array()
            .unwrap_or_else(|| panic!("{list:#}"))
            .iter()
            .find(|s| s["did"] == did)
            .unwrap_or_else(|| panic!("{did} not listed: {list:#}"));
        assert_eq!(listed["level"], level, "get and list disagree");
        level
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
    assert_eq!(h.summary_level(&sa, &did).await, 1);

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
    // The identity's summary reports the level its published document now
    // declares (VTI-KEY-194, VTI-KEY-197), as `keys/list` does — never the
    // level it was created at.
    assert_eq!(h.summary_level(&sa, &did).await, 2);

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

/// `pnm did-mgmt dids upgrade`'s inline step-up, end to end at 1.3: the dry
/// run pnm shows, the apply's hold as `NextStep` reads it, a `boundTo` the
/// client recomputes from the previewed plan
/// (`vta_key_roles::plan::step_up_binding`), and an approve-response built as
/// `VtaClient::approve_step_up` builds it — `{subject, challenge, decision}`,
/// signed by the SDK's signer (`assertionMethod` for the type) — is recorded,
/// after which the same apply lands.
#[tokio::test]
async fn an_inline_approval_signed_as_the_sdk_signs_it_applies_the_raise() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one(1).await;
    let payload = json!({ "did": did, "toLevel": 2, "previousKeys": "keep" });

    let mut dry = payload.clone();
    dry["dryRun"] = json!(true);
    let b = h.call(&sa, UPGRADE_1_3, dry).await;
    let preview_id = b["payload"]["preview"]["previewId"]
        .as_str()
        .unwrap_or_else(|| panic!("a preview: {b}"))
        .to_string();

    let mut apply = payload;
    apply["previewId"] = json!(preview_id);
    let held = h.call(&sa, UPGRADE_1_3, apply.clone()).await;
    let step = vta_sdk::next_step::NextStep::from_document(&held, UPGRADE_1_3)
        .unwrap_or_else(|| panic!("a next step: {held}"));
    assert!(step.holds_for_approval_of(UPGRADE_1_3), "{held}");
    let ask = step.approve_request.expect("the approve-request hint");
    assert_eq!(ask["subject"], sa.auth.did.as_str());
    assert!(
        ask["accepts"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == "didSigned")),
        "{ask}"
    );
    let challenge = ask["challenge"].as_str().unwrap();
    assert_eq!(
        ask["boundTo"].as_str(),
        Some(
            vta_key_roles::plan::step_up_binding(UPGRADE_1_3, &preview_id, challenge)
                .unwrap()
                .as_str()
        ),
        "the client's binding check agrees with the VTA's"
    );

    // The caller's key, as a did:key private multibase (`ed25519-priv`).
    let mut seed = vec![0x80, 0x26];
    seed.extend_from_slice(&sa.sk.to_bytes());
    let signed = vta_sdk::trust_task_sign::build_signed(
        APPROVE_RESPONSE,
        json!({ "subject": ask["subject"], "challenge": challenge, "decision": "approved" }),
        &sa.auth.did,
        &multibase::encode(Base::Base58Btc, &seed),
        "did:web:vta.example",
    )
    .await
    .unwrap();
    let doc: TrustTask<Value> = serde_json::from_str(&signed).unwrap();
    let out = super::super::step_up::handle_approve_response(&h.state, &sa.auth, doc).await;
    assert_eq!(
        body(&out)["payload"]["status"],
        "recorded",
        "{}",
        body(&out)
    );

    let b = h.call(&sa, UPGRADE_1_3, apply).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
    assert_eq!(b["payload"]["assuranceLevel"], 2, "{b}");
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
    let level_one_record = crate::operations::keys::find_key_by_public_multibase_in_context(
        &h.state.keys_ks,
        single.as_str().unwrap(),
        CONTEXT,
    )
    .await
    .unwrap()
    .expect("the level-1 key record");
    h.raise(
        &sa,
        json!({ "did": did, "toLevel": 2, "previousKeys": "keep" }),
    )
    .await;
    // The level-1 record of the kept key, bound to no role, is retired: only
    // the bound `operational` record of that material stays usable
    // (VTI-KEY-071).
    let old = h
        .state
        .keys_ks
        .get::<vta_sdk::keys::KeyRecord>(crate::keys::store_key(&level_one_record.key_id))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(old.status, vta_sdk::keys::KeyStatus::Revoked);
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

/// A `keep` raise at `vta/dids/upgrade/1.3` (the live case): the summary
/// reports level 2 from the published document, with the role keys as its
/// signing and key agreement keys; and the level-1 webvh tasks, which read the
/// same document, refuse it (CONVENTIONS §3.1) — no gate reads a level kept
/// beside the record, so none can treat the raised identity as level 1.
#[tokio::test]
async fn a_raised_identity_reports_level_2_and_leaves_the_level_one_line() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one(1).await;
    assert_eq!(h.summary_level(&sa, &did).await, 1);
    let tasks = [
        vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_4,
        vta_sdk::trust_tasks::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0,
    ];
    let level_one_task = |uri: &'static str| {
        let did = did.clone();
        let h = &h;
        async move {
            let doc = doc_with(&sa_did(), uri, json!({ "did": did }));
            let out = if uri == vta_sdk::trust_tasks::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0 {
                crate::trust_tasks::webvh::handle_dids_rotate_keys(
                    &h.state,
                    &Caller::super_admin().auth,
                    doc,
                )
                .await
            } else {
                crate::trust_tasks::webvh::handle_dids_update(
                    &h.state,
                    &Caller::super_admin().auth,
                    doc,
                )
                .await
            };
            code(&body(&out))
        }
    };
    for uri in tasks {
        assert_ne!(level_one_task(uri).await, "unsupportedVersion", "{uri}");
    }

    let mut payload = json!({ "did": did, "toLevel": 2, "previousKeys": "keep" });
    let preview = h.call(&sa, UPGRADE_1_3, payload.clone()).await;
    payload["previewId"] = preview["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let held = h.call(&sa, UPGRADE_1_3, payload.clone()).await;
    h.approve(&sa, &held).await;
    let applied = h.call(&sa, UPGRADE_1_3, payload).await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");

    assert_eq!(h.summary_level(&sa, &did).await, 2);
    let get = crate::operations::dids::get(
        crate::operations::dids::DidStores::from_state(&h.state),
        &sa.auth,
        &did,
    )
    .await
    .unwrap()
    .expect("held");
    assert_eq!(get.level, Ok(2));
    assert!(get.signing_key_id.is_some(), "{get:?}");
    for uri in tasks {
        assert_eq!(level_one_task(uri).await, "unsupportedVersion", "{uri}");
    }
}

fn sa_did() -> String {
    Caller::super_admin().auth.did
}

/// `revoke`: the replaced keys stay in `verificationMethod` with `revoked`
/// set to `compromisedSince` (CONVENTIONS §9.1); a compromise time after the
/// request is `compromiseTimeInFuture` (VTI-KEY-121).
#[tokio::test]
async fn revoke_marks_the_replaced_keys_revoked() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one(1).await;

    let future = crate::clock::rfc3339_secs(crate::clock::now() + crate::clock::days(1));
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
    let sign = |auth: AuthClaims, preview_id: String| {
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
                &preview_id,
                b"the raising entry",
                "test",
                "test",
            )
            .await
        }
    };
    // No claimed upgrade plan of this identity on this head: refused before
    // the key is admitted, so the one admission is not spent.
    let err = sign(
        Caller::super_admin().auth,
        "pv_test_no_such_plan_0000".into(),
    )
    .await
    .expect_err("no plan");
    assert!(matches!(err, crate::error::AppError::Forbidden(_)), "{err}");
    let preview_id = claimed_upgrade_plan(&h, &did).await;
    let err = sign(Caller::context_admin().auth, preview_id.clone())
        .await
        .expect_err("not a super-admin");
    assert!(matches!(err, crate::error::AppError::Forbidden(_)), "{err}");
    let signature = sign(Caller::super_admin().auth, preview_id.clone())
        .await
        .expect("the one signature");
    assert_eq!(signature.len(), 64);
    let err = sign(Caller::super_admin().auth, preview_id)
        .await
        .expect_err("a second signature");
    assert!(
        crate::operations::key_custody::is_key_role_refusal(&err),
        "{err}"
    );
}

/// A `vta/dids/upgrade` plan of `did`, claimed by a super-admin's apply and
/// not yet signed — a raise in flight, as the apply leaves it between its
/// claim and its commit (and as an unconfirmed publish leaves it for the
/// reconciler).
async fn claimed_upgrade_plan(h: &H, did: &str) -> String {
    use vta_key_roles::plan::{ApplyRequest, PlanDraft, PlanSubject};
    use vta_sdk::key_assurance::KeyAssuranceLevel;
    use vta_sdk::specs::vta::dids::create::v1_5::IdentityKeyRole;
    let head = read_head(&h.state.webvh_ks, did).await.unwrap().unwrap();
    let caller = Caller::super_admin().auth.did;
    let plans = crate::operations::dids::plans::PlanStore::new(&h.state.dids_plans_ks);
    let now = affinidi_time::unix_seconds(crate::clock::now());
    let plan = plans
        .preview(
            PlanDraft {
                type_uri: UPGRADE.to_string(),
                subject: PlanSubject::Identity {
                    did: did.to_string(),
                },
                caller: caller.clone(),
                roles: vec![IdentityKeyRole::Update],
                assurance_level: KeyAssuranceLevel::RoleSeparated,
                request_digest: "test-digest".into(),
                base_version_id: Some(head.version_id.clone()),
                identity_keys: vec![],
                preview: json!({}),
                pending_keys: vec![],
            },
            now,
            600,
        )
        .await
        .map_err(|_| "preview")
        .unwrap();
    plans
        .claim(
            &plan.preview_id,
            &ApplyRequest {
                type_uri: UPGRADE,
                caller: &caller,
                request_digest: "test-digest",
                current_version_id: Some(&head.version_id),
            },
            now,
        )
        .await
        .map_err(|_| "claim")
        .unwrap();
    plan.preview_id
}

// ---- The recovery from a set-aside compromise raise (#3283 review, S1) ----

/// #3283 review, S1: an approved `previousKeys: revoke` raise that stopped
/// after signing is set aside with its level-1 key's marks kept, and the
/// sweep that reaps it leaves them (*Conformance* item 1). The recovery its
/// alert names — `vta/webvh/dids/rotate-keys` — still works while those marks
/// stand on the level-1 key, which is also the identity's key in force: it
/// replaces the key, the compromised material ends revoked in the history
/// record and is never active again, the mark is released from the id now
/// naming the successor (in force), and the orphan resolver brings nothing
/// back.
#[tokio::test]
async fn rotate_keys_recovers_a_set_aside_compromise_raise() {
    use crate::operations::did_webvh::key_role_reconcile::{
        Reconciled, reconcile_one, resolve_orphaned_marks,
    };
    use crate::operations::did_webvh::{
        RotateDidWebvhKeysOptions, WebvhDeps, rotate_did_webvh_keys,
    };
    use crate::operations::dids::role_keys::{mark_pending_retirements, pending_retirements};
    use crate::operations::key_custody::key_out_of_force;
    use vta_key_roles::plan::{ApplyRequest, PlanDraft, PlanSubject};
    use vta_sdk::key_assurance::KeyAssuranceLevel;
    use vta_sdk::keys::{KeyRecord, KeyStatus};
    use vta_sdk::specs::vta::dids::create::v1_5::IdentityKeyRole;

    let h = H::new().await;
    let did = h.level_one(1).await;
    let before = read_head(&h.state.webvh_ks, &did).await.unwrap().unwrap();
    let vm = before.document["verificationMethod"][0].clone();
    let vm_id = {
        let id = vm["id"].as_str().unwrap();
        if id.starts_with('#') {
            format!("{did}{id}")
        } else {
            id.to_string()
        }
    };
    let old_pk = vm["publicKeyMultibase"].as_str().unwrap().to_string();
    assert!(key_out_of_force(&h.state.keys_ks, &vm_id).await.is_none());

    // An approved compromise raise, claimed, admitted, marked — and stopped.
    let caller = Caller::super_admin().auth.did;
    let plans = crate::operations::dids::plans::PlanStore::new(&h.state.dids_plans_ks);
    let now = affinidi_time::unix_seconds(crate::clock::now());
    let plan = plans
        .preview(
            PlanDraft {
                type_uri: UPGRADE.to_string(),
                subject: PlanSubject::Identity { did: did.clone() },
                caller: caller.clone(),
                roles: vec![IdentityKeyRole::Update],
                assurance_level: KeyAssuranceLevel::RoleSeparated,
                request_digest: "test-digest".into(),
                base_version_id: Some(before.version_id.clone()),
                identity_keys: vec![],
                preview: json!({ "changes": [{ "op": "revokeKey",
                    "verificationMethod": vm_id, "publicKeyMultibase": old_pk }] }),
                pending_keys: vec![],
            },
            now,
            600,
        )
        .await
        .map_err(|_| "preview")
        .unwrap();
    let claimed = plans
        .claim(
            &plan.preview_id,
            &ApplyRequest {
                type_uri: UPGRADE,
                caller: &caller,
                request_digest: "test-digest",
                current_version_id: Some(&before.version_id),
            },
            now,
        )
        .await
        .map_err(|_| "claim")
        .unwrap();
    let preview_id = claimed.plan().preview_id.clone();
    let key = level_one_key(&h, &did).await;
    require_raise_key_use(
        &h.state.keys_ks,
        &h.state.dids_plans_ks,
        &h.state.audit_sink,
        &caller,
        RaiseHead {
            did: &did,
            version_id: &before.version_id,
            document: &before.document,
            next_key_hashes: &before.next_key_hashes,
            active_update_keys: &before.active_update_keys,
        },
        &key,
        &preview_id,
        "test",
    )
    .await
    .unwrap();
    mark_pending_retirements(&h.state.keys_ks, claimed.plan(), &did, true)
        .await
        .unwrap();
    drop(claimed);
    assert!(key_out_of_force(&h.state.keys_ks, &vm_id).await.is_some());

    let config = h.state.config.read().await.clone();
    let resolver = h.state.did_resolver.as_ref().unwrap();
    let deps = AppendDeps::from_app_state(&h.state, &config, resolver);
    let later = || affinidi_time::unix_seconds(crate::clock::now()) + 86_400;
    let r = reconcile_one(&deps, &preview_id, &later).await.unwrap();
    assert!(matches!(r, Some(Reconciled::SetAside)), "{r:?}");
    let swept = crate::operations::dids::plans::sweep(
        &h.state.dids_plans_ks,
        &h.state.keys_ks,
        &h.state.audit_sink,
        later(),
    )
    .await
    .unwrap();
    assert!(swept.reaped.iter().any(|(id, _)| id == &preview_id));
    assert!(
        key_out_of_force(&h.state.keys_ks, &vm_id).await.is_some(),
        "still out of force past the sweep"
    );
    let orphans = resolve_orphaned_marks(&deps, "test").await.unwrap();
    assert!(
        orphans.iter().any(|(id, _)| id == &vm_id),
        "an orphan, kept while listed: {orphans:?}"
    );
    assert!(key_out_of_force(&h.state.keys_ks, &vm_id).await.is_some());

    // The recovery: rotate the level-1 keys.
    let webvh = WebvhDeps::from_app_state(&h.state, resolver);
    let auth = Caller::super_admin().auth;
    rotate_did_webvh_keys(
        &webvh,
        &auth,
        &did,
        RotateDidWebvhKeysOptions::default(),
        None,
        None,
        "test",
    )
    .await
    .expect("rotate-keys works while the marks stand");
    let after = read_head(&h.state.webvh_ks, &did).await.unwrap().unwrap();
    assert_ne!(after.version_id, before.version_id, "published");
    let new_pk = after.document["verificationMethod"][0]["publicKeyMultibase"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(new_pk, old_pk, "replaced");

    // The compromised material: revoked in history, active nowhere.
    let history: KeyRecord = h
        .state
        .keys_ks
        .get(crate::keys::store_key(&format!(
            "{vm_id}@{}",
            before.version_id
        )))
        .await
        .unwrap()
        .expect("the history record");
    assert_eq!(history.public_key, old_pk);
    assert_eq!(history.status, KeyStatus::Revoked);
    let still_active = h
        .state
        .keys_ks
        .prefix_iter_raw("key:")
        .await
        .unwrap()
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_slice::<KeyRecord>(&v).ok())
        .any(|r| r.public_key == old_pk && r.status == KeyStatus::Active);
    assert!(!still_active, "the compromised material is active nowhere");
    // The mark is released from the id, which names the successor.
    assert!(
        !pending_retirements(&h.state.keys_ks)
            .await
            .unwrap()
            .iter()
            .any(|(id, _)| id == &vm_id),
        "released"
    );
    assert!(
        key_out_of_force(&h.state.keys_ks, &vm_id).await.is_none(),
        "the successor is in force"
    );
    // The orphan resolver brings nothing back.
    let orphans = resolve_orphaned_marks(&deps, "test").await.unwrap();
    assert!(orphans.is_empty(), "{orphans:?}");
    let history: KeyRecord = h
        .state
        .keys_ks
        .get(crate::keys::store_key(&format!(
            "{vm_id}@{}",
            before.version_id
        )))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(history.status, KeyStatus::Revoked, "never active again");

    // #3283 re-review, L2: a promotion that installed the successor and
    // stopped before releasing the mark leaves its staging record; the boot
    // recovery, finding the successor already installed, still releases the
    // mark, so it does not hold the successor out of force.
    let successor: KeyRecord = h
        .state
        .keys_ks
        .get(crate::keys::store_key(&vm_id))
        .await
        .unwrap()
        .unwrap();
    let mut staged = successor.clone();
    staged.key_id = format!("{vm_id}@rotating-{}", uuid::Uuid::new_v4());
    staged.status = KeyStatus::Revoked;
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&staged.key_id), &staged)
        .await
        .unwrap();
    h.state
        .keys_ks
        .insert(
            format!(
                "{}{vm_id}",
                crate::operations::dids::role_keys::RETIRE_PENDING_PREFIX
            ),
            &crate::operations::dids::role_keys::RetirementMark {
                preview_id: preview_id.clone(),
                did: did.clone(),
                // Written before the rotation staged its successor.
                marked_at: Some(unix_secs(staged.created_at) - 60),
                also: vec![],
            },
        )
        .await
        .unwrap();
    assert!(key_out_of_force(&h.state.keys_ks, &vm_id).await.is_some());
    crate::operations::did_webvh::recover_staged_rotations(
        &h.state.keys_ks,
        &h.state.webvh_ks,
        None,
    )
    .await
    .unwrap();
    assert!(
        key_out_of_force(&h.state.keys_ks, &vm_id).await.is_none(),
        "the boot recovery released the mark"
    );
    assert!(
        h.state
            .keys_ks
            .get::<KeyRecord>(crate::keys::store_key(&staged.key_id))
            .await
            .unwrap()
            .is_none(),
        "staging record removed"
    );

    // #3283 final review, V1: the staging record can survive into a serving
    // VTA, where a revocation for compromise of the successor — the id's key
    // since the install — is a new, legitimate claim. The boot recovery
    // releases only the claims written no later than the staging record;
    // the later claim stays, and the successor stays out of force.
    use crate::operations::dids::role_keys::{MarkOwner, RETIRE_PENDING_PREFIX, RetirementMark};
    let mark_key = format!("{RETIRE_PENDING_PREFIX}{vm_id}");
    let stage_again = || {
        let mut staged = successor.clone();
        staged.key_id = format!("{vm_id}@rotating-{}", uuid::Uuid::new_v4());
        staged.status = KeyStatus::Revoked;
        staged
    };
    let later = MarkOwner {
        preview_id: "a-later-compromise".into(),
        did: did.clone(),
        marked_at: Some(unix_secs(successor.created_at) + 60),
    };
    let staged = stage_again();
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&staged.key_id), &staged)
        .await
        .unwrap();
    h.state
        .keys_ks
        .insert(
            mark_key.clone(),
            &RetirementMark {
                preview_id: preview_id.clone(),
                did: did.clone(),
                marked_at: Some(unix_secs(staged.created_at) - 60),
                also: vec![later.clone()],
            },
        )
        .await
        .unwrap();
    crate::operations::did_webvh::recover_staged_rotations(
        &h.state.keys_ks,
        &h.state.webvh_ks,
        None,
    )
    .await
    .unwrap();
    let kept: RetirementMark = h
        .state
        .keys_ks
        .get(mark_key.clone())
        .await
        .unwrap()
        .expect("the later claim survives the recovery");
    assert_eq!(
        kept.owners(),
        vec![later.clone()],
        "only the earlier claim went"
    );
    assert!(
        key_out_of_force(&h.state.keys_ks, &vm_id).await.is_some(),
        "the successor stays out of force"
    );

    // And a mark holding only later claims, or claims of unknown time, is
    // left whole.
    let staged = stage_again();
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&staged.key_id), &staged)
        .await
        .unwrap();
    let unknown = MarkOwner {
        preview_id: "an-unknown-time".into(),
        did: did.clone(),
        marked_at: None,
    };
    let whole = RetirementMark {
        preview_id: later.preview_id.clone(),
        did: did.clone(),
        marked_at: later.marked_at,
        also: vec![unknown],
    };
    h.state
        .keys_ks
        .insert(mark_key.clone(), &whole)
        .await
        .unwrap();
    crate::operations::did_webvh::recover_staged_rotations(
        &h.state.keys_ks,
        &h.state.webvh_ks,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        h.state
            .keys_ks
            .get::<RetirementMark>(mark_key.clone())
            .await
            .unwrap(),
        Some(whole)
    );
    assert!(key_out_of_force(&h.state.keys_ks, &vm_id).await.is_some());

    // #3286 review, L1: the recovery's not-yet-installed branch is bounded
    // too. The method id still holds the replaced record (a promotion that
    // failed before its install), and a claim on that id written since the
    // staging names the successor's key — marks are by id — so it stays when
    // the recovery installs the successor; the earlier claim goes.
    let mut replaced = successor.clone();
    replaced.public_key = old_pk.clone();
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&vm_id), &replaced)
        .await
        .unwrap();
    let staged = stage_again();
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&staged.key_id), &staged)
        .await
        .unwrap();
    h.state
        .keys_ks
        .insert(
            mark_key.clone(),
            &RetirementMark {
                preview_id: preview_id.clone(),
                did: did.clone(),
                marked_at: Some(unix_secs(staged.created_at) - 60),
                also: vec![later.clone()],
            },
        )
        .await
        .unwrap();
    let report = crate::operations::did_webvh::recover_staged_rotations(
        &h.state.keys_ks,
        &h.state.webvh_ks,
        None,
    )
    .await
    .unwrap();
    assert!(report.promoted.contains(&vm_id), "{report:?}");
    let installed: KeyRecord = h
        .state
        .keys_ks
        .get(crate::keys::store_key(&vm_id))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(installed.public_key, successor.public_key, "installed");
    let kept: RetirementMark = h
        .state
        .keys_ks
        .get(mark_key)
        .await
        .unwrap()
        .expect("the later claim survives the not-installed recovery");
    assert_eq!(kept.owners(), vec![later], "only the earlier claim went");
    assert!(key_out_of_force(&h.state.keys_ks, &vm_id).await.is_some());
}

// ---- The level-1 update path beside a raise (#3238 review) ----

/// While a raise of a level-1 identity is in flight — its entry signed by the
/// identity's update key and perhaps published, unconfirmed — the level-1
/// update path refuses to write that identity's log, audited: an entry
/// written beside the raise would fork the log at its base, one key signing
/// two entries at one version. The update and the rotation alike; the log
/// stays as it was.
#[tokio::test]
async fn a_level_one_update_is_refused_while_a_raise_is_in_flight() {
    use crate::operations::did_webvh::{
        RotateDidWebvhKeysOptions, UpdateDidWebvhError, UpdateDidWebvhOptions, WebvhDeps,
        rotate_did_webvh_keys, update_did_webvh,
    };
    let h = H::new().await;
    let did = h.level_one(1).await;
    let before = read_head(&h.state.webvh_ks, &did).await.unwrap().unwrap();
    claimed_upgrade_plan(&h, &did).await;

    let resolver = h.state.did_resolver.clone().unwrap();
    let deps = WebvhDeps::from_app_state(&h.state, &resolver);
    // A context admin of the identity's context, as the passkey-VM and room
    // patchers and `webvh/dids/update` reach this path.
    let auth = Caller::context_admin().auth;
    let in_flight = |r: Result<_, UpdateDidWebvhError>, what: &str| match r {
        Err(UpdateDidWebvhError::Conflict(_)) => {}
        Err(e) => panic!("{what}: refused for another reason: {e}"),
        Ok(_) => panic!("{what}: not refused"),
    };
    in_flight(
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
        "update_did_webvh",
    );
    in_flight(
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
    let after = read_head(&h.state.webvh_ks, &did).await.unwrap().unwrap();
    assert_eq!(after.version_id, before.version_id, "the log is unchanged");
    let audit = h.audit_text().await;
    assert!(
        audit.contains("code=rotationInProgress path=single-key"),
        "{audit}"
    );
}

/// The level-1 update path cannot raise an identity itself: a new document
/// declaring `keyRoles`, or a key assurance level above 1, is refused,
/// audited, for any caller — only `vta/dids/upgrade` raises, under its
/// super-admin gate, its bound step-up and `KeyUse::RaiseEntry`.
#[tokio::test]
async fn a_level_one_update_cannot_declare_key_roles() {
    use crate::operations::did_webvh::{
        UpdateDidWebvhError, UpdateDidWebvhOptions, WebvhDeps, update_did_webvh,
    };
    let h = H::new().await;
    let did = h.level_one(1).await;
    let before = read_head(&h.state.webvh_ks, &did).await.unwrap().unwrap();
    let resolver = h.state.did_resolver.clone().unwrap();
    let deps = WebvhDeps::from_app_state(&h.state, &resolver);
    let doc = h.document(&did).await;
    let mut level_two = doc.clone();
    level_two["keyAssurance"] = json!({ "level": 2 });
    let mut roles = doc.clone();
    roles["keyRoles"] = json!({ "operational": [format!("{did}#key-0")] });
    for (what, document) in [("level 2", level_two), ("keyRoles", roles)] {
        for caller in [Caller::context_admin(), Caller::super_admin()] {
            match update_did_webvh(
                &deps,
                &caller.auth,
                &did,
                UpdateDidWebvhOptions {
                    document: Some(document.clone()),
                    ..Default::default()
                },
                None,
                "test",
            )
            .await
            {
                Err(UpdateDidWebvhError::KeyRoleIdentity(_)) => {}
                Err(e) => panic!("{what}: refused for another reason: {e}"),
                Ok(_) => panic!("{what}: published"),
            }
        }
    }
    let after = read_head(&h.state.webvh_ks, &did).await.unwrap().unwrap();
    assert_eq!(after.version_id, before.version_id, "the log is unchanged");
    let audit = h.audit_text().await;
    assert!(
        audit.contains("code=keyRoleIdentity path=single-key document=keyRoles"),
        "{audit}"
    );
}

/// `keep` without pre-rotation is refused: the identity's single key is its
/// update key in force, and a raise that restates no update keys would leave
/// it as both the `operational` key and the update key (VTI-KEY-071,
/// VTI-KEY-147). The refusal names the fix.
#[tokio::test]
async fn keep_is_refused_when_the_single_key_stays_the_update_key() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one(0).await;
    let b = h
        .call(
            &sa,
            UPGRADE,
            json!({ "did": did, "toLevel": 2, "previousKeys": "keep" }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:notApplicableToRole", "{b}");
    let message = b["payload"]["message"].as_str().unwrap();
    assert!(message.contains("retire"), "{message}");
    assert!(message.contains("vta/webvh/dids/rotate-keys"), "{message}");
}

// ---- Single-key create makes no key-role identity (#3238 re-review) ----

/// A single-key create, as `caller`, with `edit` applied to the parameters
/// `H::level_one` uses.
async fn single_key_create(
    h: &H,
    caller: &Caller,
    edit: impl FnOnce(&mut crate::operations::did_webvh::CreateDidWebvhParams),
) -> Result<
    vta_sdk::protocols::did_management::create::CreateDidWebvhResultBody,
    crate::error::AppError,
> {
    use crate::operations::did_webvh::{
        CreateDidWebvhDeps, CreateDidWebvhParams, create_did_webvh,
    };
    let config = h.state.config.read().await;
    let resolver = h.state.did_resolver.as_ref().unwrap();
    let deps = CreateDidWebvhDeps::from_app_state(&h.state, &config, resolver);
    let mut params = CreateDidWebvhParams {
        context_id: CONTEXT.into(),
        server_id: None,
        url: Some("https://legacy.example/".into()),
        path_mode: Default::default(),
        domain: None,
        label: Some("single".into()),
        portable: false,
        add_mediator_service: false,
        add_tsp_service: Some(false),
        additional_services: None,
        pre_rotation_count: 0,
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
    };
    edit(&mut params);
    create_did_webvh(&deps, &caller.auth, params, "test").await
}

fn refused_as_key_role(r: Result<impl std::fmt::Debug, crate::error::AppError>, what: &str) {
    match r {
        Err(crate::error::AppError::Validation(m)) if m.contains("vta/dids/create") => {}
        other => panic!("{what}: not refused as a key-role document: {other:?}"),
    }
}

/// A context admin with `KeyMint` cannot publish, through the single-key
/// create, a document that declares `keyRoles` or a key assurance level
/// above 1 — supplied as `didDocument`, rendered from a stored context
/// template, or carried in a pre-signed `didLog`. Each is refused, audited;
/// a key-role identity comes only from `vta/dids/create` (VTI-KEY-195,
/// VTI-KEY-197).
#[tokio::test]
async fn single_key_create_refuses_a_key_role_document_from_every_entry() {
    let h = H::new().await;
    let admin = Caller::context_admin();

    // didDocument: both shapes.
    for (what, doc) in [
        (
            "didDocument keyAssurance",
            json!({ "id": "{DID}", "keyAssurance": { "level": 2 } }),
        ),
        (
            "didDocument keyRoles",
            json!({ "id": "{DID}", "keyRoles": { "operational": ["{DID}#key-0"] } }),
        ),
    ] {
        refused_as_key_role(
            single_key_create(&h, &admin, |p| p.did_document = Some(doc)).await,
            what,
        );
    }

    // A stored context template whose document declares key roles — stored
    // before upload refused it — is refused before its keys are minted.
    let mut tpl = vta_sdk::did_templates::load_embedded("vta-admin").unwrap();
    tpl.name = "declares-roles".into();
    tpl.document["keyAssurance"] = json!({ "level": 2 });
    crate::did_templates::store_context_template(
        &h.state.did_templates_ks,
        CONTEXT,
        &vta_sdk::did_templates::DidTemplateRecord {
            template: tpl,
            scope: vta_sdk::did_templates::Scope::Context {
                context_id: CONTEXT.into(),
            },
            created_at: 0,
            updated_at: 0,
            created_by: "test".into(),
        },
    )
    .await
    .unwrap();
    let keys_before = h.state.keys_ks.prefix_keys("key:").await.unwrap().len();
    refused_as_key_role(
        single_key_create(&h, &admin, |p| {
            p.template = Some("declares-roles".into());
            p.template_context = Some(CONTEXT.into());
        })
        .await,
        "template",
    );
    assert_eq!(
        h.state.keys_ks.prefix_keys("key:").await.unwrap().len(),
        keys_before,
        "nothing minted for a refused template"
    );

    // didLog: the genesis of a level-2 identity, imported as a pre-signed log.
    let level_two = h.level_two(&Caller::super_admin()).await;
    let genesis = read_head(&h.state.webvh_ks, &level_two)
        .await
        .unwrap()
        .unwrap()
        .log
        .lines()
        .next()
        .unwrap()
        .to_string();
    refused_as_key_role(
        single_key_create(&h, &admin, |p| p.did_log = Some(genesis)).await,
        "didLog",
    );

    let audit = h.audit_text().await;
    for source in ["didDocument", "template", "didLog"] {
        assert!(
            audit.contains(&format!(
                "code=keyRoleIdentity path=single-key source={source}"
            )),
            "{source}: {audit}"
        );
    }
}

/// Upload refuses a single-key template whose document declares `keyRoles`
/// or `keyAssurance`, for a context admin as for anyone: the validator runs
/// on every upload path.
#[tokio::test]
async fn a_single_key_template_declaring_key_roles_is_refused_at_upload() {
    let h = H::new().await;
    let admin = Caller::context_admin();
    for (member, value) in [
        ("keyAssurance", json!({ "level": 2 })),
        ("keyRoles", json!({ "operational": ["{DID}#key-0"] })),
    ] {
        let mut tpl = vta_sdk::did_templates::load_embedded("vta-admin").unwrap();
        tpl.name = format!("with-{}", member.to_lowercase());
        tpl.document[member] = value;
        let err = crate::operations::did_templates::create_context(
            &h.state.did_templates_ks,
            &h.state.contexts_ks,
            &h.state.audit_sink,
            &admin.auth,
            CONTEXT,
            tpl,
            "test",
        )
        .await
        .expect_err(member);
        assert!(
            matches!(&err, crate::error::AppError::Validation(m) if m.contains(member)),
            "{member}: {err}"
        );
    }
}

/// A raise publishes exactly what its approver saw (VTI-KEY-180): before a
/// signed raise is held in its plan, its document must be the previewed
/// document, its `nextKeyHashes` exactly the plan's successor, and its
/// `updateKeys` the revealed committed key (under pre-rotation). Any other
/// entry is refused.
#[tokio::test]
async fn a_raise_must_match_its_preview() {
    use crate::operations::did_webvh::key_role_append::{
        PreparedEntry, commitment_of, raise_matches_preview, successor_of,
    };
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one(1).await;
    let b = h
        .call(
            &sa,
            UPGRADE,
            json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
        )
        .await;
    let preview_id = b["payload"]["expects"][0]["hint"]["preview"]["previewId"]
        .as_str()
        .unwrap()
        .to_string();
    let plan = crate::operations::dids::plans::PlanStore::new(&h.state.dids_plans_ks)
        .get(&preview_id)
        .await
        .unwrap()
        .unwrap();
    let head = read_head(&h.state.webvh_ks, &did).await.unwrap().unwrap();
    let revealed = level_one_key(&h, &did).await;
    let commitment = commitment_of(&successor_of(&plan).unwrap().public_key_multibase).unwrap();
    let entry = |state: Value, next: Value, update: Value| PreparedEntry {
        did: did.clone(),
        base_version_id: head.version_id.clone(),
        version_id: "2-x".into(),
        log_entry: json!({
            "state": state,
            "parameters": { "nextKeyHashes": next, "updateKeys": update },
        })
        .to_string(),
        revealed_multibase: revealed.clone(),
        successor_commitment: commitment.clone(),
    };
    let document = plan.preview["document"].clone();
    raise_matches_preview(
        &plan,
        &head,
        &entry(document.clone(), json!([commitment]), json!([revealed])),
    )
    .expect("the previewed change");

    let mut other = document.clone();
    other["alsoKnownAs"] = json!(["https://elsewhere.example/"]);
    let cases = [
        (
            "another document",
            entry(other, json!([commitment]), json!([revealed])),
        ),
        (
            "another commitment",
            entry(document.clone(), json!(["QmOther"]), json!([revealed])),
        ),
        (
            "two commitments",
            entry(
                document.clone(),
                json!([commitment, "QmOther"]),
                json!([revealed]),
            ),
        ),
        (
            "another update key",
            entry(document.clone(), json!([commitment]), json!(["z6MkOther"])),
        ),
    ];
    for (what, e) in cases {
        assert!(raise_matches_preview(&plan, &head, &e).is_err(), "{what}");
    }
    // #3241: any parameter the preview does not show is refused, not ignored.
    for (member, value) in [
        ("deactivated", json!(true)),
        ("witness", json!({ "threshold": 1, "witnesses": [] })),
        ("watchers", json!(["https://watcher.example/"])),
        ("ttl", json!(60)),
        ("portable", json!(true)),
    ] {
        let mut e = entry(document.clone(), json!([commitment]), json!([revealed]));
        let mut line: Value = serde_json::from_str(&e.log_entry).unwrap();
        line["parameters"][member] = value;
        e.log_entry = line.to_string();
        let refused = raise_matches_preview(&plan, &head, &e);
        assert!(
            refused.as_ref().is_err_and(|why| why.contains(member)),
            "{member}: {refused:?}"
        );
    }
}

// ---- A revocation for compromise past a stuck change (#3240, VTI-KEY-182) ----

/// VTI-KEY-182: a raise that revokes the replaced keys for compromise is a
/// revocation for compromise, and no pending change blocks it. Here the
/// stuck change is a claimed raise whose held entry this build cannot read:
/// a routine raise is still `rotationInProgress`, and the compromise raise is
/// previewed past it (the same caller's, same roles), applied, and sets it
/// aside — quarantined, audited.
#[tokio::test]
async fn a_compromise_raise_proceeds_past_a_stuck_change_vti_key_182() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one(1).await;
    let stuck = claimed_upgrade_plan(&h, &did).await;
    let key = format!("plan:{stuck}");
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

    let b = h
        .call(
            &sa,
            UPGRADE,
            json!({ "did": did, "toLevel": 2, "previousKeys": "retire", "dryRun": true }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:rotationInProgress", "{b}");

    let applied = h
        .raise(
            &sa,
            json!({ "did": did, "toLevel": 2, "previousKeys": "revoke",
                    "compromisedSince": "2026-01-01T00:00:00Z" }),
        )
        .await;
    assert_eq!(applied["assuranceLevel"], 2);
    let plans = crate::operations::dids::plans::PlanStore::new(&h.state.dids_plans_ks);
    assert!(plans.get(&stuck).await.unwrap().is_none());
    assert_eq!(
        plans
            .quarantined()
            .await
            .unwrap()
            .iter()
            .map(|p| p.preview_id.clone())
            .collect::<Vec<_>>(),
        vec![stuck.clone()]
    );
    assert!(
        h.audit_text()
            .await
            .contains(&format!("previewId={stuck} reason=compromiseRevocation"))
    );
}

// ---- A raise that does not match its preview (#3241) ----

/// #3241, VTI-KEY-180: a signed raise whose entry is not its preview's is
/// neither held nor published, and its plan is set aside rather than released
/// — the level-1 key's one admission is spent on it — with a refusal naming
/// the recovery: rotate the level-1 key, then preview again. Resending the
/// request is `previewStale`, not a retry for nothing.
#[tokio::test]
async fn a_raise_that_does_not_match_its_preview_is_set_aside_3241() {
    use crate::operations::did_webvh::key_role_append::{
        ApplyArgs, ApplyError, EntryAuthority, EntryChange, claim_and_append,
    };
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one(1).await;
    let before = read_head(&h.state.webvh_ks, &did).await.unwrap().unwrap();
    let payload = json!({ "did": did, "toLevel": 2, "previousKeys": "retire" });
    let b = h.call(&sa, UPGRADE, payload.clone()).await;
    let mut apply = payload;
    apply["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let preview_id = apply["previewId"].as_str().unwrap().to_string();
    let held = h.call(&sa, UPGRADE, apply.clone()).await;
    h.approve(&sa, &held).await;

    let config = h.state.config.read().await.clone();
    let resolver = h.state.did_resolver.as_ref().unwrap();
    let deps = AppendDeps::from_app_state(&h.state, &config, resolver);
    let digest = vta_key_roles::plan::request_digest(UPGRADE, &apply).unwrap();
    let out = claim_and_append(
        &deps,
        &sa.auth,
        ApplyArgs {
            type_uri: UPGRADE,
            did: &did,
            preview_id: &preview_id,
            request_digest: &digest,
            head_version_id: &before.version_id,
            step_up: true,
            authority: EntryAuthority::RaiseFromLevelOne,
            holder_break: None,
        },
        // Not the document the approver was shown.
        |plan| {
            let mut doc = plan.preview["document"].clone();
            doc["alsoKnownAs"] = json!(["https://elsewhere.example/"]);
            Ok(EntryChange {
                document: Some(doc),
            })
        },
        "test",
    )
    .await;
    let why = match out {
        Err(ApplyError::PreviewMismatch(why)) => why,
        other => panic!("not refused as a mismatch: {other:?}"),
    };
    assert!(why.contains("set aside"), "{why}");
    assert!(why.contains("vta/webvh/dids/rotate-keys"), "{why}");
    assert!(why.contains("preview the upgrade again"), "{why}");
    let plan = crate::operations::dids::plans::PlanStore::new(&h.state.dids_plans_ks)
        .get(&preview_id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(plan.state, vta_key_roles::plan::PlanState::Aborted { .. }),
        "{:?}",
        plan.state
    );
    assert!(plan.prepared.is_none(), "nothing held");
    let after = read_head(&h.state.webvh_ks, &did).await.unwrap().unwrap();
    assert_eq!(after.version_id, before.version_id, "nothing published");
    // The same request again: stale, not refused at the key's door.
    let again = h.call(&sa, UPGRADE, apply).await;
    assert_eq!(code(&again), "vta/dids:previewStale", "{again}");
}

/// #3242 review: a compromise raise refused at the raise door — the level-1
/// key's one admission already spent — sets nothing aside: the stuck change
/// stays in flight, not quarantined, and nothing is audited as superseded.
#[tokio::test]
async fn a_compromise_raise_refused_at_the_door_sets_nothing_aside() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one(1).await;
    let key = level_one_key(&h, &did).await;
    admit(&h, &did, &key)
        .await
        .expect("the one admission, spent");
    let stuck = claimed_upgrade_plan(&h, &did).await;
    let plans = crate::operations::dids::plans::PlanStore::new(&h.state.dids_plans_ks);

    let payload = json!({ "did": did, "toLevel": 2, "previousKeys": "revoke",
                          "compromisedSince": "2026-01-01T00:00:00Z" });
    let b = h.call(&sa, UPGRADE, payload.clone()).await;
    let mut apply = payload;
    apply["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let held = h.call(&sa, UPGRADE, apply.clone()).await;
    h.approve(&sa, &held).await;
    let refused = h.call(&sa, UPGRADE, apply).await;
    // The raise door's own refusal — not one before the set-aside's checks,
    // which would leave this test passing vacuously (#3242 re-review).
    assert_eq!(code(&refused), "permissionDenied", "{refused}");
    assert!(
        refused["payload"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("key role:")),
        "{refused}"
    );

    let plan = plans.get(&stuck).await.unwrap().expect("not set aside");
    assert!(matches!(
        plan.state,
        vta_key_roles::plan::PlanState::Applying { .. }
    ));
    assert!(plans.quarantined().await.unwrap().is_empty());
    assert!(
        !h.audit_text().await.contains("reason=compromiseRevocation"),
        "nothing was set aside"
    );
}

/// A level-1 identity with an ML-KEM-1024 key-agreement key: 1.1 and 1.2
/// cannot name the key their response settles, so the raise is refused before
/// a plan is stored; 1.3 previews it.
#[tokio::test]
async fn an_ml_kem_1024_previous_key_is_raised_at_1_3_only() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    store_pq_ka_template(&h).await;
    let did = h.level_one_from(1, Some("pq-ka")).await;
    let payload = json!({ "did": did, "toLevel": 2, "previousKeys": "retire" });

    for type_uri in [UPGRADE_1_1, UPGRADE] {
        let b = h.call(&sa, type_uri, payload.clone()).await;
        assert_eq!(code(&b), "vta/dids:unsupportedKeyType", "{b}");
    }
    assert!(
        h.state
            .dids_plans_ks
            .prefix_iter_raw("")
            .await
            .unwrap()
            .is_empty(),
        "no plan is stored"
    );

    let b = h.call(&sa, UPGRADE_1_3, payload).await;
    assert_eq!(
        b["payload"]["expects"][0]["hint"]["outcome"], "preview",
        "{b}"
    );
}

/// `vta/dids/_shared/0.7` CONVENTIONS §22.6: a raise cannot change a service, so
/// a layout whose `messaging` keys cannot serve the one the document advertises
/// is refused, with nothing minted: `didcomm/v2` needs an X25519 key.
#[tokio::test]
async fn a_layout_that_leaves_a_service_without_a_key_is_refused() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    store_pq_hybrid_template(&h, "pq-mediator", true).await;
    let did = h.level_one_from(1, Some("pq-mediator")).await;
    let raise = |messaging: Value| {
        json!({ "did": did, "toLevel": 2, "previousKeys": "retire", "dryRun": true, "layout": [
            { "role": "operational", "algorithms": ["ed25519"] },
            { "role": "messaging", "algorithms": messaging },
        ] })
    };
    let keys = h.state.keys_ks.prefix_keys("").await.unwrap().len();

    let b = h
        .call(
            &sa,
            vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_5,
            raise(json!(["mlkem1024"])),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:capabilityStranded", "{b}");
    assert!(b.to_string().contains(&format!("{did}#didcomm")), "{b}");
    // 1.3 declares no such code: the conflict it answers starts with it.
    let b = h.call(&sa, UPGRADE_1_3, raise(json!(["mlkem1024"]))).await;
    assert_eq!(code(&b), "taskFailed", "{b}");
    assert!(b.to_string().contains("vta/dids:capabilityStranded"), "{b}");
    assert_eq!(h.state.keys_ks.prefix_keys("").await.unwrap().len(), keys);

    let b = h
        .call(
            &sa,
            vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_5,
            raise(json!(["x25519", "mlkem1024"])),
        )
        .await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
}

/// A v2 template `name` — an Ed25519 signing key and an X25519
/// key-agreement key, with an ML-KEM-1024 one under the slot `pq-ka` when
/// `ml_kem` — whose DIDComm service accepts `didcomm/v2;env=pq-hybrid`, as
/// the mediator's DID did before its raise (2026-12-20).
async fn store_pq_hybrid_template(h: &H, name: &str, ml_kem: bool) {
    let mut keys = json!({
        "signing": { "purpose": "signing", "algorithms": ["ed25519"] },
        "ka": { "purpose": "keyAgreement", "algorithms": ["x25519"] },
    });
    let mut methods = vec![
        json!({ "id": "{DID}#key-0", "type": "Multikey", "controller": "{DID}",
                "publicKeyMultibase": "{SIGNING_KEY_MB}" }),
        json!({ "id": "{DID}#key-1", "type": "Multikey", "controller": "{DID}",
                "publicKeyMultibase": "{KA_KEY_MB}" }),
    ];
    let mut key_agreement = vec![json!("{DID}#key-1")];
    if ml_kem {
        keys["pq-ka"] = json!({ "purpose": "keyAgreement", "algorithms": ["mlkem1024"] });
        methods.push(json!({ "id": "{DID}#mlkem1024-0", "type": "Multikey",
                             "controller": "{DID}", "publicKeyMultibase": "{PQ_KA_KEY_MB}" }));
        key_agreement.push(json!("{DID}#mlkem1024-0"));
    }
    let template: vta_sdk::did_templates::DidTemplate = serde_json::from_value(json!({
        "schemaVersion": 2,
        "name": name,
        "kind": "integration",
        "keys": keys,
        "document": {
            "id": "{DID}",
            "verificationMethod": methods,
            "authentication": ["{DID}#key-0"],
            "assertionMethod": ["{DID}#key-0"],
            "keyAgreement": key_agreement,
            "service": [{
                "id": "{DID}#didcomm",
                "type": "DIDCommMessaging",
                "serviceEndpoint": [{
                    "uri": "https://mediator.example",
                    "accept": ["didcomm/v2", vta_sdk::did_templates::PQ_HYBRID_ACCEPT],
                }],
            }],
        },
    }))
    .unwrap();
    vta_support::did_templates::store_global_template(
        &h.state.did_templates_ks,
        &vta_sdk::did_templates::DidTemplateRecord {
            template,
            scope: vta_sdk::did_templates::Scope::Global,
            created_at: 0,
            updated_at: 0,
            created_by: "test".into(),
        },
    )
    .await
    .unwrap();
}

const MLKEM1024: vta_sdk::specs::vta::dids::create::v1_5::KeyType =
    vta_sdk::specs::vta::dids::create::v1_5::KeyType::Mlkem1024;

/// Whether `doc` lists `didcomm/v2;env=pq-hybrid` in any service's `accept`.
fn advertises_pq_hybrid(doc: &Value) -> bool {
    doc.to_string()
        .contains(vta_sdk::did_templates::PQ_HYBRID_ACCEPT)
}

/// The `publicKeyMultibase` of every live ML-KEM-1024 `messaging` key of `doc`
/// that `keyAgreement` lists.
fn ml_kem_messaging_keys(doc: &Value) -> Vec<String> {
    let messaging = role_ids(doc, "messaging");
    let key_agreement: Vec<&str> = doc["keyAgreement"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    doc["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|vm| vm.get("revoked").is_none())
        .filter(|vm| {
            vm["id"]
                .as_str()
                .is_some_and(|id| messaging.contains(&id) && key_agreement.contains(&id))
        })
        .filter_map(|vm| vm["publicKeyMultibase"].as_str())
        .filter(|pk| vta_key_roles::key_type_of_multikey(pk) == Some(MLKEM1024))
        .map(str::to_string)
        .collect()
}

/// Preview `payload` at 1.3, check the previewed document, then hold, approve
/// and apply it; the preview's document and the applied response.
async fn raise_1_3(h: &H, payload: Value) -> (Value, Value) {
    let sa = Caller::super_admin();
    let b = h.call(&sa, UPGRADE_1_3, payload.clone()).await;
    let preview = b["payload"]["expects"][0]["hint"]["preview"].clone();
    assert!(preview["document"].is_object(), "{b}");
    let mut apply = payload;
    apply["previewId"] = preview["previewId"].clone();
    let held = h.call(&sa, UPGRADE_1_3, apply.clone()).await;
    h.approve(&sa, &held).await;
    let b = h.call(&sa, UPGRADE_1_3, apply).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
    (preview["document"].clone(), b["payload"].clone())
}

/// The staging mediator's raise (2026-12-20), under each `previousKeys`: a
/// level-1 identity with an ML-KEM-1024 key-agreement key and a DIDComm
/// service accepting `didcomm/v2;env=pq-hybrid` keeps a usable ML-KEM-1024
/// `messaging` key at level 2, so the advertisement it keeps is served
/// (CONVENTIONS §14 item 8; design note did-key-change-lifecycle). Under
/// `retire` and `keep` the key the holder already has is carried across; under
/// `revoke` it is revoked with the rest and a fresh one is minted and handed to
/// the holder with the other new role keys.
#[tokio::test]
async fn a_raise_keeps_the_ml_kem_1024_key_its_pq_hybrid_advertisement_needs() {
    for previous in ["retire", "keep", "revoke"] {
        let h = H::new().await;
        store_pq_hybrid_template(&h, "pq-hybrid", true).await;
        let did = h.level_one_from(1, Some("pq-hybrid")).await;
        let before = h.document(&did).await;
        assert!(
            vta_key_roles::posture::reaches_pq_hybrid(&before),
            "{before:#}"
        );
        let old: Vec<String> = before["verificationMethod"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|vm| vm["publicKeyMultibase"].as_str())
            .filter(|pk| vta_key_roles::key_type_of_multikey(pk) == Some(MLKEM1024))
            .map(str::to_string)
            .collect();
        assert_eq!(old.len(), 1, "{before:#}");

        let mut payload = json!({ "did": did, "toLevel": 2, "previousKeys": previous });
        if previous == "revoke" {
            payload["compromisedSince"] = json!("2026-01-01T00:00:00Z");
        }
        let (previewed, applied) = raise_1_3(&h, payload).await;
        let after = h.document(&did).await;
        for doc in [&previewed, &after] {
            assert!(advertises_pq_hybrid(doc), "{previous}: {doc:#}");
            assert!(
                vta_key_roles::posture::reaches_pq_hybrid(doc),
                "{previous}: pq-hybrid advertised with no ML-KEM-1024 key: {doc:#}"
            );
        }
        let now = ml_kem_messaging_keys(&after);
        assert_eq!(now.len(), 1, "{previous}: {after:#}");
        if previous == "revoke" {
            assert_ne!(now, old, "a compromise raise mints a fresh key");
            assert!(
                after["verificationMethod"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|vm| vm["publicKeyMultibase"] == old[0].as_str()
                        && vm.get("revoked").is_some()),
                "the old ML-KEM-1024 key is listed revoked: {after:#}"
            );
        } else {
            assert_eq!(now, old, "{previous}: the held key is carried across");
        }
        // The key reaches the holder as every new role key does: named in the
        // applied response's keys, in `messaging`, backed by an active record.
        let named = applied["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["publicKeyMultibase"] == now[0].as_str())
            .unwrap_or_else(|| panic!("{previous}: not in the response: {applied:#}"))
            .clone();
        assert_eq!(named["role"], "messaging", "{named}");
        let record = crate::operations::keys::find_key_by_public_multibase_in_context(
            &h.state.keys_ks,
            &now[0],
            CONTEXT,
        )
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("{previous}: no record of the ML-KEM-1024 key"));
        assert_eq!(
            record.status,
            vta_sdk::keys::KeyStatus::Active,
            "{previous}"
        );
    }
}

/// A level-1 document already advertising `didcomm/v2;env=pq-hybrid` with no
/// ML-KEM-1024 key behind it is raised without the advertisement: no raise
/// publishes a profile its keys cannot serve (CONVENTIONS §14 item 8).
#[tokio::test]
async fn a_raise_drops_a_pq_hybrid_advertisement_with_no_ml_kem_key() {
    let h = H::new().await;
    store_pq_hybrid_template(&h, "pq-hybrid-no-kem", false).await;
    let did = h.level_one_from(1, Some("pq-hybrid-no-kem")).await;
    let before = h.document(&did).await;
    assert!(advertises_pq_hybrid(&before), "{before:#}");

    let (previewed, _) = raise_1_3(
        &h,
        json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
    )
    .await;
    let after = h.document(&did).await;
    for doc in [&previewed, &after] {
        assert!(!advertises_pq_hybrid(doc), "{doc:#}");
        assert!(
            doc.to_string().contains("\"didcomm/v2\""),
            "plain DIDComm stays: {doc:#}"
        );
    }
}

/// A v2 template `pq-ka`: an Ed25519 signing key, an X25519 key-agreement key
/// and an ML-KEM-1024 one under the slot `pq-ka` (`{PQ_KA_KEY_MB}`).
async fn store_pq_ka_template(h: &H) {
    let template: vta_sdk::did_templates::DidTemplate = serde_json::from_value(json!({
        "schemaVersion": 2,
        "name": "pq-ka",
        "kind": "integration",
        "keys": {
            "signing": { "purpose": "signing", "algorithms": ["ed25519"] },
            "ka": { "purpose": "keyAgreement", "algorithms": ["x25519"] },
            "pq-ka": { "purpose": "keyAgreement", "algorithms": ["mlkem1024"] },
        },
        "document": {
            "id": "{DID}",
            "verificationMethod": [
                { "id": "{DID}#key-0", "type": "Multikey", "controller": "{DID}",
                  "publicKeyMultibase": "{SIGNING_KEY_MB}" },
                { "id": "{DID}#key-1", "type": "Multikey", "controller": "{DID}",
                  "publicKeyMultibase": "{KA_KEY_MB}" },
                { "id": "{DID}#key-2", "type": "Multikey", "controller": "{DID}",
                  "publicKeyMultibase": "{PQ_KA_KEY_MB}" },
            ],
            "authentication": ["{DID}#key-0"],
            "assertionMethod": ["{DID}#key-0"],
            "keyAgreement": ["{DID}#key-1", "{DID}#key-2"],
        },
    }))
    .unwrap();
    vta_support::did_templates::store_global_template(
        &h.state.did_templates_ks,
        &vta_sdk::did_templates::DidTemplateRecord {
            template,
            scope: vta_sdk::did_templates::Scope::Global,
            created_at: 0,
            updated_at: 0,
            created_by: "test".into(),
        },
    )
    .await
    .unwrap();
}

/// A caller's `templateVars` cannot name the ML-KEM-1024 slot's placeholder
/// and have its own key published as the DID's key agreement: the request is
/// refused, and a DID made without it publishes the key the VTA minted.
#[tokio::test]
async fn a_caller_template_var_cannot_replace_the_ml_kem_1024_key() {
    let h = H::new().await;
    store_pq_ka_template(&h).await;

    let pq_ka_key =
        |created: &vta_sdk::protocols::did_management::create::CreateDidWebvhResultBody| {
            created
                .additional_key_ids
                .get("pq-ka")
                .unwrap_or_else(|| panic!("no pq-ka key: {:?}", created.additional_key_ids))
                .clone()
        };
    let public_key = |id: String| {
        let h = &h;
        async move {
            let record: crate::keys::KeyRecord = h
                .state
                .keys_ks
                .get(crate::keys::store_key(&id))
                .await
                .unwrap()
                .unwrap_or_else(|| panic!("no key record for {id}"));
            assert_eq!(record.key_type, vta_sdk::keys::KeyType::MlKem1024);
            record.public_key
        }
    };
    let published = |doc: &Value| {
        doc["verificationMethod"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["id"].as_str().is_some_and(|id| id.ends_with("#key-2")))
            .unwrap_or_else(|| panic!("no #key-2: {doc}"))["publicKeyMultibase"]
            .as_str()
            .unwrap()
            .to_string()
    };

    // Another identity's ML-KEM-1024 key: a well-formed key of the right type,
    // and one this DID's holder cannot decrypt for.
    let other = h
        .level_one_rendered(
            "https://other.example/",
            1,
            Some("pq-ka"),
            std::collections::HashMap::new(),
        )
        .await;
    let foreign = public_key(pq_ka_key(&other)).await;

    let refused = h
        .try_level_one_rendered(
            "https://legacy.example/",
            1,
            Some("pq-ka"),
            std::collections::HashMap::from([(
                vta_sdk::did_templates::DidTemplate::slot_var("pq-ka"),
                json!(foreign),
            )]),
        )
        .await
        .expect_err("a caller's value for the slot is refused");
    assert!(
        matches!(&refused, crate::error::AppError::Validation(m) if m.contains("PQ_KA_KEY_MB")),
        "{refused}"
    );

    let created = h
        .level_one_rendered(
            "https://legacy.example/",
            1,
            Some("pq-ka"),
            std::collections::HashMap::new(),
        )
        .await;
    let own = public_key(pq_ka_key(&created)).await;
    assert_ne!(own, foreign);
    let doc = h.document(&created.did).await;
    assert_eq!(published(&doc), own, "{doc}");
}

// ---------------------------------------------------------------------------
// Raising this VTA's own identity in place (VTI-KEY-147, VTI-KEY-125,
// VTI-KEY-150, VTI-KEY-196; `operations::did_webvh::own_raise`).
// ---------------------------------------------------------------------------

mod own_identity {
    use super::*;
    use crate::operations::did_webvh::own_raise;
    use crate::operations::own_identity as own;
    use affinidi_tdk::secrets_resolver::SecretsResolver as _;
    use vta_sdk::keys::{KeyRecord, KeyStatus};

    /// A level-1 did:webvh this VTA minted, made its own identity, with its
    /// keys loaded into the running VTA as boot loads them (a forced switch
    /// from the stored document). `vta`: the VTA document shape
    /// (`#key-0`, `#key-1`, `#sealed-transfer-0`); otherwise `template`'s.
    async fn own_level_one(h: &H, vta: bool, template: Option<&str>) -> String {
        own_level_one_as(h, vta, template, false).await.0
    }

    /// [`own_level_one`]; `scid`: the VTA's DID is the log's `did:scid`.
    /// Returns the log DID and the VTA's DID.
    async fn own_level_one_as(
        h: &H,
        vta: bool,
        template: Option<&str>,
        scid: bool,
    ) -> (String, String) {
        use crate::operations::did_webvh::{
            CreateDidWebvhDeps, CreateDidWebvhParams, create_did_webvh,
        };
        let did = {
            let config = h.state.config.read().await;
            let resolver = h.state.did_resolver.as_ref().unwrap();
            let deps = CreateDidWebvhDeps::from_app_state(&h.state, &config, resolver);
            create_did_webvh(
                &deps,
                &Caller::super_admin().auth,
                CreateDidWebvhParams {
                    context_id: CONTEXT.into(),
                    server_id: None,
                    url: Some("https://vta.example/".into()),
                    path_mode: Default::default(),
                    domain: None,
                    label: Some("vta".into()),
                    portable: false,
                    add_mediator_service: false,
                    add_tsp_service: Some(false),
                    additional_services: None,
                    pre_rotation_count: 1,
                    did_document: None,
                    did_log: None,
                    set_primary: false,
                    pre_derived: None,
                    signing_key_id: None,
                    ka_key_id: None,
                    template: template.map(str::to_string),
                    template_context: None,
                    template_vars: std::collections::HashMap::new(),
                    is_vta_identity: vta,
                    did_method: None,
                    scid_also_known_as: Some(scid),
                },
                "test",
            )
            .await
            .expect("a level-1 identity")
            .did
        };
        let vta_did = if scid {
            let identity = crate::webvh_store::ScidIdentity::of(&did, true, true).unwrap();
            crate::webvh_store::store_scid_identity(&h.state.webvh_ks, &identity)
                .await
                .unwrap();
            identity.scid_did
        } else {
            did.clone()
        };
        h.state.config.write().await.vta_did = Some(vta_did.clone());
        crate::operations::own_key_switch::mark_owed(&vta_did);
        crate::operations::own_key_switch::switch_to_own_document(
            &vta_did,
            &crate::server::own_key_stores(&h.state),
            &h.state,
            "test",
        )
        .await
        .expect("the level-1 keys load");
        (did, vta_did)
    }

    /// Preview, hold, approve and apply `payload` at 1.3; the last answer.
    async fn raise_own(h: &H, payload: Value) -> (Value, Value) {
        raise_own_with(h, payload, || {}).await
    }

    /// [`raise_own`], running `before_apply` just before the approved apply.
    async fn raise_own_with(h: &H, payload: Value, before_apply: impl FnOnce()) -> (Value, Value) {
        let sa = Caller::super_admin();
        let b = h.call(&sa, UPGRADE_1_3, payload.clone()).await;
        let preview = b["payload"]["expects"][0]["hint"].clone();
        assert_eq!(preview["outcome"], "preview", "{b}");
        let mut apply = payload;
        apply["previewId"] = preview["preview"]["previewId"].clone();
        let held = h.call(&sa, UPGRADE_1_3, apply.clone()).await;
        h.approve(&sa, &held).await;
        before_apply();
        (preview, h.call(&sa, UPGRADE_1_3, apply).await)
    }

    async fn record(h: &H, id: &str) -> Option<KeyRecord> {
        h.state
            .keys_ks
            .get::<KeyRecord>(crate::keys::store_key(id))
            .await
            .unwrap()
    }

    fn auth_id(did: &str, doc: &Value) -> String {
        let id = doc["authentication"][0].as_str().unwrap();
        if id.starts_with('#') {
            format!("{did}{id}")
        } else {
            id.to_string()
        }
    }

    /// The proof's verification method of a Trust Task reply the running
    /// VTA signs now.
    async fn reply_signer(h: &H) -> String {
        let reply = crate::trust_tasks::sign_response(
            &h.state,
            crate::trust_tasks::TrustTaskOutcome {
                status: axum::http::StatusCode::OK,
                body: serde_json::to_vec(&json!({
                    "id": "urn:uuid:own-raise",
                    "type": "https://example.org/t#response",
                    "payload": {},
                }))
                .unwrap(),
                restart: false,
            },
        )
        .await;
        let doc: Value = serde_json::from_slice(&reply.body).unwrap();
        doc["proof"]["verificationMethod"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }

    /// Every level-1 key is refused at every door the running VTA reads its
    /// own keys through: `own_secret` (signing) and the messaging SDK's
    /// resolver (DIDComm unpack, authcrypt pack, mediator authentication).
    async fn refused_everywhere(h: &H, ids: &[String]) {
        let shared = (**h.state.secrets_resolver.as_ref().unwrap()).clone();
        let sdk = own::gated_sdk_resolver(shared.clone()).await;
        for id in ids {
            assert!(
                own::own_secret(&shared, id)
                    .await
                    .map_or(true, |s| s.is_none()),
                "{id}"
            );
            assert!(sdk.get_secret(id).await.is_none(), "{id} reaches the SDK");
        }
    }

    /// The raise of the VTA's own identity is refused below 1.3, naming 1.3.
    #[tokio::test]
    async fn the_own_identity_is_raised_only_at_1_3() {
        let h = H::new().await;
        let did = own_level_one(&h, true, None).await;
        let b = h
            .call(
                &Caller::super_admin(),
                UPGRADE,
                json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
            )
            .await;
        assert!(b.to_string().contains("upgrade/1.3"), "{b}");
        assert!(!own::own_keys_refused(&did));
    }

    /// VTI-KEY-147 / VTI-KEY-125 / VTI-KEY-196: the VTA's own level-1 identity
    /// is raised in place to the `vta-key-roles` layout; without a restart the
    /// running VTA signs with the new operational key, and the level-1 keys —
    /// `#key-0`, `#key-1`, `#sealed-transfer-0` — are revoked in the commit
    /// and sign and decrypt nothing at any door. The marker that makes boot
    /// read the document strictly is written.
    #[tokio::test]
    async fn the_own_identity_is_raised_in_place_and_the_level_one_keys_are_refused() {
        let h = H::new().await;
        let did = own_level_one(&h, true, None).await;
        let level_one: Vec<String> = ["#key-0", "#key-1", "#sealed-transfer-0"]
            .iter()
            .map(|f| format!("{did}{f}"))
            .collect();
        assert_eq!(reply_signer(&h).await, format!("{did}#key-0"));

        let (preview, b) = raise_own(
            &h,
            json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
        )
        .await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        // The operator is told what the raise changes beyond the identity.
        let notes = &preview["ext"]["org.openvtc.own-identity-raise"];
        assert!(notes["consumerSdk"].is_string(), "{preview}");
        assert!(notes["provisioning"].is_string(), "{preview}");

        let doc = h.document(&did).await;
        assert_eq!(role_ids(&doc, "attestation").len(), 2, "{doc}");
        for id in &level_one {
            assert!(
                !doc.to_string().contains(id.as_str()),
                "{id} is still listed: {doc}"
            );
            assert!(
                record(&h, id)
                    .await
                    .is_none_or(|r| r.status != KeyStatus::Active),
                "{id} is still in force"
            );
        }

        // Switched in process: replies are signed by the new operational key.
        assert!(!own::own_raise_in_flight(&did));
        // This identity's, not any: other tests in the process owe switches.
        assert!(!crate::operations::own_key_switch::switch_owed(&did));
        let new_auth = auth_id(&did, &doc);
        assert_eq!(reply_signer(&h).await, new_auth);
        assert_eq!(
            h.state.own_keys.snapshot().signing.as_deref(),
            Some(new_auth.as_str())
        );
        refused_everywhere(&h, &level_one).await;
        assert!(
            crate::webvh_store::own_raised(&h.state.webvh_ks, &did)
                .await
                .unwrap()
        );

        // Without a restart it issues as a proof set: one proof by each
        // attestation key (Ed25519 and ML-DSA-44; decision D).
        let sa = Caller::super_admin();
        let out = crate::trust_tasks::dids_attest::handle_attest(
            &h.state,
            &sa.auth,
            doc_with(
                &sa.auth.did,
                "https://trusttasks.org/spec/vta/dids/attest/0.1",
                json!({
                    "did": did,
                    "kind": "credential",
                    "document": {
                        "@context": ["https://www.w3.org/ns/credentials/v2"],
                        "type": ["VerifiableCredential"],
                        "issuer": did,
                        "credentialSubject": { "id": "did:key:z6MkHolder" },
                    },
                }),
            ),
        )
        .await;
        let b = body(&out);
        let proofs = proof_sets(&b);
        assert_eq!(proofs, vec![2], "{b}");
    }

    /// A `did-self-issued` vault entry acting as `did`, naming `key`.
    fn self_issued_entry(did: &str, key: &str) -> vti_common::vault::StoredVaultEntry {
        use vti_common::vault::{
            SecretKind, SiteTarget, StoredVaultEntry, VaultEntry, VaultSecret, VaultStatus,
        };
        let stamp = "2026-01-01T00:00:00Z".to_string();
        StoredVaultEntry {
            entry: VaultEntry {
                id: "own-identity-entry".into(),
                context_id: CONTEXT.into(),
                targets: vec![SiteTarget::WebOrigin {
                    origin: "https://rp.example".into(),
                }],
                label: "vta".into(),
                secret_kind: SecretKind::DidSelfIssued,
                tags: Vec::new(),
                notes: None,
                favicon: None,
                selectors: Vec::new(),
                custom_field_names: Vec::new(),
                attachments: Vec::new(),
                expires_at: None,
                breached_at: None,
                password_changed_at: None,
                created_at: stamp.clone(),
                created_by: None,
                updated_at: stamp,
                updated_by: None,
                last_used_at: None,
                version: 1,
                principal_did: Some(did.into()),
                status: VaultStatus::Active,
                archived_at: None,
                deleted_at: None,
                grace_until: None,
            },
            secret: VaultSecret::DidSelfIssued {
                did: did.into(),
                signing_key_id: key.into(),
                secure_notes: None,
            },
        }
    }

    /// `vault/sign-trust-task`'s signature as `entry` of a document of
    /// `type_uri`.
    async fn vault_signs_type(
        h: &H,
        entry: &vti_common::vault::StoredVaultEntry,
        did: &str,
        type_uri: &str,
    ) -> Result<
        crate::operations::vault::sign_trust_task::SignedEnvelope,
        crate::operations::vault::sign_trust_task::SignTrustTaskError,
    > {
        let envelope = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": type_uri,
            "issuer": did,
            "recipient": "did:web:rp.example",
            "issuedAt": vta_sdk::tt_time::now_rfc3339_offset(),
            "payload": {},
        });
        crate::operations::vault::sign_trust_task::sign_envelope(
            &h.state.keys_ks,
            &h.state.imported_ks,
            &h.state.contexts_ks,
            &h.state.audit_sink,
            &h.state.key_engine,
            crate::operations::persona::PersonaStores::from_state(&h.state),
            &entry.entry.context_id,
            &crate::test_support::super_admin_claims(),
            &crate::operations::standing_documents::StandingGate::from_state(&h.state).await,
            &entry.secret,
            &envelope,
        )
        .await
    }

    const AUTHENTICATE: &str = "https://trusttasks.org/spec/auth/authenticate/0.3";
    const OOB_GRANT: &str = "https://trusttasks.org/spec/auth/oob/grant/0.4";

    /// The proof's verification method and purpose of a signed envelope.
    fn proof_of(
        r: Result<
            crate::operations::vault::sign_trust_task::SignedEnvelope,
            crate::operations::vault::sign_trust_task::SignTrustTaskError,
        >,
    ) -> Result<(String, String), String> {
        use crate::operations::vault::sign_trust_task::SignTrustTaskError as E;
        let signed = r.map_err(|e| match e {
            E::App(e) => format!("app: {e:?}"),
            E::AssertionMethodNeedsAttestationKey { .. } => "attestation key".to_string(),
            _ => "refused".to_string(),
        })?;
        let proof = &signed.signed["proof"];
        Ok((
            proof["verificationMethod"].as_str().unwrap().to_string(),
            proof["proofPurpose"].as_str().unwrap().to_string(),
        ))
    }

    /// `vault/sign-trust-task`'s signature as `entry` of an operational
    /// document: the proof's verification method and purpose.
    async fn vault_signs(
        h: &H,
        entry: &vti_common::vault::StoredVaultEntry,
        did: &str,
    ) -> Result<(String, String), String> {
        proof_of(vault_signs_type(h, entry, did, AUTHENTICATE).await)
    }

    /// How many audit rows name `action` with `outcome`.
    async fn rows(h: &H, action: &str, outcome: &str) -> usize {
        h.state
            .audit_ks
            .prefix_iter_raw("")
            .await
            .unwrap()
            .iter()
            .filter_map(|(_, v)| serde_json::from_slice::<Value>(v).ok())
            .filter(|r| {
                let d = &r["event"]["data"];
                d["action"] == action && d["outcome"] == outcome
            })
            .count()
    }

    /// `vault/proxy-login`'s SIOP id_token as `entry`: its header's `kid`.
    async fn vault_logs_in(
        h: &H,
        entry: &vti_common::vault::StoredVaultEntry,
        did: &str,
    ) -> Result<String, crate::error::AppError> {
        let vti_common::vault::VaultSecret::DidSelfIssued { signing_key_id, .. } = &entry.secret
        else {
            unreachable!()
        };
        let token = crate::operations::vault::entry_siop_id_token(
            crate::operations::persona::PersonaStores::from_state(&h.state),
            &h.state.imported_ks,
            &h.state.contexts_ks,
            &h.state.key_engine,
            &h.state.audit_sink,
            Some("did:key:z6MkCaller"),
            &entry.entry.context_id,
            did,
            signing_key_id,
            "https://rp.example",
            Some("n-1"),
            60,
        )
        .await?;
        use base64::Engine as _;
        let header = token.split('.').next().unwrap();
        let header: Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(header)
                .unwrap(),
        )
        .unwrap();
        Ok(header["kid"].as_str().unwrap().to_string())
    }

    /// VTI-KEY-125 / VTI-KEY-147 / VTI-KEY-081 / VTI-KEY-082: a vault entry
    /// acting as this VTA's own identity, written while it was at level 1 and
    /// naming `#key-0`, signs after the raise with the identity's new
    /// `operational` key — `vault/sign-trust-task`'s envelope proof and
    /// `vault/proxy-login`'s SIOP id_token alike — while `#key-0`, named
    /// directly, is still refused.
    #[tokio::test]
    async fn a_vault_entry_follows_the_raise_of_the_identity_it_acts_as() {
        let h = H::new().await;
        let did = own_level_one(&h, true, None).await;
        let old = format!("{did}#key-0");
        let entry = self_issued_entry(&did, &old);
        assert_eq!(
            vault_signs(&h, &entry, &did).await.unwrap(),
            (old.clone(), "authentication".to_string())
        );
        assert_eq!(vault_logs_in(&h, &entry, &did).await.unwrap(), old);

        let (_, b) = raise_own(
            &h,
            json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
        )
        .await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        let operational = h
            .state
            .own_keys
            .snapshot()
            .signing
            .clone()
            .expect("the operational key");
        assert_ne!(operational, old);
        let doc = h.document(&did).await;
        assert!(
            role_ids(&doc, "operational")
                .iter()
                .any(|id| *id == operational || format!("{did}{id}") == operational),
            "{operational} is not an operational key: {doc}"
        );

        assert_eq!(
            vault_signs(&h, &entry, &did).await.unwrap(),
            (operational.clone(), "authentication".to_string())
        );
        assert_eq!(vault_logs_in(&h, &entry, &did).await.unwrap(), operational);

        // The retired key itself is still used for nothing.
        let Err(err) = crate::operations::vault::load_entry_signer(
            &h.state.keys_ks,
            &h.state.imported_ks,
            &h.state.contexts_ks,
            &h.state.key_engine,
            &h.state.audit_sink,
            &old,
            CONTEXT,
            crate::operations::vault::EntrySigningPurpose::SignTrustTask,
        )
        .await
        else {
            panic!("the retired key must be refused");
        };
        assert!(
            matches!(&err, crate::error::AppError::Forbidden(m) if m.contains("retired or revoked")),
            "{err:?}"
        );
    }

    /// VTI-KEY-081 / VTI-VTA-009: `auth/oob/grant` is signed for
    /// `assertionMethod`. At level 1 the entry's one key signs it; once the
    /// identity is raised, `assertionMethod` lists only `attestation` keys,
    /// which a vault entry never signs with, so the grant is refused up front
    /// with a typed answer — no custody alert, no key loaded.
    #[tokio::test]
    async fn an_oob_grant_as_a_level_two_identity_is_refused_without_an_alert() {
        let h = H::new().await;
        let did = own_level_one(&h, true, None).await;
        let old = format!("{did}#key-0");
        let entry = self_issued_entry(&did, &old);
        assert_eq!(
            proof_of(vault_signs_type(&h, &entry, &did, OOB_GRANT).await).unwrap(),
            (old.clone(), "assertionMethod".to_string())
        );

        let (_, b) = raise_own(
            &h,
            json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
        )
        .await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        let refused_before = rows(
            &h,
            crate::operations::key_custody::KEY_ROLE_USE_REFUSED_ACTION,
            "denied",
        )
        .await;
        assert_eq!(
            proof_of(vault_signs_type(&h, &entry, &did, OOB_GRANT).await),
            Err("attestation key".to_string())
        );
        assert_eq!(
            rows(
                &h,
                crate::operations::key_custody::KEY_ROLE_USE_REFUSED_ACTION,
                "denied"
            )
            .await,
            refused_before,
            "the typed refusal raises no key-role alert"
        );
        // The identify step, an operational document, still signs.
        assert_eq!(
            vault_signs(&h, &entry, &did).await.unwrap().1,
            "authentication"
        );
    }

    /// The level-2 wallet sign-in end to end on `vault/sign-trust-task/0.4`
    /// (VTI-KEY-089, item 7a): a device with a UV key; a persona entry as an
    /// identity raised to level 2. `grant/0.4` (`assertionMethod`) is refused
    /// as `assertionMethodVersion` without spending its approval; `grant/0.5`
    /// approved by the UV key is signed with the `operational` key for
    /// `authentication`, and verifies as a sign-in host verifies a carried
    /// grant (`vti_trust_task_server::verify::verify_received_approval_proof`:
    /// VTI-KEY-022 against the published document, and VTI-KEY-101's
    /// operational-only approver method).
    #[tokio::test]
    async fn a_level_two_sign_in_grant_0_5_is_signed_on_user_verification_and_verifies() {
        use affinidi_data_integrity::{DataIntegrityProof as Dip, SignOptions};
        use affinidi_secrets_resolver::secrets::Secret;
        use vti_common::vault::{SiteTarget, put_stored_vault_entry};

        const VTC: &str = "did:web:vtc.example";
        const SIGN_TT_0_4: &str = "https://trusttasks.org/spec/vault/sign-trust-task/0.4";

        let h = H::new().await;
        let did = own_level_one(&h, true, None).await;
        let mut entry = self_issued_entry(&did, &format!("{did}#key-0"));
        entry.entry.targets = vec![SiteTarget::Did { did: VTC.into() }];
        put_stored_vault_entry(&h.state.vault_ks, &entry)
            .await
            .unwrap();
        let (_, b) = raise_own(
            &h,
            json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
        )
        .await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");

        // The wallet: an enrolled device whose UV key is an Ed25519 key
        // sealed under its PRF passkey.
        let device_sk = SigningKey::from_bytes(&[0x91; 32]);
        let device = did_key(&device_sk).0;
        let uv_probe = Secret::generate_ed25519(None, Some(&[0x92; 32]));
        let uv_mb = uv_probe.get_public_keymultibase().unwrap();
        let uv_did = format!("did:key:{uv_mb}");
        let uv_secret =
            Secret::generate_ed25519(Some(&format!("{uv_did}#{uv_mb}")), Some(&[0x92; 32]));
        let mut acl = crate::acl::AclEntry::new(&device, Role::Admin, "test");
        acl.allowed_contexts = vec![CONTEXT.into()];
        acl.device = Some(vti_common::acl::DeviceBinding {
            device_id: "wallet".into(),
            display_name: "wallet".into(),
            platform: None,
            registered_at: "2026-12-01T00:00:00Z".into(),
            last_seen_at: None,
            disabled_at: None,
            wiped_at: None,
            hpke_public_key: None,
            wake: None,
            uv_key: Some(vti_common::acl::UvKey {
                enrolment: serde_json::from_value(json!({
                    "kind": "prfSealedKey",
                    "did": uv_did,
                    "hardwareBacked": false,
                    "biometricGated": false,
                }))
                .unwrap(),
                enrolled_at: "2026-12-01T00:00:00Z".into(),
            }),
        });
        crate::acl::store_acl_entry(&h.state.acl_ks, &acl)
            .await
            .unwrap();
        let auth = auth_as(&device, Role::Admin, &[CONTEXT]);
        let vta_did = h.state.config.read().await.vta_did.clone().unwrap();

        let grant = |type_uri: &str| {
            let mut payload = json!({
                "requestId": "q1w2e3r4t5y6u7i8o9p0aA",
                "decision": "approve",
                "purpose": "login",
                "sessionKey": did_key(&SigningKey::from_bytes(&[0x0b; 32])).0,
                "approverKey": did_key(&SigningKey::from_bytes(&[0x0a; 32])).0,
                "origin": "https://portal.vtc.example",
                "contextDigest": "zQmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR",
                "sessionEndsAt": vta_sdk::tt_time::stamp_secs(
                    affinidi_time::now() + std::time::Duration::from_secs(3600),
                ),
            });
            if type_uri.ends_with("/0.3") {
                payload.as_object_mut().unwrap().remove("purpose");
            }
            json!({
                "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                "type": type_uri,
                "issuer": did,
                "recipient": VTC,
                "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
                "payload": payload,
            })
        };
        let decision = |type_uri: &'static str, purpose: &'static str, envelope: &Value| {
            let digest = crate::operations::vault::oob_sign_in::grant_digest(envelope).unwrap();
            let unsigned = json!({
                "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                "type": type_uri,
                "issuer": uv_did,
                "recipient": vta_did,
                "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
                "payload": { "challenge": digest, "payloadDigest": digest, "decision": "approve" },
            });
            let uv_secret = uv_secret.clone();
            async move {
                let proof = Dip::sign(
                    &unsigned,
                    &uv_secret,
                    SignOptions::new().with_proof_purpose(purpose),
                )
                .await
                .unwrap();
                let mut signed = unsigned;
                signed["proof"] = serde_json::to_value(proof).unwrap();
                signed
            }
        };
        let sign = |payload: Value| async {
            body(
                &crate::trust_tasks::vault::handle_sign_trust_task_v0_4(
                    &h.state,
                    &auth,
                    doc_with(&device, SIGN_TT_0_4, payload),
                )
                .await,
            )
        };

        // grant/0.4, signed for assertionMethod, as a level-2 identity:
        // `assertionMethodVersion`, and its approval is not spent.
        let g4 = grant(OOB_GRANT);
        let d4 = decision(
            "https://trusttasks.org/spec/task-consent/decision/0.2",
            "assertionMethod",
            &g4,
        )
        .await;
        let b = sign(json!({
            "entryId": entry.entry.id,
            "unsignedEnvelope": g4,
            "ext": { "org.openvtc.uv-consent": { "decision": d4 } },
        }))
        .await;
        assert_eq!(
            b.pointer("/payload/details/reason").and_then(Value::as_str),
            Some("assertionMethodVersion"),
            "{b}"
        );
        assert!(!b.to_string().contains("signedEnvelope"), "{b}");

        // grant/0.5 without user verification: refused.
        let g5 = grant("https://trusttasks.org/spec/auth/oob/grant/0.5");
        let b = sign(json!({ "entryId": entry.entry.id, "unsignedEnvelope": g5 })).await;
        assert_eq!(
            b.pointer("/payload/details/reason").and_then(Value::as_str),
            Some("userVerificationRequired"),
            "{b}"
        );

        // With the UV key's decision/0.3 over exactly this grant: signed with
        // the operational key, for authentication.
        let d5 = decision(
            "https://trusttasks.org/spec/task-consent/decision/0.3",
            "authentication",
            &g5,
        )
        .await;
        let b = sign(json!({
            "entryId": entry.entry.id,
            "unsignedEnvelope": g5,
            "userVerification": d5,
        }))
        .await;
        let signed = b["payload"]["signedEnvelope"].clone();
        assert_eq!(signed["proof"]["proofPurpose"], "authentication", "{b}");
        let doc = h.document(&did).await;
        let vm = signed["proof"]["verificationMethod"].as_str().unwrap();
        assert_eq!(vm, auth_id(&did, &doc), "the operational key signed it");

        // As the sign-in host verifies the carried grant.
        let mut resolver = h.state.did_resolver.clone().unwrap();
        resolver
            .add_did_document(&did, serde_json::from_value(doc.clone()).unwrap())
            .await;
        let signer = vti_trust_task_server::verify::verify_received_approval_proof(
            &vta_sdk::trust_task_proof::TrustTaskVmResolver::new(resolver),
            &signed,
            "https://trusttasks.org/spec/auth/oob/grant/0.5",
        )
        .await
        .expect("the grant verifies as a level-2 approver's");
        assert_eq!(signer, did);

        // A request that loses the spend to a concurrent one carrying the
        // same decision is withheld its signature (R2.1).
        let g6 = grant("https://trusttasks.org/spec/auth/oob/grant/0.5");
        let d6 = decision(
            "https://trusttasks.org/spec/task-consent/decision/0.3",
            "authentication",
            &g6,
        )
        .await;
        let b = crate::trust_tasks::vault::LOSE_UV_SPEND_RACE
            .scope(
                true,
                sign(json!({
                    "entryId": entry.entry.id,
                    "unsignedEnvelope": g6,
                    "userVerification": d6,
                })),
            )
            .await;
        assert_eq!(
            b.pointer("/payload/details/reason").and_then(Value::as_str),
            Some("userVerificationSpent"),
            "{b}"
        );
        assert!(!b.to_string().contains("signedEnvelope"), "{b}");

        // Single use: the decision cannot sign again.
        let b = sign(json!({
            "entryId": entry.entry.id,
            "unsignedEnvelope": g5,
            "userVerification": d5,
        }))
        .await;
        assert_eq!(
            b.pointer("/payload/details/reason").and_then(Value::as_str),
            Some("userVerificationSpent"),
            "{b}"
        );
    }

    /// VTI-KEY-161 / VTI-KEY-125: a VTA whose DID is its log's `did:scid`. An
    /// entry acting as the `did:scid` and naming the log DID's `#key-0`
    /// record signs, at level 1 and after the raise, with the key its
    /// document lists — named under the `did:scid`, the proof's method and
    /// the SIOP `kid` alike.
    #[tokio::test]
    async fn a_vault_entry_as_a_did_scid_follows_its_raise() {
        let h = H::new().await;
        let (did, scid) = own_level_one_as(&h, true, None, true).await;
        let entry = self_issued_entry(&scid, &format!("{did}#key-0"));
        assert_eq!(
            vault_signs(&h, &entry, &scid).await.unwrap(),
            (format!("{scid}#key-0"), "authentication".to_string())
        );
        assert_eq!(
            vault_logs_in(&h, &entry, &scid).await.unwrap(),
            format!("{scid}#key-0")
        );

        let (_, b) = raise_own(
            &h,
            json!({ "did": scid, "toLevel": 2, "previousKeys": "retire" }),
        )
        .await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        let doc = h.document(&did).await;
        let fragment = auth_id(&did, &doc)
            .rsplit_once('#')
            .map(|(_, f)| f.to_string())
            .unwrap();
        let method = format!("{scid}#{fragment}");
        assert_eq!(
            vault_signs(&h, &entry, &scid).await.unwrap(),
            (method.clone(), "authentication".to_string())
        );
        assert_eq!(vault_logs_in(&h, &entry, &scid).await.unwrap(), method);
        assert!(
            h.audit_text()
                .await
                .contains(crate::operations::vault::ENTRY_KEY_FOLLOWED_ACTION),
            "the replaced key is audited"
        );
    }

    /// Custody rule 7 holds through the resolution: an entry in another
    /// context acting as this VTA's own DID, or as another tenant's
    /// did:webvh, is refused by both doors, each refusal audited as a
    /// custody violation.
    #[tokio::test]
    async fn a_vault_entry_in_another_context_is_refused_its_identitys_key() {
        let h = H::new().await;
        crate::contexts::create_context(&h.state.contexts_ks, "tenant-b", "B")
            .await
            .unwrap();
        let own_did = own_level_one(&h, true, None).await;
        let tenant_did = h.level_one(0).await;
        let violation = crate::operations::key_custody::CUSTODY_VIOLATION_ACTION;
        for did in [own_did, tenant_did] {
            let mut entry = self_issued_entry(&did, &format!("{did}#key-0"));
            entry.entry.context_id = "tenant-b".into();

            let before = rows(&h, violation, "denied").await;
            let refused = vault_signs(&h, &entry, &did).await;
            assert!(
                refused.as_ref().is_err_and(|e| e.contains("Forbidden")),
                "{did}: {refused:?}"
            );
            assert_eq!(rows(&h, violation, "denied").await, before + 1, "{did}");

            let err = vault_logs_in(&h, &entry, &did).await.unwrap_err();
            assert!(
                matches!(err, crate::error::AppError::Forbidden(_)),
                "{did}: {err:?}"
            );
            assert_eq!(rows(&h, violation, "denied").await, before + 2, "{did}");
        }
    }

    /// VTI-KEY-125: a raise of the VTA's own identity ends the mediator
    /// session its request arrived on, and its answer is not dropped. Sent on
    /// that session's transport — as the TSP inbound handler sends it — it
    /// is held; the next session delivers it once, to the caller, as
    /// dispatched: signed by the new operational key, the key of the version
    /// the caller resolves, never by a retired one.
    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn the_answer_to_an_own_raise_over_messaging_reaches_the_caller_on_the_next_session() {
        use crate::messaging::service::{TspReplySent, send_tsp_reply_or_hold};
        let h = H::new().await;
        let did = own_level_one(&h, true, None).await;
        let bridge = h.state.didcomm_bridge.clone();
        let (transport, _) = crate::messaging::tsp_transport::tests::offline_transport().await;
        let first = bridge.begin_session();
        let session = transport.clone().ending_with(Some(first.clone()));

        let (_, b) = raise_own(
            &h,
            json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
        )
        .await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        assert!(
            first.is_cancelled(),
            "the raise ended the session it arrived on"
        );

        // The reply, signed as the messaging path signs it, sent on the
        // session the request arrived on: held, not dropped.
        let reply = crate::trust_tasks::sign_response(
            &h.state,
            crate::trust_tasks::TrustTaskOutcome {
                status: axum::http::StatusCode::OK,
                body: serde_json::to_vec(&b).unwrap(),
                restart: false,
            },
        )
        .await;
        let operator = "did:key:z6MkOperatorOperatorOperatorOperatorOperator";
        let sent = send_tsp_reply_or_hold(&session, bridge.held_replies(), operator, &reply.body)
            .await
            .expect("held, not failed");
        assert_eq!(sent, TspReplySent::Held);
        assert_eq!(bridge.held_replies().len(), 1);

        // The next session delivers it, once.
        let second = bridge.begin_session();
        let delivered = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = delivered.clone();
        let n = crate::held_replies::deliver(
            bridge.held_replies(),
            || !second.is_cancelled(),
            move |to, body| {
                seen.lock().unwrap().push((to, body));
                async { Ok(()) }
            },
            |_, _| async { panic!("the answer was a TSP reply") },
        )
        .await;
        assert_eq!(n, 1);
        assert!(bridge.held_replies().is_empty());
        let delivered = delivered.lock().unwrap().clone();
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].0, operator);
        assert_eq!(delivered[0].1, reply.body, "the reply as dispatched");
        let doc: Value = serde_json::from_slice(&delivered[0].1).unwrap();
        assert_eq!(doc["payload"]["outcome"], "applied", "{doc}");
        let new_auth = auth_id(&did, &h.document(&did).await);
        assert_eq!(
            doc["proof"]["verificationMethod"].as_str(),
            Some(new_auth.as_str()),
            "signed by the key the published version lists: {doc}"
        );
    }

    /// The length of every `proof` array in `v`.
    fn proof_sets(v: &Value) -> Vec<usize> {
        let mut out = Vec::new();
        match v {
            Value::Object(m) => {
                for (k, v) in m {
                    if k == "proof"
                        && let Some(a) = v.as_array()
                    {
                        out.push(a.len());
                    }
                    out.extend(proof_sets(v));
                }
            }
            Value::Array(a) => a.iter().for_each(|v| out.extend(proof_sets(v))),
            _ => {}
        }
        out
    }

    /// VTI-KEY-147 / VTI-KEY-150: the VTA's own ML-KEM-1024 key is carried into
    /// the `messaging` role with its recorded derivation path — the same
    /// public key, under a key-derived id, held by the running VTA — and its
    /// level-1 id is retired.
    #[tokio::test]
    async fn the_own_ml_kem_1024_key_is_carried_into_messaging() {
        let h = H::new().await;
        store_pq_ka_template(&h).await;
        let did = own_level_one(&h, false, Some("pq-ka")).await;
        let before = h.document(&did).await;
        let ml_kem = before["verificationMethod"][2]["publicKeyMultibase"]
            .as_str()
            .unwrap()
            .to_string();
        let old = record(&h, &format!("{did}#key-2")).await.expect("recorded");

        let (_, b) = raise_own(
            &h,
            json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
        )
        .await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        let doc = h.document(&did).await;
        let vm = doc["verificationMethod"]
            .as_array()
            .unwrap()
            .iter()
            .find(|vm| vm["publicKeyMultibase"] == ml_kem)
            .unwrap_or_else(|| panic!("the ML-KEM-1024 key is not carried: {doc}"))
            .clone();
        let id = auth_id(&did, &json!({ "authentication": [vm["id"]] }));
        assert_ne!(id, format!("{did}#key-2"));
        assert!(
            role_ids(&doc, "messaging").contains(&id.as_str()),
            "{id} is not a messaging key: {doc}"
        );
        let carried = record(&h, &id).await.expect("the carried key's record");
        assert_eq!(carried.status, KeyStatus::Active);
        assert_eq!(carried.derivation_path, old.derivation_path);
        assert_eq!(carried.public_key, ml_kem);
        assert!(
            record(&h, &format!("{did}#key-2"))
                .await
                .is_none_or(|r| r.status != KeyStatus::Active)
        );
        // The running VTA decrypts with it under its new id.
        let shared = (**h.state.secrets_resolver.as_ref().unwrap()).clone();
        assert!(shared.get_secret(&id).await.is_some(), "{id} is not held");
        refused_everywhere(
            &h,
            &[
                format!("{did}#key-0"),
                format!("{did}#key-1"),
                format!("{did}#key-2"),
            ],
        )
        .await;
    }

    /// Under `revoke` the VTA's own ML-KEM-1024 key is not carried: it is
    /// revoked with the other level-1 keys, and a fresh one is minted into
    /// `messaging`, so the document never lists a revoked key as in use.
    #[tokio::test]
    async fn the_own_ml_kem_1024_key_is_replaced_under_revoke() {
        let h = H::new().await;
        store_pq_ka_template(&h).await;
        let did = own_level_one(&h, false, Some("pq-ka")).await;
        let before = h.document(&did).await;
        let old_id = format!("{did}#key-2");
        let old = before["verificationMethod"][2]["publicKeyMultibase"].clone();
        let ml_kem_1024 = record(&h, &old_id).await.expect("recorded").key_type;

        let (preview, b) = raise_own(
            &h,
            json!({ "did": did, "toLevel": 2, "previousKeys": "revoke",
                    "compromisedSince": "2026-01-01T00:00:00Z" }),
        )
        .await;
        let notes = &preview["ext"][own_raise::PREVIEW_EXT]["document"];
        assert!(notes.as_str().unwrap().contains("replaced"), "{preview}");
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");

        let doc = h.document(&did).await;
        let mut fresh = Vec::new();
        for id in role_ids(&doc, "messaging") {
            let r = record(&h, id).await.expect("a messaging key's record");
            if r.key_type == ml_kem_1024 {
                fresh.push((id.to_string(), r));
            }
        }
        assert_eq!(fresh.len(), 1, "one new ML-KEM-1024 key: {doc}");
        let (id, r) = &fresh[0];
        assert_eq!(r.status, KeyStatus::Active);
        assert_ne!(json!(r.public_key), old, "the old key is not reused");

        let shared = (**h.state.secrets_resolver.as_ref().unwrap()).clone();
        assert!(shared.get_secret(id).await.is_some(), "{id} is not held");
        assert!(
            record(&h, &old_id)
                .await
                .is_none_or(|r| r.status != KeyStatus::Active)
        );
        refused_everywhere(&h, &[format!("{did}#key-0"), old_id]).await;
    }

    /// A did:scid VTA is raised as a did:webvh one is: its log's raise is
    /// recognised as its own, it switches in process under its did:scid's
    /// ids, and the level-1 keys are refused under every form.
    #[tokio::test]
    async fn a_did_scid_vta_is_raised_in_place() {
        let h = H::new().await;
        let (did, scid) = own_level_one_as(&h, true, None, true).await;
        assert_eq!(reply_signer(&h).await, format!("{scid}#key-0"));
        let (_, b) = raise_own(
            &h,
            json!({ "did": scid, "toLevel": 2, "previousKeys": "retire" }),
        )
        .await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        assert!(!own::own_raise_in_flight(&scid));
        let doc = h.document(&did).await;
        let fragment = auth_id(&did, &doc)
            .rsplit_once('#')
            .map(|(_, f)| f.to_string())
            .unwrap();
        assert_eq!(reply_signer(&h).await, format!("{scid}#{fragment}"));
        let mut old = Vec::new();
        for f in ["#key-0", "#key-1"] {
            old.push(format!("{did}{f}"));
            old.push(format!("{scid}{f}"));
        }
        refused_everywhere(&h, &old).await;
        assert!(
            crate::webvh_store::own_raised(&h.state.webvh_ks, &did)
                .await
                .unwrap()
        );
    }

    /// #3342 review, S1: a transient failure to read the document of a
    /// healthy raised VTA changes nothing — the periodic pass compares ids
    /// only after a successful read — so the VTA keeps signing and is ready.
    #[tokio::test]
    async fn a_transient_read_failure_keeps_a_raised_vta_serving() {
        use crate::operations::key_custody::test_hooks;
        let h = H::new().await;
        let did = own_level_one(&h, true, None).await;
        let (_, b) = raise_own(
            &h,
            json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
        )
        .await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        let signer = reply_signer(&h).await;
        assert!(signer.starts_with(&did) && !signer.ends_with("#key-0"));

        test_hooks::fail("own-document", &did);
        own_raise::pass(&h.state, "test").await;
        assert!(
            !test_hooks::should_fail("own-document", &did),
            "the pass read the document"
        );
        assert_eq!(reply_signer(&h).await, signer, "still signing");
        assert!(!crate::operations::own_key_switch::switch_owed(&did));
        assert!(!own::own_keys_refused(&did));
    }

    /// #3342 review, S1: the first switch after a raise fails (its document
    /// cannot be read). What it takes out is withdrawn, not retired, so the
    /// retry installs the ML-KEM-1024 key the raise carried under its new id
    /// — and retires for good the level-1 material the document drops.
    #[tokio::test]
    async fn a_failed_first_switch_after_a_raise_recovers_with_the_carried_key() {
        use crate::operations::key_custody::test_hooks;
        let h = H::new().await;
        store_pq_ka_template(&h).await;
        let did = own_level_one(&h, false, Some("pq-ka")).await;
        let shared = (**h.state.secrets_resolver.as_ref().unwrap()).clone();
        let old_signing = shared
            .get_secret(&format!("{did}#key-0"))
            .await
            .expect("the level-1 signing key is held");
        let old_ml_kem = shared
            .get_secret(&format!("{did}#key-2"))
            .await
            .expect("the ML-KEM-1024 key is held");

        raise_own_with(
            &h,
            json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
            || test_hooks::fail("own-document", &did),
        )
        .await;
        let doc = h.document(&did).await;
        assert!(
            !vta_key_roles::is_single_key_identity(&doc),
            "raised: {doc}"
        );
        assert!(crate::operations::own_key_switch::switch_owed(&did));
        assert!(!own::own_raise_in_flight(&did));
        // Out of use, not retired: the document lists its material.
        assert!(own::own_secret_retired(&old_ml_kem));
        assert!(!own::own_secret_retired_for_good(&old_ml_kem));
        assert!(own::own_material_withdrawn(&did));
        let carried = doc["verificationMethod"]
            .as_array()
            .unwrap()
            .iter()
            .find(|vm| vm["publicKeyMultibase"] == old_ml_kem.get_public_keymultibase().unwrap())
            .map(|vm| auth_id(&did, &json!({ "authentication": [vm["id"]] })))
            .expect("the ML-KEM-1024 key is carried");
        // #3342 re-review, L-J: the key store's door refuses withdrawn
        // material too, though its record under the new id is active.
        let in_force = || {
            crate::operations::key_custody::require_key_in_force(
                &h.state.keys_ks,
                &h.state.audit_sink,
                "t",
                &carried,
                "t",
            )
        };
        assert!(
            in_force().await.is_err(),
            "a key-store load of withdrawn own material is refused"
        );

        // The retry, as `retry_owed_switch` runs it.
        crate::operations::own_key_switch::switch_to_own_document(
            &did,
            &crate::server::own_key_stores(&h.state),
            &h.state,
            "test",
        )
        .await
        .expect("the retry switches");
        assert!(!crate::operations::own_key_switch::switch_owed(&did));
        assert_eq!(reply_signer(&h).await, auth_id(&did, &doc));
        in_force()
            .await
            .expect("the switch re-admits the carried key at the key store");
        let held = shared
            .get_secret(&carried)
            .await
            .expect("the carried key is held under its new id");
        assert!(!own::own_secret_retired(&held), "the carried key is in use");
        // What the document drops is retired for good.
        assert!(own::own_secret_retired_for_good(&old_signing));
        assert!(!own::own_material_withdrawn(&did));
        refused_everywhere(&h, &[format!("{did}#key-0"), format!("{did}#key-2")]).await;
    }

    /// #3342 review, the `keys/add` follow-up: a raised own identity takes no
    /// key through `vta/dids/keys/add` but an ML-KEM-1024 one; the refusal
    /// names the raise and rotation instead, and nothing is added.
    #[tokio::test]
    async fn keys_add_on_the_own_identity_is_refused_but_ml_kem() {
        let h = H::new().await;
        let did = own_level_one(&h, true, None).await;
        let (_, b) = raise_own(
            &h,
            json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
        )
        .await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        let before = h.document(&did).await;
        let sa = Caller::super_admin();
        for (role, key_type) in [("operational", "ed25519"), ("messaging", "x25519")] {
            let b = body(
                &super::super::super::dids_keys_add::handle_keys_add(
                    &h.state,
                    &sa.auth,
                    doc_with(
                        &sa.auth.did,
                        ADD,
                        json!({ "did": did, "role": role, "keyType": key_type }),
                    ),
                )
                .await,
            );
            assert!(
                b.to_string().contains("vta/dids/upgrade/1.3"),
                "{role}: {b}"
            );
        }
        assert_eq!(h.document(&did).await, before, "nothing is added");
        let b = body(
            &super::super::super::dids_keys_add::handle_keys_add(
                &h.state,
                &sa.auth,
                doc_with(
                    &sa.auth.did,
                    ADD,
                    json!({ "did": did, "role": "messaging", "keyType": "mlkem1024" }),
                ),
            )
            .await,
        );
        assert!(!b.to_string().contains("vta/dids/upgrade/1.3"), "{b}");
    }

    /// #3342 review, L2: an own raise is not started while an own rotation is
    /// pending or a switch is owed.
    #[tokio::test]
    async fn an_own_raise_is_not_started_while_the_own_keys_settle() {
        let h = H::new().await;
        let did = own_level_one(&h, true, None).await;
        let payload = json!({ "did": did, "toLevel": 2, "previousKeys": "retire" });
        let sa = Caller::super_admin();
        crate::operations::did_webvh::set_own_rotation_pending(&did, true);
        let b = h.call(&sa, UPGRADE_1_3, payload.clone()).await;
        crate::operations::did_webvh::set_own_rotation_pending(&did, false);
        assert!(b.to_string().contains("still settling"), "{b}");
        crate::operations::own_key_switch::mark_owed(&did);
        let b = h.call(&sa, UPGRADE_1_3, payload.clone()).await;
        crate::operations::own_key_switch::clear_owed(&did);
        assert!(b.to_string().contains("still settling"), "{b}");
        let b = h.call(&sa, UPGRADE_1_3, payload).await;
        assert_eq!(
            b["payload"]["expects"][0]["hint"]["outcome"], "preview",
            "{b}"
        );
    }

    /// request against the document it serves.
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    mod hosted {
        use super::*;

        /// [`H::new`], with the stub host's own DID resolvable, and the VTA's
        /// own identity hosted there.
        async fn hosted() -> (
            H,
            std::sync::Arc<vta_test_support::StubWebvhHost>,
            String,
            String,
        ) {
            let (mut state, dir) = crate::test_support::build_signing_test_app_state().await;
            let host = std::sync::Arc::new(vta_test_support::StubWebvhHost::start().await);
            let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .unwrap();
            resolver
                .add_did_document(
                    vta_test_support::STUB_WEBVH_SERVER_DID,
                    serde_json::from_value(vta_test_support::StubWebvhHost::server_did_document(
                        host.base_url(),
                    ))
                    .unwrap(),
                )
                .await;
            state.did_resolver = Some(resolver);
            crate::contexts::create_context(&state.contexts_ks, CONTEXT, "VTC")
                .await
                .unwrap();
            let h = H { state, _dir: dir };
            let did = own_level_one(&h, true, None).await;
            crate::test_support::seed_webvh_server(
                &h.state.webvh_ks,
                "stub-host",
                vta_test_support::STUB_WEBVH_SERVER_DID,
            )
            .await;
            let mut record = crate::webvh_store::get_did(&h.state.webvh_ks, &did)
                .await
                .unwrap()
                .unwrap();
            record.server_id = "stub-host".into();
            record.mnemonic = "own-vta".into();
            crate::webvh_store::store_did(&h.state.webvh_ks, &record)
                .await
                .unwrap();
            let head = read_head(&h.state.webvh_ks, &did).await.unwrap().unwrap();
            host.serve_log_late(&record.mnemonic, &head.log);
            crate::webvh_store::set_published_version(&h.state.webvh_ks, &did, &head.version_id)
                .await
                .unwrap();
            (h, host, did, record.mnemonic)
        }

        /// What a resolver reads of `did`'s log URL: the log the stub host
        /// serves at that moment.
        fn resolve_from_host(
            did: &str,
            host: &std::sync::Arc<vta_test_support::StubWebvhHost>,
            slot: &str,
        ) {
            let host = host.clone();
            let slot = slot.to_string();
            own_raise::public_log_hook::set_with(did, move || Ok(host.served_log(&slot)));
        }

        async fn retire_marks(h: &H) -> usize {
            h.state
                .keys_ks
                .prefix_iter_raw(crate::operations::dids::role_keys::RETIRE_PENDING_PREFIX)
                .await
                .unwrap()
                .len()
        }

        /// R2.1: the raise is published first — signed by the level-1 key the
        /// served document lists — and the VTA switches only after; the host
        /// then serves the level-2 document and the VTA signs with its key.
        #[tokio::test]
        async fn the_own_raise_publishes_before_the_switch() {
            let (h, host, did, slot) = hosted().await;
            let (_, b) = raise_own(
                &h,
                json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
            )
            .await;
            assert_eq!(b["payload"]["outcome"], "applied", "{b}");
            let served = host.served_log(&slot).expect("served");
            let head = read_head(&h.state.webvh_ks, &did).await.unwrap().unwrap();
            assert_eq!(served.trim(), head.log.trim(), "the host serves the raise");
            assert_eq!(reply_signer(&h).await, auth_id(&did, &head.document));
            refused_everywhere(&h, &[format!("{did}#key-0"), format!("{did}#key-1")]).await;
        }

        /// The L-F lesson and a crash between publish and commit: the host
        /// takes the raise and its reply is lost. The raise stays in flight —
        /// every key refused, the retirement marks kept, nothing withdrawn —
        /// and a boot finds it in flight again; the supervisor, reading what
        /// a resolver reads (the host now refuses the level-1 key's proof),
        /// commits it and switches to level 2.
        #[tokio::test]
        async fn an_unconfirmed_own_raise_is_held_and_recovers_to_level_two() {
            let (h, host, did, slot) = hosted().await;
            host.lose_next_publish_replies(1);
            // The read-back after the lost reply: asked with the level-1 key,
            // which the served (raised) document no longer lists.
            let (_, b) = raise_own(
                &h,
                json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
            )
            .await;
            assert!(b.to_string().contains("did not confirm"), "{b}");
            assert!(own::own_raise_in_flight(&did));
            assert!(retire_marks(&h).await > 0, "the marks are kept");
            assert_eq!(
                reply_signer(&h).await,
                "",
                "nothing is signed while in flight"
            );
            refused_everywhere(&h, &[format!("{did}#key-0"), format!("{did}#key-1")]).await;

            // A restart: the in-process state is gone, the store says.
            own::end_own_raise(&did);
            own_raise::held_at_boot(&h.state.dids_plans_ks, &h.state.webvh_ks, &did).await;
            assert!(own::own_raise_in_flight(&did), "a boot holds it in flight");
            own_raise::refuse_boot_if_unreadable(&did, Some(&h.state.webvh_ks), None)
                .await
                .expect("the stored level-1 document reads");

            resolve_from_host(&did, &host, &slot);
            own_raise::pass(&h.state, "test").await;
            assert!(!own::own_raise_in_flight(&did));
            let head = read_head(&h.state.webvh_ks, &did).await.unwrap().unwrap();
            assert!(!vta_key_roles::is_single_key_identity(&head.document));
            assert_eq!(reply_signer(&h).await, auth_id(&did, &head.document));
            assert_eq!(retire_marks(&h).await, 0, "released by the commit");
            for f in ["#key-0", "#key-1", "#sealed-transfer-0"] {
                let id = format!("{did}{f}");
                assert!(
                    record(&h, &id)
                        .await
                        .is_none_or(|r| r.status != KeyStatus::Active),
                    "{id} is in force"
                );
            }
            refused_everywhere(&h, &[format!("{did}#key-0"), format!("{did}#key-1")]).await;
        }

        /// A publish the host refused while it serves the base: the raise
        /// stays held and in flight (its marks kept), and the supervisor
        /// publishes the same entry again once the host takes it.
        #[tokio::test]
        async fn a_refused_own_publish_is_published_again() {
            let (h, host, did, slot) = hosted().await;
            host.fail_next_publishes(1);
            let (_, b) = raise_own(
                &h,
                json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
            )
            .await;
            assert!(b.to_string().contains("did not confirm"), "{b}");
            assert!(own::own_raise_in_flight(&did));
            assert!(retire_marks(&h).await > 0);
            resolve_from_host(&did, &host, &slot);
            own_raise::pass(&h.state, "test").await;
            assert!(!own::own_raise_in_flight(&did));
            let head = read_head(&h.state.webvh_ks, &did).await.unwrap().unwrap();
            assert_eq!(host.served_log(&slot).unwrap().trim(), head.log.trim());
            assert_eq!(reply_signer(&h).await, auth_id(&did, &head.document));
        }

        /// #3342 review, S2: a raise the host will not take is withdrawn by
        /// `vta key-roles plans discard` only on a recorded read of the host
        /// serving exactly the pre-raise log; then the level-1 keys are in
        /// force again (after a boot, once a read shows the base). If the
        /// raise lands after all, it is adopted through the switch, which
        /// retires the level-1 keys.
        #[tokio::test]
        async fn a_withdrawn_own_raise_lifts_its_marks_on_evidence_and_is_adopted_if_it_lands() {
            use crate::operations::did_webvh::key_role_reconcile::{
                DISCARD_QUIESCENCE_SECS, DiscardRefusal, DiscardStores, Discarded, discard,
            };
            use crate::operations::dids::plans::PlanStore;
            let (h, host, did, slot) = hosted().await;
            let base = read_head(&h.state.webvh_ks, &did).await.unwrap().unwrap();
            host.fail_next_publishes(1000);
            let (preview, b) = raise_own(
                &h,
                json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
            )
            .await;
            assert!(b.to_string().contains("did not confirm"), "{b}");
            let preview_id = preview["preview"]["previewId"]
                .as_str()
                .unwrap()
                .to_string();
            let stores = DiscardStores {
                plans_ks: &h.state.dids_plans_ks,
                webvh_ks: &h.state.webvh_ks,
                keys_ks: &h.state.keys_ks,
                audit: &h.state.audit_sink,
            };
            let later = affinidi_time::unix_seconds(crate::clock::now()) + 100_000;

            // No read of the host yet: refused, the marks kept.
            let refused = discard(&stores, &preview_id, "test", "test", later, false).await;
            assert!(refused.is_err(), "{refused:?}");
            assert!(retire_marks(&h).await > 0);

            // A pass reads the host serving the base and records it.
            resolve_from_host(&did, &host, &slot);
            own_raise::pass(&h.state, "test").await;
            assert!(own::own_raise_in_flight(&did));
            let plans = PlanStore::new(&h.state.dids_plans_ks);
            let mut obs = plans.observation(&preview_id).await.unwrap();
            assert_eq!(
                obs.host_version_id.as_deref(),
                Some(base.version_id.as_str())
            );
            // The read long after the last attempt (the quiescence, compressed).
            obs.last_publish_at = obs.host_read_at.map(|t| t - DISCARD_QUIESCENCE_SECS - 1);
            plans.observe(&preview_id, &obs).await.unwrap();

            // A read of anything else is not the evidence.
            let mut other = obs.clone();
            other.host_version_id = Some("2-elsewhere".into());
            plans.observe(&preview_id, &other).await.unwrap();
            assert!(matches!(
                discard(&stores, &preview_id, "test", "test", later, false).await,
                Err(
                    crate::operations::did_webvh::key_role_reconcile::DiscardError::Refused(
                        DiscardRefusal::OwnRaiseServed(_)
                    )
                )
            ));
            assert!(retire_marks(&h).await > 0, "the marks are kept");
            plans.observe(&preview_id, &obs).await.unwrap();

            let out = discard(&stores, &preview_id, "test", "test", later, false)
                .await
                .expect("withdrawn on the evidence");
            assert!(matches!(out, Discarded::OwnRaiseWithdrawn(_)), "{out:?}");
            assert_eq!(retire_marks(&h).await, 0, "the level-1 marks are lifted");

            // A boot holds the keys refused until a read shows the base.
            own::end_own_raise(&did);
            own_raise::held_at_boot(&h.state.dids_plans_ks, &h.state.webvh_ks, &did).await;
            assert!(own::own_raise_in_flight(&did));
            own_raise::pass(&h.state, "test").await;
            assert!(!own::own_raise_in_flight(&did));
            assert_eq!(reply_signer(&h).await, format!("{did}#key-0"));

            // The raise lands after all: adopted, and switched in.
            let quarantined = plans.get_quarantined(&preview_id).await.unwrap().unwrap();
            let entry: crate::operations::did_webvh::key_role_append::PreparedEntry =
                serde_json::from_value(quarantined.prepared.unwrap()).unwrap();
            let mut full = base.log.clone();
            if !full.ends_with('\n') {
                full.push('\n');
            }
            full.push_str(&entry.log_entry);
            full.push('\n');
            host.serve_log_late(&slot, &full);
            own_raise::pass(&h.state, "test").await;
            assert!(!own::own_raise_in_flight(&did));
            let head = read_head(&h.state.webvh_ks, &did).await.unwrap().unwrap();
            assert_eq!(head.version_id, entry.version_id);
            assert_eq!(reply_signer(&h).await, auth_id(&did, &head.document));
            for f in ["#key-0", "#key-1", "#sealed-transfer-0"] {
                let id = format!("{did}{f}");
                assert!(
                    record(&h, &id)
                        .await
                        .is_none_or(|r| r.status != KeyStatus::Active),
                    "{id} is in force"
                );
            }
            refused_everywhere(&h, &[format!("{did}#key-0"), format!("{did}#key-1")]).await;
        }
    }

    /// HARD REQUIREMENT (ii): once the identity is raised, a document that
    /// cannot be read refuses the boot — never the level-1 convention — and
    /// the running VTA's self-key read serves no key.
    #[tokio::test]
    async fn a_raised_vta_with_an_unreadable_document_refuses_to_start() {
        let h = H::new().await;
        let did = own_level_one(&h, true, None).await;
        let (_, b) = raise_own(
            &h,
            json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
        )
        .await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        own_raise::refuse_boot_if_unreadable(&did, Some(&h.state.webvh_ks), None)
            .await
            .expect("the raised document reads");

        // The log lost: no fallback to `#key-0`.
        h.state.webvh_ks.remove(format!("log:{did}")).await.unwrap();
        let refused = own_raise::refuse_boot_if_unreadable(&did, Some(&h.state.webvh_ks), None)
            .await
            .expect_err("a raised VTA does not start on an unreadable document");
        assert!(refused.to_string().contains("level 2"), "{refused}");
        let keys = crate::self_keys::self_keys(&did, Some(&h.state.webvh_ks), None).await;
        assert!(
            !keys.authentication.vm_id.ends_with("#key-0"),
            "fell back to the convention: {}",
            keys.authentication.vm_id
        );
    }
}

#[path = "dids_recover_keys_tests.rs"]
mod recover_keys;
