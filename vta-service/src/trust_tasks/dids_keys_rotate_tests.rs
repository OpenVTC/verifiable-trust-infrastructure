//! `vta/dids/keys/rotate/1.1` and `1.2` end to end through the handler, over
//! identities `vta/dids/create/1.3` created or `vta/dids/upgrade` raised
//! (key-roles plan, step 9; CONVENTIONS §5.3, §6, §7, §10, §12, §14).

use affinidi_data_integrity::crypto_suites::CryptoSuite;
use affinidi_data_integrity::{DataIntegrityProof, prepare_sign_input};
use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
use ed25519_dalek::{Signer, SigningKey};
use multibase::Base;
use serde_json::{Value, json};
use trust_tasks_rs::Proof;
use vta_key_roles::key_use::KeyUse;
use vta_key_roles::rotate::ScheduleSide;

use super::*;
use crate::acl::Role;
use crate::operations::did_webvh::key_role_append::{
    self as append, ApplyArgs, ApplyOutcome, ChangePurpose, EntryAuthority, EntryChange, read_head,
};
use crate::operations::dids::plans::PlanStore;
use crate::operations::dids::role_keys::{ROTATION_RECORD_PREFIX, SCHEDULE_PREFIX, schedule};
use crate::operations::key_custody::require_key_use;

const CREATE: &str = "https://trusttasks.org/spec/vta/dids/create/1.3";
const ROTATE: &str = "https://trusttasks.org/spec/vta/dids/keys/rotate/1.2";
const ROTATE_1_1: &str = "https://trusttasks.org/spec/vta/dids/keys/rotate/1.1";
const ADD: &str = "https://trusttasks.org/spec/vta/dids/keys/add/1.3";
const UPGRADE: &str = "https://trusttasks.org/spec/vta/dids/upgrade/1.2";
const CONTEXT: &str = "vtc-example";
const APPROVE_RESPONSE: &str = "https://trusttasks.org/spec/auth/step-up/approve-response/0.7";
const DAY: i64 = 86_400;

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
        let sk = SigningKey::from_bytes(&[0x72; 32]);
        let did = did_key(&sk).0;
        Self {
            auth: auth_as(&did, Role::Admin, &[]),
            sk,
        }
    }

    /// A second super-admin: the revocation for compromise is not the
    /// rotation's caller, so its plan supersedes nothing of theirs.
    fn other_super_admin() -> Self {
        let sk = SigningKey::from_bytes(&[0x74; 32]);
        let did = did_key(&sk).0;
        Self {
            auth: auth_as(&did, Role::Admin, &[]),
            sk,
        }
    }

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

    /// A single-key (level-1) did:webvh this VTA minted, with pre-rotation.
    async fn level_one(&self) -> String {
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
                url: Some("https://legacy.example/".into()),
                path_mode: Default::default(),
                domain: None,
                label: Some("legacy".into()),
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
        .expect("a level-1 identity")
        .did
    }

    async fn call(&self, caller: &Caller, type_uri: &str, payload: Value) -> Value {
        body(
            &handle_keys_rotate(
                &self.state,
                &caller.auth,
                doc_with(&caller.auth.did, type_uri, payload),
            )
            .await,
        )
    }

    /// Preview (held), approve and apply `payload` through `handler`; the
    /// held preview and the applied response.
    async fn through<F, Fut>(&self, caller: &Caller, payload: Value, handler: F) -> (Value, Value)
    where
        F: Fn(Value) -> Fut,
        Fut: std::future::Future<Output = Value>,
    {
        let b = handler(payload.clone()).await;
        let preview = b["payload"]["expects"][0]["hint"].clone();
        assert_eq!(preview["outcome"], "preview", "{b}");
        let mut apply = payload;
        apply["previewId"] = preview["preview"]["previewId"].clone();
        let held = handler(apply.clone()).await;
        self.approve(caller, &held).await;
        let b = handler(apply).await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        (preview, b["payload"].clone())
    }

    async fn rotate(&self, caller: &Caller, type_uri: &str, payload: Value) -> (Value, Value) {
        self.through(caller, payload, |p| self.call(caller, type_uri, p))
            .await
    }

    async fn add(&self, caller: &Caller, payload: Value) -> Value {
        self.through(caller, payload, |p| async move {
            body(
                &super::super::dids_keys_add::handle_keys_add(
                    &self.state,
                    &caller.auth,
                    doc_with(&caller.auth.did, ADD, p),
                )
                .await,
            )
        })
        .await
        .1
    }

    async fn raise(&self, caller: &Caller, did: &str) -> Value {
        self.through(
            caller,
            json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
            |p| async move {
                body(
                    &super::super::dids_upgrade::handle_upgrade(
                        &self.state,
                        &caller.auth,
                        doc_with(&caller.auth.did, UPGRADE, p),
                    )
                    .await,
                )
            },
        )
        .await
        .1
    }

    async fn head(&self, did: &str) -> append::IdentityHead {
        read_head(&self.state.webvh_ks, did).await.unwrap().unwrap()
    }

    fn plans(&self) -> PlanStore<'_> {
        PlanStore::new(&self.state.dids_plans_ks)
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

    /// Whether `key_id` may be used for `requested` now.
    async fn may(&self, key_id: &str, requested: KeyUse<'_>) -> bool {
        require_key_use(
            &self.state.keys_ks,
            &self.state.audit_sink,
            "test",
            key_id,
            requested,
            "test",
        )
        .await
        .is_ok()
    }

    /// Move the rotation's clock: every schedule of `rotation_id` behaves as
    /// it will `secs` from now (the switch and the overlap's end brought
    /// that much nearer).
    async fn advance(&self, rotation_id: &str, secs: i64) {
        for (key, raw) in self
            .state
            .keys_ks
            .prefix_iter_raw(SCHEDULE_PREFIX)
            .await
            .unwrap()
        {
            let mut s: Value = serde_json::from_slice(&raw).unwrap();
            if s["rotationId"] != rotation_id {
                continue;
            }
            for t in ["switchAt", "overlapUntil", "cacheHorizonAt"] {
                s[t] = json!(s[t].as_i64().unwrap() - secs);
            }
            self.state
                .keys_ks
                .insert_raw(key, serde_json::to_vec(&s).unwrap())
                .await
                .unwrap();
        }
        // The rotation's record (step 10f) carries the same times.
        for (key, raw) in self
            .state
            .keys_ks
            .prefix_iter_raw(ROTATION_RECORD_PREFIX)
            .await
            .unwrap()
        {
            let mut r: Value = serde_json::from_slice(&raw).unwrap();
            if r["rotationId"] != rotation_id {
                continue;
            }
            for t in ["switchAt", "overlapUntil", "cacheHorizonAt"] {
                r[t] = json!(r[t].as_i64().unwrap() - secs);
            }
            self.state
                .keys_ks
                .insert_raw(key, serde_json::to_vec(&r).unwrap())
                .await
                .unwrap();
        }
    }

    /// The record of `did`'s rotation `rotation_id` (step 10f).
    async fn rotation_record(
        &self,
        did: &str,
        rotation_id: &str,
    ) -> Option<vta_key_roles::rotation_record::KeyRotationRecord> {
        crate::operations::dids::role_keys::rotation_records_for(&self.state.keys_ks, did)
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.rotation_id == rotation_id)
    }
}

fn ops(preview: &Value) -> Vec<&str> {
    preview["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["op"].as_str().unwrap())
        .collect()
}

fn role_ids(doc: &Value, role: &str) -> Vec<String> {
    doc["keyRoles"][role]
        .as_array()
        .map(|a| a.iter().map(|v| v.as_str().unwrap().to_string()).collect())
        .unwrap_or_default()
}

fn rfc3339_secs(v: &Value) -> i64 {
    affinidi_time::unix_seconds(affinidi_time::parse_rfc3339(v.as_str().unwrap()).unwrap())
}

/// VTI-KEY-124, CONVENTIONS §10.3: rotating `update` at level 2 moves the
/// authority to the committed routine successor in one change, with no
/// overlap, and commits a fresh one; the document does not change. The
/// preview names both movements (VTI-KEY-180) and the applied head is the
/// previewed document exactly.
#[tokio::test]
async fn vti_key_124_update_rotates_to_its_committed_successor_at_level_2() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, at) = h.create(&sa).await;
    let before = h.head(&did).await;
    let payload = json!({ "did": did, "role": "update", "expectedVersionId": at });
    let (preview, applied) = h.rotate(&sa, ROTATE, payload).await;
    let preview = &preview["preview"];
    assert_eq!(ops(preview), ["rotateUpdateKey", "commitUpdateKey"]);
    assert_eq!(preview["updateKeyRotates"], true);
    assert_eq!(preview["document"], before.document);

    let after = h.head(&did).await;
    assert!(after.version_id.starts_with("2-"), "{}", after.version_id);
    assert_eq!(applied["newVersionId"], after.version_id.as_str());
    // Preview equals apply: the document the approver saw is the one published.
    assert_eq!(after.document, preview["document"]);
    // The revealed key is the one the preview named, and the commitment moved.
    let revealed = preview["changes"][0]["publicKeyMultibase"]
        .as_str()
        .unwrap();
    assert_eq!(after.active_update_keys, [revealed.to_string()]);
    assert_eq!(
        after.next_key_hashes,
        [preview["changes"][1]["commitment"]
            .as_str()
            .unwrap()
            .to_string()]
    );
    assert_ne!(after.next_key_hashes, before.next_key_hashes);
    let rotation = &applied["rotation"];
    assert_eq!(rotation["role"], "update");
    assert_eq!(rotation["kind"], "planned");
    assert_eq!(rotation["state"], "completed");
    assert_eq!(rotation["successors"], json!([revealed]));

    // And again: the successor committed here was recorded.
    let (_, again) = h
        .rotate(&sa, ROTATE, json!({ "did": did, "role": "update" }))
        .await;
    assert!(again["newVersionId"].as_str().unwrap().starts_with("3-"));
    let audit = h.audit_text().await;
    assert!(audit.contains("did.keys.rotate"));
    assert!(audit.contains("did.keys.preview"));
}

/// VTI-KEY-120, VTI-KEY-122, CONVENTIONS §10.2: an `operational` rotation
/// publishes the successor beside the predecessor (phase 1, `staged`), fixes
/// the switch at the cache horizon (VTI-KEY-134: never earlier than 24 h
/// after publication), and the use gate holds both keys to it: the staged key
/// is used for nothing before the switch, and from the switch the
/// predecessor signs nothing again. Preview equals apply.
#[tokio::test]
async fn vti_key_122_an_operational_key_is_staged_then_switched_at_level_2() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let before = h.head(&did).await;
    let old = role_ids(&before.document, "operational");
    assert_eq!(old.len(), 1);
    let started = affinidi_time::unix_seconds(crate::clock::now());
    let (preview, applied) = h
        .rotate(
            &sa,
            ROTATE,
            json!({ "did": did, "role": "operational", "reason": "routine" }),
        )
        .await;
    let preview = &preview["preview"];
    assert_eq!(
        ops(preview),
        ["addKey", "rotateUpdateKey", "commitUpdateKey"]
    );
    let new = preview["changes"][0]["verificationMethod"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(preview["changes"][0]["keyType"], "ed25519", "VTI-KEY-184");

    let after = h.head(&did).await;
    assert_eq!(after.document, preview["document"], "preview equals apply");
    assert_eq!(
        role_ids(&after.document, "operational"),
        [old[0].clone(), new.clone()]
    );
    let rotation = &applied["rotation"];
    assert_eq!(rotation["state"], "staged", "{applied:#}");
    assert_eq!(rotation["predecessors"], json!([old[0]]));
    assert_eq!(rotation["successors"], json!([new]));
    assert_eq!(rotation["autoRetire"], true);
    let switch = rfc3339_secs(&rotation["activatesAt"]);
    assert!(switch >= started + DAY, "never before the cache horizon");
    assert!(rfc3339_secs(&rotation["overlapUntil"]) > switch);
    assert_eq!(applied["keys"][0]["state"], "staged");
    assert_eq!(applied["keys"][0]["activatesAt"], rotation["activatesAt"]);

    // Phase 2: the successor waits; the predecessor signs.
    let sign = KeyUse::GeneralSigning;
    assert!(!h.may(&new, sign).await, "staged: used for nothing");
    assert!(
        !h.may(&new, KeyUse::IdentityMessaging { did: &did }).await,
        "staged operational keys do not speak for the identity either"
    );
    assert!(h.may(&old[0], sign).await);
    let s = schedule(&h.state.keys_ks, &new).await.unwrap().unwrap();
    assert_eq!(s.side, ScheduleSide::Successor);
    assert_eq!(s.counterpart, old[0]);

    // The custody projection of keys/list states the phase (§11).
    let state_of = |listed: &Value, vm: &str| {
        listed["payload"]["roles"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|r| r["keys"].as_array().unwrap().iter())
            .find(|k| k["verificationMethod"] == vm)
            .map(|k| k["state"].clone())
            .unwrap_or(Value::Null)
    };
    let list = || async {
        body(
            &super::super::dids_keys::handle_keys_list(
                &h.state,
                &sa.auth,
                doc_with(
                    &sa.auth.did,
                    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_LIST_1_1,
                    json!({ "did": did, "roles": ["operational"] }),
                ),
            )
            .await,
        )
    };
    let listed = list().await;
    assert_eq!(state_of(&listed, &new), "staged", "{listed:#}");
    assert_eq!(state_of(&listed, &old[0]), "active");

    // Phase 3: from the switch, the successor signs and the predecessor never.
    let rotation_id = rotation["rotationId"].as_str().unwrap();
    h.advance(rotation_id, switch - started + 1).await;
    assert!(h.may(&new, sign).await);
    assert!(!h.may(&old[0], sign).await, "VTI-KEY-122: retiring");
    let listed = list().await;
    assert_eq!(state_of(&listed, &new), "active");
    assert_eq!(state_of(&listed, &old[0]), "retiring", "{listed:#}");
    assert!(
        h.audit_text()
            .await
            .contains("retiring in a planned rotation")
    );
}

/// CONVENTIONS §6.4: while a rotation of the role is staged or overlapping, a
/// second is `rotationInProgress`; once the overlap has ended the role
/// rotates again, from the key in use (the retiring one is no predecessor).
#[tokio::test]
async fn a_role_with_a_rotation_staged_or_overlapping_is_rotation_in_progress() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let (_, applied) = h
        .rotate(&sa, ROTATE, json!({ "did": did, "role": "messaging" }))
        .await;
    let rotation_id = applied["rotation"]["rotationId"].as_str().unwrap();
    let new = applied["rotation"]["successors"][0].as_str().unwrap();
    let dry = json!({ "did": did, "role": "messaging", "dryRun": true });
    let b = h.call(&sa, ROTATE, dry.clone()).await;
    assert_eq!(code(&b), "vta/dids:rotationInProgress", "staged: {b}");
    // VTI-KEY-122: a staged messaging key is not loaded into the identity's
    // messaging session, which would also encrypt and authcrypt with it.
    assert!(
        !h.may(new, KeyUse::IdentityMessaging { did: &did }).await,
        "staged messaging key is not used"
    );
    h.advance(rotation_id, 1_000 * DAY).await;
    let b = h.call(&sa, ROTATE, dry).await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
    // Another role is not held by it.
    let b = h
        .call(
            &sa,
            ROTATE,
            json!({ "did": did, "role": "operational", "dryRun": true }),
        )
        .await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
}

/// VTI-KEY-184, CONVENTIONS §7: an `attestation` or `update` rotation is a
/// super-admin's; a context administrator rotates `operational` and
/// `messaging`. A successor keeps its predecessor's algorithm unless the
/// request names another, and a named one the role cannot take is refused.
#[tokio::test]
async fn vti_key_184_attestation_is_a_super_admins_and_keeps_the_algorithm() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let ca = Caller::context_admin();
    let (did, _) = h.create(&sa).await;
    for role in ["attestation", "update"] {
        let b = h
            .call(
                &ca,
                ROTATE,
                json!({ "did": did, "role": role, "dryRun": true }),
            )
            .await;
        assert_eq!(code(&b), "permissionDenied", "{role}: {b}");
    }
    let b = h
        .call(
            &ca,
            ROTATE,
            json!({ "did": did, "role": "operational", "dryRun": true }),
        )
        .await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
    let b = h
        .call(
            &sa,
            ROTATE,
            json!({ "did": did, "role": "attestation", "dryRun": true }),
        )
        .await;
    assert_eq!(b["payload"]["preview"]["changes"][0]["keyType"], "ed25519");
    let b = h
        .call(
            &sa,
            ROTATE,
            json!({ "did": did, "role": "attestation", "keyType": "mldsa44", "dryRun": true }),
        )
        .await;
    assert_eq!(b["payload"]["preview"]["changes"][0]["keyType"], "mldsa44");
    let b = h
        .call(
            &sa,
            ROTATE,
            json!({ "did": did, "role": "attestation", "keyType": "x25519", "dryRun": true }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:unsupportedKeyType", "{b}");
    // 1.1 cannot name ML-DSA-87.
    let b = h
        .call(
            &sa,
            ROTATE_1_1,
            json!({ "did": did, "role": "attestation", "keyType": "mldsa87", "dryRun": true }),
        )
        .await;
    assert!(
        matches!(
            code(&b).as_str(),
            "vta/dids:unsupportedKeyType" | "malformedRequest"
        ),
        "{b}"
    );
    let b = h
        .call(
            &sa,
            ROTATE,
            json!({
                "did": did,
                "role": "operational",
                "replace": [format!("{did}#zNotAKey")],
                "dryRun": true,
            }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:keyNotFound", "{b}");
}

/// CONVENTIONS §3.1, §3.5: a level-1 identity is not rotated by
/// `vta/dids/keys/rotate` (`notKeyRoleIdentity`: its own method's tasks
/// rotate it); once raised to level 2 it is, its update authority and its
/// roles alike.
#[tokio::test]
async fn a_level_1_identity_rotates_once_raised_to_level_2() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one().await;
    let b = h
        .call(
            &sa,
            ROTATE,
            json!({ "did": did, "role": "update", "dryRun": true }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:notKeyRoleIdentity", "{b}");

    h.raise(&sa, &did).await;
    let (_, applied) = h
        .rotate(&sa, ROTATE, json!({ "did": did, "role": "update" }))
        .await;
    assert_eq!(applied["rotation"]["state"], "completed");
    let (_, applied) = h
        .rotate(
            &sa,
            ROTATE_1_1,
            json!({ "did": did, "role": "operational" }),
        )
        .await;
    assert_eq!(applied["rotation"]["state"], "staged");
}

/// CONVENTIONS §6.1 item 2: a preview the identity has moved past is
/// `previewStale` and publishes nothing; an `expectedVersionId` it has moved
/// past is `versionConflict`.
#[tokio::test]
async fn a_stale_preview_is_preview_stale_and_publishes_nothing() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, at) = h.create(&sa).await;
    let payload = json!({ "did": did, "role": "operational" });
    let b = h.call(&sa, ROTATE, payload.clone()).await;
    let mut apply = payload;
    apply["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let held = h.call(&sa, ROTATE, apply.clone()).await;
    h.approve(&sa, &held).await;
    // The identity moves on.
    h.add(
        &sa,
        json!({ "did": did, "role": "attestation", "keyType": "mldsa44" }),
    )
    .await;
    let moved = h.head(&did).await.version_id;
    let b = h.call(&sa, ROTATE, apply).await;
    assert_eq!(code(&b), "vta/dids:previewStale", "{b}");
    assert_eq!(h.head(&did).await.version_id, moved, "nothing published");
    let b = h
        .call(
            &sa,
            ROTATE,
            json!({ "did": did, "role": "update", "expectedVersionId": at, "dryRun": true }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:versionConflict", "{b}");
}

/// CONVENTIONS §10.2: `activatesAt` inside the cache horizon, or an
/// `overlapUntil` not after the switch, is `overlapTooShort`; the update-only
/// and other-roles-only members are `notApplicableToRole` on the wrong role.
#[tokio::test]
async fn schedules_and_members_out_of_place_are_refused() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let soon = crate::clock::rfc3339_secs(crate::clock::now() + std::time::Duration::from_hours(1));
    let later = crate::clock::rfc3339_secs(crate::clock::now() + crate::clock::days(3));
    for payload in [
        json!({ "did": did, "role": "operational", "activatesAt": soon, "dryRun": true }),
        json!({
            "did": did, "role": "operational", "activatesAt": later,
            "overlapUntil": later, "dryRun": true,
        }),
    ] {
        let b = h.call(&sa, ROTATE, payload).await;
        assert_eq!(code(&b), "vta/dids/keys/rotate:overlapTooShort", "{b}");
    }
    for payload in [
        json!({ "did": did, "role": "update", "keyType": "ed25519", "dryRun": true }),
        json!({ "did": did, "role": "update", "autoRetire": false, "dryRun": true }),
        json!({ "did": did, "role": "authenticator", "dryRun": true }),
    ] {
        let b = h.call(&sa, ROTATE, payload).await;
        assert_eq!(code(&b), "vta/dids:notApplicableToRole", "{b}");
    }
}

/// Rotate 1.3 (CONVENTIONS 0.4 §14 item 6): `vta/dids/keys/retire/1.3` names
/// an `mlkem1024` key, so `autoRetire: false` — keep the predecessor until a
/// retire request names it — is accepted on a rotation that would mint or
/// replace one, as on any other.
#[tokio::test]
async fn auto_retire_false_is_accepted_on_an_ml_kem_1024_rotation() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let rotate_1_3 = vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_3;
    for payload in [
        json!({
            "did": did, "role": "messaging", "keyType": "mlkem1024",
            "autoRetire": false, "dryRun": true,
        }),
        json!({ "did": did, "role": "messaging", "keyType": "mlkem1024", "dryRun": true }),
        json!({ "did": did, "role": "messaging", "autoRetire": false, "dryRun": true }),
    ] {
        let b = h.call(&sa, rotate_1_3, payload).await;
        assert_eq!(b["payload"]["outcome"], "preview", "{b}");
    }
}

fn recovery_commitment() -> Value {
    let (_, mb) = did_key(&SigningKey::from_bytes(&[0x51; 32]));
    json!({ "keyType": "ed25519", "publicKeyMultibase": mb, "proofOfPossession": "zSig" })
}

/// VTI-KEY-181, CONVENTIONS §5.3: replacing the recovery commitment is a
/// level-3 change. Below level 3 it is `assuranceLevelMismatch` — by the
/// current recovery key (`useRecoveryKey: true`) or by the lost-key quorum
/// alike — and never accepted on one approval. The members that only go with
/// it are `malformedRequest` without it, and it is `notApplicableToRole` for
/// any role but `update`.
#[tokio::test]
async fn vti_key_181_a_recovery_commitment_below_level_3_is_refused() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let rc = recovery_commitment();
    for payload in [
        // Authorized by the current recovery key (step 6).
        json!({ "did": did, "role": "update", "recoveryCommitment": rc, "useRecoveryKey": true }),
        // The recovery key lost: the quorum path (step 12).
        json!({ "did": did, "role": "update", "recoveryCommitment": rc }),
        json!({
            "did": did, "role": "update",
            "thresholdRecoveryCommitment": {
                "threshold": 2,
                "members": [],
                "groupKey": rc,
            },
        }),
    ] {
        let b = h.call(&sa, ROTATE, payload.clone()).await;
        let c = code(&b);
        // A threshold commitment this fixture cannot fill in is refused by its
        // schema first; either way it is never accepted.
        assert!(
            c == "vta/dids:assuranceLevelMismatch"
                || (payload.get("thresholdRecoveryCommitment").is_some()
                    && c == "malformedRequest"),
            "{payload}: {b}"
        );
    }
    for payload in [
        json!({ "did": did, "role": "update", "useRecoveryKey": true }),
        json!({ "did": did, "role": "update", "recoveryProof": {} }),
        json!({
            "did": did, "role": "update", "recoveryCommitment": rc,
            "recoveryProof": {}, "useRecoveryKey": false,
        }),
    ] {
        let b = h.call(&sa, ROTATE, payload.clone()).await;
        assert_eq!(code(&b), "malformedRequest", "{payload}: {b}");
    }
    let b = h
        .call(
            &sa,
            ROTATE,
            json!({ "did": did, "role": "operational", "recoveryCommitment": rc }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:notApplicableToRole", "{b}");
    assert!(
        h.audit_text()
            .await
            .contains("code=vta/dids:assuranceLevelMismatch")
    );
}

/// Rewrite `did`'s head as a level-3 declaration through the log append
/// itself, so the chain verifies. No task reaches level 3 on this VTA, which
/// has no role-key KEK; this is the only way to hold one in a test.
async fn declare_level_3(h: &H, sa: &Caller, did: &str) {
    let b = body(
        &super::super::dids_keys_add::handle_keys_add(
            &h.state,
            &sa.auth,
            doc_with(
                &sa.auth.did,
                ADD,
                json!({ "did": did, "role": "messaging", "keyType": "x25519" }),
            ),
        )
        .await,
    );
    let preview_id = b["payload"]["expects"][0]["hint"]["preview"]["previewId"]
        .as_str()
        .unwrap()
        .to_string();
    let plans = h.plans();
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
    let mut document = h.head(did).await.document;
    document["keyAssurance"]["level"] = json!(3);
    let config = h.state.config.read().await;
    let resolver = h.state.did_resolver.as_ref().unwrap();
    let deps = append::AppendDeps::from_app_state(&h.state, &config, resolver);
    append::apply(
        &deps,
        &sa.auth,
        claimed,
        &EntryChange {
            document: Some(document),
        },
        EntryAuthority::RoleKey,
        "test",
    )
    .await
    .unwrap();
}

/// VTI-KEY-181, CONVENTIONS §5.3, §6.5: at level 3 this VTA, with no role-key
/// KEK, cannot mint a routine successor for that level's custody, so every
/// rotation is `unsupportedKeyType` — the routine one, the replacement
/// authorized by the current recovery key (`useRecoveryKey`, which would
/// answer `awaitingRecoveryProof`: step 6), and the lost-key quorum (step
/// 12). None is accepted on one approval, and nothing is minted.
#[tokio::test]
async fn level_3_rotations_and_the_recovery_and_quorum_paths_are_refused() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    declare_level_3(&h, &sa, &did).await;
    let rc = recovery_commitment();
    for payload in [
        json!({ "did": did, "role": "update" }),
        json!({ "did": did, "role": "operational" }),
        json!({ "did": did, "role": "update", "recoveryCommitment": rc, "useRecoveryKey": true }),
        json!({ "did": did, "role": "update", "recoveryCommitment": rc }),
    ] {
        let b = h.call(&sa, ROTATE, payload.clone()).await;
        assert_eq!(code(&b), "vta/dids:unsupportedKeyType", "{payload}: {b}");
        assert_ne!(b["payload"]["outcome"], "awaitingRecoveryProof");
    }
    assert!(
        h.plans()
            .in_flight_for(&vta_key_roles::plan::PlanSubject::Identity { did: did.clone() })
            .await
            .unwrap()
            .is_empty()
    );
}

/// A revocation for compromise as step 10's `keys/revoke` will make it:
/// previewed past every plan in flight and applied past them
/// ([`ChangePurpose::CompromiseRevocation`]). Its entry adds a service, so
/// it is distinguishable; what matters here is that it is not blocked.
async fn compromise_change(h: &H, did: &str) -> append::Appended {
    use vta_key_roles::plan::{PlanDraft, PlanSubject, new_preview_id};
    use vta_sdk::key_assurance::KeyAssuranceLevel;
    use vta_sdk::specs::vta::dids::create::v1_5::IdentityKeyRole;
    let sa = Caller::other_super_admin();
    let config = h.state.config.read().await.clone();
    let deps = append::AppendDeps::from_app_state(
        &h.state,
        &config,
        h.state.did_resolver.as_ref().unwrap(),
    );
    let head = h.head(did).await;
    let successor =
        append::mint_successor(&deps, &sa.auth, CONTEXT, KeyAssuranceLevel::RoleSeparated)
            .await
            .unwrap();
    let mut document = head.document.clone();
    document["service"] = json!([{
        "id": format!("{did}#compromise"),
        "type": "LinkedDomains",
        "serviceEndpoint": "https://vtc.example/compromise",
    }]);
    let digest = "compromise".to_string();
    let plan = h
        .plans()
        .preview_with_id_for(
            PlanDraft {
                type_uri: ROTATE.to_string(),
                subject: PlanSubject::Identity {
                    did: did.to_string(),
                },
                caller: sa.auth.did.clone(),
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
            true,
        )
        .await
        .unwrap();
    match append::claim_and_append_for(
        &deps,
        &sa.auth,
        ApplyArgs {
            type_uri: ROTATE,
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
    .await
    .expect("a revocation for compromise is not blocked")
    {
        ApplyOutcome::Applied { appended, .. } => appended,
        other => panic!("not applied: {other:?}"),
    }
}

/// VTI-KEY-182, CONVENTIONS §6.4: a routine rotation never blocks a
/// revocation for compromise — not while it awaits its approval, not while it
/// is being applied (it is set aside, quarantined with its keys), and not
/// while it is staged or overlapping. The rotation that was pending is then
/// stale, and publishes nothing.
#[tokio::test]
async fn vti_key_182_a_pending_rotation_never_blocks_a_compromise_revocation() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, at) = h.create(&sa).await;

    // Awaiting its approval.
    let payload = json!({ "did": did, "role": "attestation" });
    let b = h.call(&sa, ROTATE, payload.clone()).await;
    let mut apply = payload;
    apply["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let appended = compromise_change(&h, &did).await;
    assert_eq!(appended.entry.base_version_id, at);
    let held = h.call(&sa, ROTATE, apply).await;
    assert_eq!(code(&held), "vta/dids:previewStale", "{held}");

    // Being applied: claimed, holding the identity against every routine
    // change, but not against this.
    let payload = json!({ "did": did, "role": "update" });
    let b = h.call(&sa, ROTATE, payload.clone()).await;
    let mut apply = payload;
    let preview_id = b["payload"]["expects"][0]["hint"]["preview"]["previewId"]
        .as_str()
        .unwrap()
        .to_string();
    apply["previewId"] = json!(preview_id);
    let held = h.call(&sa, ROTATE, apply.clone()).await;
    h.approve(&sa, &held).await;
    let digest = vta_key_roles::plan::request_digest(ROTATE, &apply).unwrap();
    let base = h.head(&did).await.version_id;
    h.plans()
        .claim(
            &preview_id,
            &vta_key_roles::plan::ApplyRequest {
                type_uri: ROTATE,
                caller: &sa.auth.did,
                request_digest: &digest,
                current_version_id: Some(&base),
            },
            affinidi_time::unix_seconds(crate::clock::now()),
        )
        .await
        .unwrap();
    let b = h
        .call(
            &sa,
            ROTATE,
            json!({ "did": did, "role": "operational", "dryRun": true }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:rotationInProgress", "routine: {b}");
    let appended = compromise_change(&h, &did).await;
    assert_eq!(appended.entry.base_version_id, base);
    assert!(h.plans().get(&preview_id).await.unwrap().is_none());
    assert_eq!(h.plans().quarantined().await.unwrap().len(), 1, "set aside");

    // Staged and overlapping: a published rotation holds no plan.
    let (_, applied) = h
        .rotate(&sa, ROTATE, json!({ "did": did, "role": "operational" }))
        .await;
    assert_eq!(applied["rotation"]["state"], "staged");
    let before = h.head(&did).await.version_id;
    let appended = compromise_change(&h, &did).await;
    assert_eq!(appended.entry.base_version_id, before);
}

/// CONVENTIONS §5.5, §12: no key material in a rotation's responses, its
/// plan, the schedules it writes, or its audit detail — public keys,
/// commitments and identifiers only.
#[tokio::test]
async fn no_key_material_in_responses_plans_schedules_or_audit() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let payload = json!({ "did": did, "role": "operational", "label": "December" });
    let b = h.call(&sa, ROTATE, payload.clone()).await;
    let preview = b["payload"]["expects"][0]["hint"].clone();
    let preview_id = preview["preview"]["previewId"]
        .as_str()
        .unwrap()
        .to_string();
    let plan_row = h
        .state
        .dids_plans_ks
        .get_raw(format!("plan:{preview_id}"))
        .await
        .unwrap()
        .unwrap();
    let plan_text = String::from_utf8_lossy(&plan_row).into_owned();
    let (_, applied) = h.rotate(&sa, ROTATE, payload).await;
    let successor = applied["rotation"]["successors"][0].as_str().unwrap();
    // A staged key is derived for no one (VTI-KEY-122): past the switch, the
    // successor is the key in use and its private half can be read here.
    let switch = rfc3339_secs(&applied["rotation"]["activatesAt"]);
    h.advance(
        applied["rotation"]["rotationId"].as_str().unwrap(),
        switch - affinidi_time::unix_seconds(crate::clock::now()) + 1,
    )
    .await;

    // The successor's private half, in every encoding it could leak in.
    let record: vta_sdk::keys::KeyRecord = h
        .state
        .keys_ks
        .get(crate::keys::store_key(successor))
        .await
        .unwrap()
        .unwrap();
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
    let secret = key.ed25519_signing_key_bytes().unwrap();
    let encodings = [
        hex::encode(*secret),
        multibase::encode(Base::Base58Btc, *secret)[1..].to_string(),
        {
            use base64::Engine;
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(*secret)
        },
        {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(*secret)
        },
    ];
    let schedules: String = h
        .state
        .keys_ks
        .prefix_iter_raw(SCHEDULE_PREFIX)
        .await
        .unwrap()
        .iter()
        .map(|(_, raw)| String::from_utf8_lossy(raw).into_owned())
        .collect();
    let audit = h.audit_text().await;
    for (what, text) in [
        ("preview", preview.to_string()),
        ("applied", applied.to_string()),
        ("plan", plan_text),
        ("schedules", schedules),
        ("audit", audit),
    ] {
        for e in &encodings {
            assert!(!text.contains(e.as_str()), "{what} leaks the key");
        }
        assert!(!text.contains("privateKey"), "{what}");
    }
    // The label is custody data: never in the preview.
    assert!(!preview.to_string().contains("December"));
}

/// CONVENTIONS §10.2, §11; VTI-KEY-122: with `includeHistory`, the custody
/// projection of `keys/list` states a planned rotation as one change record
/// read from its schedules — `planned`, `staged` before the switch and
/// `overlapping` from it, with its version, times, keys and initiator — in
/// place of the phase-1 entry the history alone reads as an addition. The
/// public projection states only what the history does: no plan, no
/// deadline, no `staged` / `overlapping`, no initiator. Neither carries key
/// material.
#[tokio::test]
async fn vti_key_122_keys_list_history_states_a_planned_rotation_in_custody_only() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let (_, applied) = h
        .rotate(&sa, ROTATE, json!({ "did": did, "role": "operational" }))
        .await;
    let rotation = applied["rotation"].clone();
    let rotation_id = rotation["rotationId"].as_str().unwrap().to_string();
    let started = rotation["startedInVersionId"].as_str().unwrap().to_string();
    let list = |caller: &Caller| {
        let caller_did = caller.auth.did.clone();
        let auth = caller.auth.clone();
        let did = did.clone();
        let h = &h;
        async move {
            body(
                &super::super::dids_keys::handle_keys_list(
                    &h.state,
                    &auth,
                    doc_with(
                        &caller_did,
                        vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_LIST_1_1,
                        json!({ "did": did, "includeHistory": true }),
                    ),
                )
                .await,
            )["payload"]
                .clone()
        }
    };
    let find = |listed: &Value| {
        listed["rotations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["rotationId"] == rotation_id.as_str())
            .cloned()
    };
    let phase_one_addition = |listed: &Value| {
        listed["rotations"].as_array().unwrap().iter().any(|r| {
            r["role"] == "operational"
                && r["startedInVersionId"] == started.as_str()
                && r["kind"] == "addition"
        })
    };

    // Custody: one planned record, staged, as `keys/rotate` answered it.
    let custody = list(&sa).await;
    assert_eq!(custody["projection"], "custody");
    let record = find(&custody).unwrap_or_else(|| panic!("{custody:#}"));
    assert_eq!(record["kind"], "planned");
    assert_eq!(record["role"], "operational");
    assert_eq!(record["state"], "staged");
    for member in [
        "startedInVersionId",
        "cacheHorizonAt",
        "activatesAt",
        "overlapUntil",
        "autoRetire",
        "predecessors",
        "successors",
    ] {
        assert_eq!(record[member], rotation[member], "{member}");
    }
    assert_eq!(record["initiatedBy"], sa.auth.did.as_str());
    assert!(record.get("endedInVersionId").is_none());
    assert!(
        !phase_one_addition(&custody),
        "the rotation stands in place of its phase-1 entry: {custody:#}"
    );

    // Public: the history alone — the phase-1 entry is an addition, and
    // nothing says which key is not in use.
    let reader = Caller {
        sk: SigningKey::from_bytes(&[0x75; 32]),
        auth: auth_as("did:key:z6MkReader", Role::Reader, &[CONTEXT]),
    };
    let public = list(&reader).await;
    assert_eq!(public["projection"], "public");
    assert!(find(&public).is_none(), "{public:#}");
    assert!(phase_one_addition(&public), "{public:#}");
    let text = public["rotations"].to_string();
    for member in [
        "\"staged\"",
        "\"overlapping\"",
        "activatesAt",
        "cacheHorizonAt",
        "overlapUntil",
        "initiatedBy",
        "autoRetire",
    ] {
        assert!(!text.contains(member), "{member} in {text}");
    }

    // #3290 review L4: an administrator of another context reaches no such
    // identity (`notFound`, nothing listed); a caller who acts in the context
    // without the admin role gets the public projection, with no plan.
    let other_admin = Caller {
        sk: SigningKey::from_bytes(&[0x76; 32]),
        auth: auth_as("did:key:z6MkOtherAdmin", Role::Admin, &["other"]),
    };
    let refused = list(&other_admin).await;
    assert_eq!(refused["code"], "vta/dids:notFound", "{refused:#}");
    assert!(refused.get("rotations").is_none());
    let initiator = Caller {
        sk: SigningKey::from_bytes(&[0x77; 32]),
        auth: auth_as("did:key:z6MkInitiator", Role::Initiator, &[CONTEXT]),
    };
    let not_admin = list(&initiator).await;
    assert_eq!(not_admin["projection"], "public", "{not_admin:#}");
    assert!(find(&not_admin).is_none(), "{not_admin:#}");
    assert!(phase_one_addition(&not_admin));

    // From the switch the rotation is overlapping.
    let switch = rfc3339_secs(&rotation["activatesAt"]);
    h.advance(
        &rotation_id,
        switch - affinidi_time::unix_seconds(crate::clock::now()) + 1,
    )
    .await;
    let custody = list(&sa).await;
    assert_eq!(find(&custody).unwrap()["state"], "overlapping");

    // No key material: the successor's private half (derivable now it is in
    // use) in no encoding, in either projection.
    let successor = rotation["successors"][0].as_str().unwrap();
    let record: vta_sdk::keys::KeyRecord = h
        .state
        .keys_ks
        .get(crate::keys::store_key(successor))
        .await
        .unwrap()
        .unwrap();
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
    let secret = key.ed25519_signing_key_bytes().unwrap();
    let encodings = [
        hex::encode(*secret),
        multibase::encode(Base::Base58Btc, *secret)[1..].to_string(),
        {
            use base64::Engine;
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(*secret)
        },
        {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(*secret)
        },
    ];
    for (what, text) in [
        ("custody", custody.to_string()),
        ("public", list(&reader).await.to_string()),
    ] {
        for e in &encodings {
            assert!(!text.contains(e.as_str()), "{what} leaks the key");
        }
        assert!(!text.contains("privateKey"), "{what}");
    }

    // Step 10f: the custody record carries the exact `startedAt`, from the
    // rotation's record.
    let rec = h.rotation_record(&did, &rotation_id).await.unwrap();
    assert_eq!(
        Some(rfc3339_secs(&find(&custody).unwrap()["startedAt"])),
        rec.started_at
    );

    // #3290 review L4: a row naming another identity is not this one's, even
    // under one of its keys: with no record (a VTA from before step 10f) the
    // rotation is then read from the history alone.
    h.state
        .keys_ks
        .remove(crate::operations::dids::role_keys::rotation_record_key(
            &did,
            &rotation_id,
        ))
        .await
        .unwrap();
    for (key, raw) in h
        .state
        .keys_ks
        .prefix_iter_raw(SCHEDULE_PREFIX)
        .await
        .unwrap()
    {
        let mut s: Value = serde_json::from_slice(&raw).unwrap();
        if s["rotationId"] != rotation_id.as_str() {
            continue;
        }
        s["did"] = json!("did:webvh:QmOther:elsewhere.example");
        h.state
            .keys_ks
            .insert_raw(key, serde_json::to_vec(&s).unwrap())
            .await
            .unwrap();
    }
    let custody = list(&sa).await;
    assert!(find(&custody).is_none(), "{custody:#}");
    assert!(phase_one_addition(&custody), "{custody:#}");
}

/// VTI-KEY-122 for a collected identifier: its messaging session is keyed on
/// the rotation phase of its keys as well as its document, so a session
/// opened before the switch is stale at it and is rebuilt from the keys in use
/// then — the successor, never the retiring key.
#[tokio::test]
async fn vti_key_122_a_collection_session_is_rebuilt_at_the_switch() {
    use crate::operations::collection::{Candidate, collection_secrets};
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let old = role_ids(&h.head(&did).await.document, "operational");
    let (_, applied) = h
        .rotate(&sa, ROTATE, json!({ "did": did, "role": "operational" }))
        .await;
    let rotation = &applied["rotation"];
    let new = rotation["successors"][0].as_str().unwrap().to_string();
    let switch = rfc3339_secs(&rotation["activatesAt"]);
    let head = h.head(&did).await;
    let cand = Candidate {
        context_id: CONTEXT.into(),
        identifier: did.clone(),
        log_did: head.record.did.clone(),
        mediator_did: "did:web:mediator.example".into(),
        document: head.document.clone(),
    };
    let now = affinidi_time::unix_seconds(crate::clock::now());
    let before = cand.session_fingerprint(&h.state.keys_ks, now).await;
    let (secrets, signing) = collection_secrets(&h.state, &cand).await.unwrap();
    assert_eq!(
        signing.as_deref(),
        Some(old[0].as_str()),
        "the predecessor signs"
    );
    assert!(
        !secrets.iter().any(|s| s.id == new),
        "the staged key is not loaded"
    );

    let fingerprint = cand.fingerprint();
    h.advance(rotation["rotationId"].as_str().unwrap(), switch - now + 1)
        .await;
    let after = cand.session_fingerprint(&h.state.keys_ks, now).await;
    assert_ne!(before, after, "the session is stale at the switch");
    assert_eq!(
        cand.fingerprint(),
        fingerprint,
        "though the document is not"
    );
    let (secrets, signing) = collection_secrets(&h.state, &cand).await.unwrap();
    assert_eq!(
        signing.as_deref(),
        Some(new.as_str()),
        "the successor signs"
    );
    assert!(
        !secrets.iter().any(|s| s.id == old[0]),
        "the retiring key is not loaded"
    );
}

/// The VTA signs as itself with the first key of each role and does not yet
/// follow a rotation's switch, so its own identity is refused for every
/// caller and role, and audited (VTI-KEY-122).
#[tokio::test]
async fn the_vtas_own_identity_is_not_rotated() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    h.state.config.write().await.vta_did = Some(did.clone());
    for role in ["update", "attestation", "operational", "messaging"] {
        let b = h
            .call(
                &sa,
                ROTATE,
                json!({ "did": did, "role": role, "dryRun": true }),
            )
            .await;
        assert_eq!(code(&b), "taskFailed", "{role}: {b}");
        assert!(b.to_string().contains("own identity"), "{role}: {b}");
    }
    assert!(h.audit_text().await.contains("reason=ownIdentity"));
    assert!(
        h.plans()
            .in_flight_for(&vta_key_roles::plan::PlanSubject::Identity { did: did.clone() })
            .await
            .unwrap()
            .is_empty()
    );
}

/// `replace` naming one key twice — `#k` and `did…#k`, which the schema's
/// `uniqueItems` cannot see — is `malformedRequest`, never two successors for
/// one predecessor.
#[tokio::test]
async fn replace_naming_one_key_twice_is_malformed() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let old = role_ids(&h.head(&did).await.document, "operational");
    let fragment = format!("#{}", old[0].split_once('#').unwrap().1);
    let b = h
        .call(
            &sa,
            ROTATE,
            json!({
                "did": did,
                "role": "operational",
                "replace": [fragment, old[0]],
                "dryRun": true,
            }),
        )
        .await;
    assert_eq!(code(&b), "malformedRequest", "{b}");
}

/// `replace` naming one key of a role that has two: only that one gets a
/// successor and is on its way out; the other stays in use, untouched.
#[tokio::test]
async fn replace_naming_one_key_leaves_the_roles_other_key_in_use() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let old = role_ids(&h.head(&did).await.document, "attestation");
    assert_eq!(old.len(), 2, "{old:?}");
    let (_, applied) = h
        .rotate(
            &sa,
            ROTATE,
            json!({ "did": did, "role": "attestation", "replace": [old[1]] }),
        )
        .await;
    assert_eq!(applied["rotation"]["state"], "staged", "{applied}");
    assert_eq!(applied["rotation"]["predecessors"], json!([old[1]]));
    let now = role_ids(&h.head(&did).await.document, "attestation");
    assert_eq!(now.len(), 3, "one successor: {now:?}");
    assert_eq!(now[..2], old[..], "both old keys are published still");
}

/// Every door through which a stored key is used, or its material reached,
/// walked with `key_id`: each must refuse. `did` is the identity the key was
/// published in. The census of VTI-KEY-122 / VTI-KEY-125 ("when a key has
/// been retired, it can't be used"): add a row when a door is added.
async fn every_door_refuses(h: &H, sa: &Caller, did: &str, key_id: &str) {
    use crate::operations::internal_authority::InternalAuthority;
    use crate::operations::key_custody::{
        derive_record_key, require_bound_key_use, require_key_in_force,
    };
    use vta_sdk::protocols::key_management::sign::{SignAlgorithm, SigningDomain};
    let s = &h.state;
    let uses = [
        ("general signing", KeyUse::GeneralSigning),
        ("history entry", KeyUse::HistoryEntry { did }),
        ("identity messaging", KeyUse::IdentityMessaging { did }),
        ("attestation artefact", KeyUse::AttestationArtefact { did }),
    ];
    for (name, requested) in uses {
        assert!(!h.may(key_id, requested).await, "require_key_use: {name}");
        assert!(
            require_bound_key_use(&s.keys_ks, &s.audit_sink, "t", key_id, requested, "t")
                .await
                .is_err(),
            "require_bound_key_use: {name}"
        );
    }
    assert!(
        require_key_in_force(&s.keys_ks, &s.audit_sink, "t", key_id, "t")
            .await
            .is_err(),
        "require_key_in_force"
    );
    let record: vta_sdk::keys::KeyRecord = s
        .keys_ks
        .get(crate::keys::store_key(key_id))
        .await
        .unwrap()
        .expect("the key's record is kept");
    assert!(
        derive_record_key(
            &s.contexts_ks,
            &s.keys_ks,
            &s.key_engine,
            &s.audit_sink,
            "t",
            &record,
            "t"
        )
        .await
        .is_err(),
        "derive_record_key: every derived key's material"
    );
    assert!(
        crate::operations::keys::get_key_secret_internal(
            &s.keys_ks,
            &s.imported_ks,
            &s.contexts_ks,
            &s.key_engine,
            &s.audit_sink,
            InternalAuthority::for_tests("census"),
            key_id,
            "t",
        )
        .await
        .is_err(),
        "get_key_secret_internal: the VTA's own loader"
    );
    assert!(
        crate::operations::keys::get_key_signer_internal(
            &s.keys_ks,
            &s.imported_ks,
            &s.contexts_ks,
            &s.key_engine,
            &s.audit_sink,
            InternalAuthority::for_tests("census"),
            key_id,
            "t",
        )
        .await
        .is_err(),
        "get_key_signer_internal: the VTA's own signer"
    );
    assert!(
        crate::operations::keys::sign_payload(
            &s.keys_ks,
            &s.imported_ks,
            &s.internal_ks,
            &s.contexts_ks,
            &s.acl_ks,
            &s.key_engine,
            &s.audit_sink,
            &sa.auth,
            key_id,
            b"census",
            &SignAlgorithm::EdDSA,
            SigningDomain::Opaque,
            "t",
        )
        .await
        .is_err(),
        "sign_payload: the signing oracle"
    );
    // A collected identity's session (its sender, signer and decrypter).
    let head = h.head(did).await;
    let cand = crate::operations::collection::Candidate {
        context_id: CONTEXT.into(),
        identifier: did.to_string(),
        log_did: head.record.did.clone(),
        mediator_did: "did:web:mediator.example".into(),
        document: head.document.clone(),
    };
    let (secrets, signing) = crate::operations::collection::collection_secrets(&h.state, &cand)
        .await
        .unwrap();
    assert!(
        !secrets
            .iter()
            .any(|x| x.id == key_id || x.id.ends_with(key_id.rsplit('#').next().unwrap())),
        "collection_secrets: a messaging session"
    );
    assert_ne!(signing.as_deref(), Some(key_id), "collection signer");
}

/// VTI-KEY-122, VTI-KEY-125: past its `overlapUntil` a predecessor is retired
/// — whether or not the entry removing it is published — and used for
/// nothing at any door: an `operational` key signs nothing, and a `messaging`
/// key decrypts nothing either.
#[tokio::test]
async fn vti_key_125_past_overlap_until_a_key_is_used_for_nothing() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    for role in ["operational", "messaging"] {
        let old = role_ids(&h.head(&did).await.document, role);
        let (_, applied) = h
            .rotate(&sa, ROTATE, json!({ "did": did, "role": role }))
            .await;
        let rotation = &applied["rotation"];
        let overlap_until = rfc3339_secs(&rotation["overlapUntil"]);
        let now = affinidi_time::unix_seconds(crate::clock::now());
        h.advance(
            rotation["rotationId"].as_str().unwrap(),
            overlap_until - now + 1,
        )
        .await;
        let s = schedule(&h.state.keys_ks, &old[0]).await.unwrap().unwrap();
        assert_eq!(
            s.state_at(affinidi_time::unix_seconds(crate::clock::now()))
                .as_str(),
            "retired",
            "{role}"
        );
        assert!(
            !h.may(&old[0], KeyUse::IdentityMessaging { did: &did })
                .await,
            "{role}: no decrypt past overlapUntil"
        );
        every_door_refuses(&h, &sa, &did, &old[0]).await;
        // The successor is the key in use.
        let new = rotation["successors"][0].as_str().unwrap();
        assert!(h.may(new, KeyUse::IdentityMessaging { did: &did }).await);
    }
}

/// VTI-KEY-125: a key retired in its record — here the single key an upgrade
/// retires (`previousKeys: retire`) — is used for nothing at any door.
#[tokio::test]
async fn vti_key_125_a_retired_key_is_refused_at_every_door() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one().await;
    let before = h.head(&did).await.document;
    let level_one_keys: Vec<String> = before["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|vm| vm["id"].as_str().map(str::to_string))
        .collect();
    h.raise(&sa, &did).await;
    let mut walked = 0;
    for key_id in &level_one_keys {
        let record: Option<vta_sdk::keys::KeyRecord> = h
            .state
            .keys_ks
            .get(crate::keys::store_key(key_id))
            .await
            .unwrap();
        let Some(record) = record else { continue };
        assert_eq!(
            record.status,
            vta_sdk::keys::KeyStatus::Revoked,
            "{key_id}: retired by the raise"
        );
        every_door_refuses(&h, &sa, &did, key_id).await;
        walked += 1;
    }
    assert!(walked > 0, "no retired key was walked");
}

// ---- #3244 re-review ----

/// A stored record under `key_id` with `public_key`, in `context_id`: a key
/// of someone other than the identity a change is made to.
async fn plant_record(
    h: &H,
    template: &vta_sdk::keys::KeyRecord,
    key_id: &str,
    context_id: Option<&str>,
    public_key: &str,
) {
    let mut r = template.clone();
    r.key_id = key_id.to_string();
    r.context_id = context_id.map(str::to_string);
    r.public_key = public_key.to_string();
    r.status = vta_sdk::keys::KeyStatus::Active;
    h.state
        .keys_ks
        .insert(crate::keys::store_key(key_id), &r)
        .await
        .unwrap();
}

async fn record(h: &H, key_id: &str) -> vta_sdk::keys::KeyRecord {
    h.state
        .keys_ks
        .get(crate::keys::store_key(key_id))
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("no record {key_id}"))
}

/// The first verification method of `did`'s document and its record.
async fn first_key(h: &H, did: &str) -> (String, vta_sdk::keys::KeyRecord) {
    let id = h.head(did).await.document["verificationMethod"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let r = record(h, &id).await;
    (id, r)
}

/// A plan for `did`, claimed, whose previewed changes take `removed`
/// (`(verificationMethod, publicKeyMultibase)`) out with `op`.
async fn claimed_removal(
    h: &H,
    did: &str,
    op: &str,
    removed: &[(String, String)],
) -> crate::operations::dids::plans::ClaimedPlan {
    claimed_removal_as(h, UPGRADE, did, op, removed).await
}

/// [`claimed_removal`] as a plan of the task `type_uri`.
async fn claimed_removal_as(
    h: &H,
    type_uri: &str,
    did: &str,
    op: &str,
    removed: &[(String, String)],
) -> crate::operations::dids::plans::ClaimedPlan {
    use vta_key_roles::plan::{ApplyRequest, PlanDraft, PlanSubject, new_preview_id};
    use vta_sdk::key_assurance::KeyAssuranceLevel;
    use vta_sdk::specs::vta::dids::create::v1_5::IdentityKeyRole;
    let sa = Caller::other_super_admin();
    let config = h.state.config.read().await.clone();
    let deps = append::AppendDeps::from_app_state(
        &h.state,
        &config,
        h.state.did_resolver.as_ref().unwrap(),
    );
    let head = h.head(did).await;
    let successor =
        append::mint_successor(&deps, &sa.auth, CONTEXT, KeyAssuranceLevel::RoleSeparated)
            .await
            .unwrap();
    let changes: Vec<Value> = removed
        .iter()
        .map(|(vm, pk)| json!({ "op": op, "verificationMethod": vm, "publicKeyMultibase": pk }))
        .collect();
    let now = affinidi_time::unix_seconds(crate::clock::now());
    let plan = h
        .plans()
        .preview_with_id_for(
            PlanDraft {
                type_uri: type_uri.to_string(),
                subject: PlanSubject::Identity {
                    did: did.to_string(),
                },
                caller: sa.auth.did.clone(),
                roles: vec![IdentityKeyRole::Update],
                assurance_level: KeyAssuranceLevel::RoleSeparated,
                request_digest: "victims".into(),
                base_version_id: Some(head.version_id.clone()),
                identity_keys: vec![],
                preview: json!({ "changes": changes }),
                pending_keys: vec![successor],
            },
            new_preview_id(),
            None,
            now,
            600,
            true,
        )
        .await
        .unwrap();
    h.plans()
        .claim(
            &plan.preview_id,
            &ApplyRequest {
                type_uri,
                caller: &sa.auth.did,
                request_digest: "victims",
                current_version_id: Some(&head.version_id),
            },
            now,
        )
        .await
        .map_err(|_| "claim")
        .unwrap()
}

/// #3244 re-review, must-fix 1: a document names keys by their public
/// halves, which are public. A context admin who lists the VTA's own key and
/// another context's key in its level-1 identity, then raises it with
/// `previousKeys: retire` or `revoke`, must retire neither: only a derived
/// record of the identity's own context, named under its DID, is retired.
/// The identity's own key is retired.
#[tokio::test]
async fn a_change_never_retires_a_key_that_is_not_the_identitys_own() {
    for op in ["retireKey", "revokeKey"] {
        let h = H::new().await;
        let did = h.level_one().await;
        let (own_id, own) = first_key(&h, &did).await;
        // The VTA's own `#key-0` and a context-B key, each listed in the
        // identity's document under a fragment of its own.
        let vta_key = "did:webvh:QmVta:vta.example#key-0";
        let other_ctx = "did:webvh:QmOther:b.example#key-0";
        plant_record(&h, &own, vta_key, None, "z6MkVtaOwnPublicKey").await;
        plant_record(
            &h,
            &own,
            other_ctx,
            Some("context-b"),
            "z6MkContextBPublicKey",
        )
        .await;
        let removed = vec![
            (own_id.clone(), own.public_key.clone()),
            (
                format!("{did}#planted-vta"),
                "z6MkVtaOwnPublicKey".to_string(),
            ),
            (
                format!("{did}#planted-b"),
                "z6MkContextBPublicKey".to_string(),
            ),
            // Named by id, too: the id is not the identity's.
            (vta_key.to_string(), "z6MkVtaOwnPublicKey".to_string()),
            (other_ctx.to_string(), "z6MkContextBPublicKey".to_string()),
        ];
        let claimed = claimed_removal(&h, &did, op, &removed).await;
        crate::operations::dids::role_keys::activate_and_complete(
            &h.plans(),
            &h.state.keys_ks,
            claimed,
            &did,
        )
        .await
        .unwrap();
        for victim in [vta_key, other_ctx] {
            assert_eq!(
                record(&h, victim).await.status,
                vta_sdk::keys::KeyStatus::Active,
                "{op}: {victim} stays active"
            );
        }
        assert_eq!(
            record(&h, &own_id).await.status,
            vta_sdk::keys::KeyStatus::Revoked,
            "{op}: its own key is retired"
        );
    }
}

/// #3244 re-review, low 4 (R2.1): the keys a change removes are out of force
/// from before its entry is published, so a crash between publishing and
/// retiring their records leaves them refused. Activation retires the record
/// and spends the mark.
#[tokio::test]
async fn a_key_being_retired_is_out_of_force_before_the_entry_is_published() {
    use crate::operations::dids::role_keys::{
        RETIRE_PENDING_PREFIX, activate_and_complete, mark_pending_retirements,
    };
    let h = H::new().await;
    let did = h.level_one().await;
    let (own_id, own) = first_key(&h, &did).await;
    assert!(h.may(&own_id, KeyUse::GeneralSigning).await);
    let claimed = claimed_removal(
        &h,
        &did,
        "retireKey",
        &[(own_id.clone(), own.public_key.clone())],
    )
    .await;
    mark_pending_retirements(&h.state.keys_ks, claimed.plan(), &did, false)
        .await
        .unwrap();
    // The process dies here: the entry is published, the record still
    // `active`. The key is used for nothing.
    assert!(
        !h.may(&own_id, KeyUse::GeneralSigning).await,
        "refused while its retirement is pending"
    );
    assert!(
        crate::operations::key_custody::require_key_in_force(
            &h.state.keys_ks,
            &h.state.audit_sink,
            "test",
            &own_id,
            "test",
        )
        .await
        .is_err()
    );
    activate_and_complete(&h.plans(), &h.state.keys_ks, claimed, &did)
        .await
        .unwrap();
    assert!(
        h.state
            .keys_ks
            .prefix_iter_raw(RETIRE_PENDING_PREFIX)
            .await
            .unwrap()
            .is_empty(),
        "the mark is spent with the plan"
    );
    assert_eq!(
        record(&h, &own_id).await.status,
        vta_sdk::keys::KeyStatus::Revoked
    );
}

/// #3244 re-review, low 5: label edits landing while an activation builds
/// its batch do not stall the plan: the batch is rebuilt from a fresh read
/// and the record retired.
///
/// The racing edit writes as every writer of a key record must: conditional
/// on the record as it read it (`keys/rename`, `keys/revoke`). It used to
/// write blind, and once in a while its stale `active` copy landed after the
/// activation's retirement and put the key back in use (CI, main at
/// 1746ac528) — the lost update VTI-KEY-125 forbids, which `keys/rename` and
/// `keys/revoke` also had and no longer have.
#[tokio::test]
async fn a_concurrent_label_edit_does_not_stall_an_activation() {
    use crate::operations::dids::role_keys::activate_and_complete;
    let h = H::new().await;
    let did = h.level_one().await;
    let (own_id, own) = first_key(&h, &did).await;
    let claimed = claimed_removal(
        &h,
        &did,
        "retireKey",
        &[(own_id.clone(), own.public_key.clone())],
    )
    .await;
    // One edit lands before the activation reads; later ones may race it.
    let mut edited = own.clone();
    edited.label = Some("edited".into());
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&own_id), &edited)
        .await
        .unwrap();
    let ks = h.state.keys_ks.clone();
    let id = own_id.clone();
    let editor = tokio::spawn(async move {
        for i in 0..1 {
            let key = crate::keys::store_key(&id);
            let raw = ks.get_raw(key.clone()).await.unwrap().unwrap();
            let mut r: vta_sdk::keys::KeyRecord = serde_json::from_slice(&raw).unwrap();
            if r.status != vta_sdk::keys::KeyStatus::Active {
                return;
            }
            r.label = Some(format!("edited {i}"));
            let mut batch = vti_common::store::Batch::new();
            batch.require_unchanged(key.clone(), raw.to_vec());
            batch.insert(key, &r).unwrap();
            // Lost to the activation's write: re-read, and stop once retired.
            let _ = ks.apply_batch(batch).await.unwrap();
            tokio::task::yield_now().await;
        }
    });
    let out = activate_and_complete(&h.plans(), &h.state.keys_ks, claimed, &did).await;
    editor.await.unwrap();
    out.expect("the activation is not stalled by a label edit");
    assert_eq!(
        record(&h, &own_id).await.status,
        vta_sdk::keys::KeyStatus::Revoked
    );
}

/// #3244 re-review, should-fix 3 (VTI-KEY-122): a collected session is
/// stopped at the switch, not at the collector's next pass. The watcher every
/// session runs cancels it within a second of the switch (and kicks the
/// collector to reopen it with the keys in force).
#[tokio::test]
async fn vti_key_122_a_session_stops_signing_with_the_predecessor_at_the_switch() {
    use crate::operations::collection::Candidate;
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let (_, applied) = h
        .rotate(&sa, ROTATE, json!({ "did": did, "role": "operational" }))
        .await;
    let rotation = &applied["rotation"];
    let rotation_id = rotation["rotationId"].as_str().unwrap().to_string();
    let switch = rfc3339_secs(&rotation["activatesAt"]);
    let head = h.head(&did).await;
    let cand = Candidate {
        context_id: CONTEXT.into(),
        identifier: did.clone(),
        log_did: head.record.did.clone(),
        mediator_did: "did:web:mediator.example".into(),
        document: head.document.clone(),
    };
    let now = affinidi_time::unix_seconds(crate::clock::now());
    assert_eq!(
        cand.next_key_boundary(&h.state.keys_ks, now).await,
        Some(switch),
        "the session's deadline is the switch"
    );
    let fingerprint = cand.session_fingerprint(&h.state.keys_ks, now).await;
    let cancel = tokio_util::sync::CancellationToken::new();
    tokio::spawn(crate::messaging::collector::watch_key_force(
        h.state.clone(),
        cand.clone(),
        fingerprint,
        cancel.clone(),
        None,
    ));
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    assert!(!cancel.is_cancelled(), "before the switch the session runs");
    // The switch is now one second past.
    h.advance(&rotation_id, switch - now + 1).await;
    tokio::time::timeout(std::time::Duration::from_secs(3), cancel.cancelled())
        .await
        .expect("the session is stopped within a second of the switch");
}

/// #3244 re-review, should-fix 2: the VTA's own identity is not raised (a
/// raise retires its level-1 key, which it holds from boot), and its own key
/// records are not revoked through `keys/revoke`: refused and audited.
#[tokio::test]
async fn the_vtas_own_identity_is_not_raised_nor_its_keys_revoked() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one().await;
    h.state.config.write().await.vta_did = Some(did.clone());
    for previous in ["retire", "revoke", "keep"] {
        let mut payload =
            json!({ "did": did, "toLevel": 2, "previousKeys": previous, "dryRun": true });
        if previous == "revoke" {
            payload["compromisedSince"] = json!("2026-01-01T00:00:00Z");
        }
        let b = body(
            &super::super::dids_upgrade::handle_upgrade(
                &h.state,
                &sa.auth,
                doc_with(&sa.auth.did, UPGRADE, payload),
            )
            .await,
        );
        assert_eq!(code(&b), "taskFailed", "{previous}: {b}");
        assert!(b.to_string().contains("own identity"), "{previous}: {b}");
    }
    assert!(h.audit_text().await.contains("reason=ownIdentity"));

    let own = crate::self_keys::self_keys_from_state(&h.state, &did).await;
    let b = body(
        &super::super::keys::handle_revoke(
            &h.state,
            &sa.auth,
            doc_with(
                &sa.auth.did,
                vta_sdk::trust_tasks::TASK_KEYS_REVOKE_0_1,
                json!({ "keyId": own.authentication.record_id }),
            ),
        )
        .await,
    );
    assert_eq!(code(&b), "taskFailed", "{b}");
    assert!(h.audit_text().await.contains("ownIdentity"));
    assert_eq!(
        record(&h, &own.authentication.record_id).await.status,
        vta_sdk::keys::KeyStatus::Active,
        "the VTA's own key stays"
    );
}

// ---- #3244 third review ----

/// A key minted in `CONTEXT` under `name`; its record id.
async fn named_key(h: &H, name: &str, key_type: vta_keys::KeyType) -> String {
    crate::operations::keys::create_key(
        &h.state.keys_ks,
        &h.state.internal_ks,
        &h.state.contexts_ks,
        &h.state.key_engine,
        &h.state.audit_sink,
        &h.state.acl_ks,
        &crate::test_support::super_admin_claims(),
        crate::operations::keys::CreateKeyParams {
            owner_handle: None,
            key_type,
            internal: false,
            derivation_path: None,
            key_id: Some(name.into()),
            mnemonic: None,
            label: None,
            context_id: Some(CONTEXT.into()),
        },
        "test",
    )
    .await
    .unwrap()
    .key_id
}

/// A level-1 did:webvh created with `signing_key_id` and `ka_key_id`: each
/// of its keys has two records, the named one and the one the creation wrote
/// under the DID. Its DID and the named records' ids.
async fn level_one_from_named_keys(h: &H) -> (String, [String; 2]) {
    use crate::operations::did_webvh::{
        CreateDidWebvhDeps, CreateDidWebvhParams, create_did_webvh,
    };
    let signing = named_key(h, "mykey", vta_keys::KeyType::Ed25519).await;
    let ka = named_key(h, "mykaid", vta_keys::KeyType::X25519).await;
    let config = h.state.config.read().await;
    let resolver = h.state.did_resolver.as_ref().unwrap();
    let deps = CreateDidWebvhDeps::from_app_state(&h.state, &config, resolver);
    let did = create_did_webvh(
        &deps,
        &Caller::super_admin().auth,
        CreateDidWebvhParams {
            context_id: CONTEXT.into(),
            server_id: None,
            url: Some("https://named.example/".into()),
            path_mode: Default::default(),
            domain: None,
            label: Some("named".into()),
            portable: false,
            add_mediator_service: false,
            add_tsp_service: Some(false),
            additional_services: None,
            pre_rotation_count: 1,
            did_document: None,
            did_log: None,
            set_primary: false,
            pre_derived: None,
            signing_key_id: Some(signing.clone()),
            ka_key_id: Some(ka.clone()),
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
    .expect("a level-1 identity from named keys")
    .did;
    (did, [signing, ka])
}

/// Raise `did` to level 2 with `previous` (`compromisedSince` with
/// `revoke`), applied.
async fn raise_with(h: &H, sa: &Caller, did: &str, previous: &str) -> Value {
    let mut payload = json!({ "did": did, "toLevel": 2, "previousKeys": previous });
    if previous == "revoke" {
        payload["compromisedSince"] = json!("2026-01-01T00:00:00Z");
    }
    h.through(sa, payload, |p| async move {
        body(
            &super::super::dids_upgrade::handle_upgrade(
                &h.state,
                &sa.auth,
                doc_with(&sa.auth.did, UPGRADE, p),
            )
            .await,
        )
    })
    .await
    .1
}

/// #3244 third review, must-fix: `vta/webvh/dids/create` with
/// `signing_key_id` / `ka_key_id` leaves the named record (`mykey`) active
/// beside the `{did}#key-0` it writes — the same key, same context, seed
/// generation and path. A raise takes every record of the level-1 material
/// with it, whatever `previousKeys` says: `retire` and `revoke` retire both
/// records of both keys; `keep` binds the signing key's material as
/// `operational` and leaves no other record of it usable. "A retired key is
/// used for nothing" (VTI-KEY-125), and one key serves one role (VTI-KEY-071).
#[tokio::test]
async fn vti_key_125_a_raise_retires_every_record_of_the_level_one_keys() {
    for previous in ["retire", "revoke", "keep"] {
        let h = H::new().await;
        let sa = Caller::super_admin();
        let (did, [mykey, mykaid]) = level_one_from_named_keys(&h).await;
        let level_one: Vec<String> = h.head(&did).await.document["verificationMethod"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|vm| vm["id"].as_str().map(str::to_string))
            .collect();
        assert!(h.may(&mykey, KeyUse::GeneralSigning).await, "{previous}");
        raise_with(&h, &sa, &did, previous).await;
        for id in level_one.iter().chain([&mykey, &mykaid]) {
            let Some(r): Option<vta_sdk::keys::KeyRecord> = h
                .state
                .keys_ks
                .get(crate::keys::store_key(id))
                .await
                .unwrap()
            else {
                continue;
            };
            let bound = crate::operations::dids::role_keys::binding(&h.state.keys_ks, id)
                .await
                .unwrap()
                .is_some();
            assert!(
                r.status == vta_sdk::keys::KeyStatus::Revoked || bound,
                "{previous}: {id} is left active and unbound"
            );
        }
        assert!(
            !h.may(&mykey, KeyUse::GeneralSigning).await,
            "{previous}: the named record of the level-1 key signs nothing"
        );
        every_door_refuses(&h, &sa, &did, &mykey).await;
    }
}

/// #3244 third review, must-fix: a record of the level-1 material the
/// identity does not hold refuses the raise at preview, and again at apply,
/// rather than publishing it and leaving the key usable. Here a record under
/// the identity's own DID but of another context — so the context check is
/// what refuses, not the name.
#[tokio::test]
async fn a_raise_is_refused_while_another_context_holds_the_level_one_key() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one().await;
    let (_own_id, own) = first_key(&h, &did).await;
    let planted = format!("{did}#planted");
    plant_record(&h, &own, &planted, Some("context-b"), &own.public_key).await;
    let version = h.head(&did).await.version_id;
    let b = body(
        &super::super::dids_upgrade::handle_upgrade(
            &h.state,
            &sa.auth,
            doc_with(
                &sa.auth.did,
                UPGRADE,
                json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }),
            ),
        )
        .await,
    );
    assert_eq!(code(&b), "taskFailed", "{b}");
    assert!(b.to_string().contains("refused"), "{b}");
    assert!(
        !b.to_string().contains("context-b"),
        "the refusal names no other record"
    );
    assert_eq!(h.head(&did).await.version_id, version, "nothing published");
    assert_eq!(
        record(&h, &planted).await.status,
        vta_sdk::keys::KeyStatus::Active
    );

    // At apply: the record appears after the preview.
    let h = H::new().await;
    let did = h.level_one().await;
    let (_own_id, own) = first_key(&h, &did).await;
    let call = |p: Value| {
        let h = &h;
        let sa = &sa;
        async move {
            body(
                &super::super::dids_upgrade::handle_upgrade(
                    &h.state,
                    &sa.auth,
                    doc_with(&sa.auth.did, UPGRADE, p),
                )
                .await,
            )
        }
    };
    let payload = json!({ "did": did, "toLevel": 2, "previousKeys": "retire" });
    let b = call(payload.clone()).await;
    let preview = b["payload"]["expects"][0]["hint"].clone();
    assert_eq!(preview["outcome"], "preview", "{b}");
    let mut apply = payload;
    apply["previewId"] = preview["preview"]["previewId"].clone();
    let held = call(apply.clone()).await;
    h.approve(&sa, &held).await;
    let planted = format!("{did}#planted");
    plant_record(&h, &own, &planted, Some("context-b"), &own.public_key).await;
    let version = h.head(&did).await.version_id;
    let b = call(apply).await;
    assert_eq!(code(&b), "taskFailed", "{b}");
    assert_eq!(h.head(&did).await.version_id, version, "nothing published");
}

/// #3244 third review, should-fix 1: a pending retirement left by a crash
/// between marking and holding (the plan claimed, nothing signed) is lifted
/// when the reconciler hands the plan back; one whose plan is gone — reaped,
/// or a restore that brought the `keys` keyspace without `dids_plans` — is
/// resolved: kept while the identity still lists the key, its record
/// retired once it does not.
#[tokio::test]
async fn orphaned_pending_retirements_are_resolved() {
    use crate::operations::did_webvh::key_role_reconcile::MarkResolution;
    use crate::operations::dids::role_keys::{
        RetirementMark, mark_pending_retirements, pending_retirements,
    };
    let h = H::new().await;
    let did = h.level_one().await;
    let (own_id, own) = first_key(&h, &did).await;

    // The crash: marked, plan claimed, nothing signed; then the plan is gone
    // (the sweep reaped it, or a restore dropped it).
    let claimed = claimed_removal(
        &h,
        &did,
        "retireKey",
        &[(own_id.clone(), own.public_key.clone())],
    )
    .await;
    mark_pending_retirements(&h.state.keys_ks, claimed.plan(), &did, false)
        .await
        .unwrap();
    assert!(!h.may(&own_id, KeyUse::GeneralSigning).await);
    let preview_id = claimed.plan().preview_id.clone();
    h.state
        .dids_plans_ks
        .remove(format!("plan:{preview_id}"))
        .await
        .unwrap();
    // #3252 review: the identity still lists it, but nothing the VTA reads
    // says the removing entry is not out — kept, the key still refused,
    // until an operator lifts it.
    let resolved = orphans(&h).await;
    assert_eq!(resolved, vec![(own_id.clone(), MarkResolution::Kept)]);
    assert!(
        !h.may(&own_id, KeyUse::GeneralSigning).await,
        "a listed key's orphaned mark is never lifted automatically"
    );
    assert_eq!(orphans(&h).await, resolved, "and kept on every pass");
    crate::operations::dids::role_keys::lift_pending_retirement(&h.state.keys_ks, &own_id)
        .await
        .unwrap();
    assert!(h.may(&own_id, KeyUse::GeneralSigning).await);

    // A mark whose key the identity no longer lists (a restore of a backup
    // taken while its entry was being published): the record is retired.
    let unlisted = format!("{did}#gone");
    plant_record(&h, &own, &unlisted, Some(CONTEXT), "z6MkUnlistedKey").await;
    h.state
        .keys_ks
        .insert(
            format!("retire_pending:{unlisted}"),
            &RetirementMark {
                preview_id: "pv_restored".into(),
                did: did.clone(),
                marked_at: None,
                also: Vec::new(),
            },
        )
        .await
        .unwrap();
    let resolved = orphans(&h).await;
    assert_eq!(resolved, vec![(unlisted.clone(), MarkResolution::Retired)]);
    assert_eq!(
        record(&h, &unlisted).await.status,
        vta_sdk::keys::KeyStatus::Revoked
    );
    assert!(
        pending_retirements(&h.state.keys_ks)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(h.audit_text().await.contains("did.keys.retirementResolved"));
}

/// #3244 third review, should-fix 1: the reconciler handing back a plan that
/// marked and signed nothing, and the sweep reaping a lapsed one, lift its
/// marks.
#[tokio::test]
async fn a_released_or_reaped_plan_lifts_its_pending_retirements() {
    use crate::operations::dids::role_keys::{mark_pending_retirements, pending_retirements};
    // Released by the reconciler past the lease.
    let h = H::new().await;
    let did = h.level_one().await;
    let (own_id, own) = first_key(&h, &did).await;
    let claimed = claimed_removal(
        &h,
        &did,
        "retireKey",
        &[(own_id.clone(), own.public_key.clone())],
    )
    .await;
    mark_pending_retirements(&h.state.keys_ks, claimed.plan(), &did, false)
        .await
        .unwrap();
    let preview_id = claimed.plan().preview_id.clone();
    drop(claimed);
    let config = h.state.config.read().await.clone();
    let deps = append::AppendDeps::from_app_state(
        &h.state,
        &config,
        h.state.did_resolver.as_ref().unwrap(),
    );
    let later = || affinidi_time::unix_seconds(crate::clock::now()) + 86_400;
    crate::operations::did_webvh::key_role_reconcile::reconcile_one(&deps, &preview_id, &later)
        .await
        .unwrap();
    assert!(
        pending_retirements(&h.state.keys_ks)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(h.may(&own_id, KeyUse::GeneralSigning).await);

    // Reaped by the sweep once lapsed.
    let h = H::new().await;
    let did = h.level_one().await;
    let (own_id, own) = first_key(&h, &did).await;
    let claimed = claimed_removal(
        &h,
        &did,
        "retireKey",
        &[(own_id.clone(), own.public_key.clone())],
    )
    .await;
    mark_pending_retirements(&h.state.keys_ks, claimed.plan(), &did, false)
        .await
        .unwrap();
    h.plans().release(claimed).await.unwrap();
    crate::operations::dids::plans::sweep(
        &h.state.dids_plans_ks,
        &h.state.keys_ks,
        &h.state.audit_sink,
        affinidi_time::unix_seconds(crate::clock::now()) + 86_400,
    )
    .await
    .unwrap();
    assert!(
        pending_retirements(&h.state.keys_ks)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(h.may(&own_id, KeyUse::GeneralSigning).await);
}

/// Resolve the orphaned pending retirements as the reconciler does.
async fn orphans(
    h: &H,
) -> Vec<(
    String,
    crate::operations::did_webvh::key_role_reconcile::MarkResolution,
)> {
    let config = h.state.config.read().await.clone();
    let deps = append::AppendDeps::from_app_state(
        &h.state,
        &config,
        h.state.did_resolver.as_ref().unwrap(),
    );
    crate::operations::did_webvh::key_role_reconcile::resolve_orphaned_marks(&deps, "test")
        .await
        .unwrap()
}

/// `public_key` spelled in base64url multibase (`u…`) rather than base58btc.
fn reencoded(public_key: &str) -> String {
    let (_, bytes) = multibase::decode(public_key).unwrap();
    multibase::encode(multibase::Base::Base64Url, bytes)
}

/// #3244 fourth review, should-fix 2: a change naming the level-1 key in
/// another multibase spelling (`u…`) still reaches every record of it — the
/// named `mykey` beside `{did}#key-0` — and still meets a foreign holder.
/// Material is compared as decoded bytes, and the stored key of the record
/// named by id joins it.
#[tokio::test]
async fn a_reencoded_key_still_reaches_every_record_of_its_material() {
    use crate::operations::dids::role_keys::removal_scope;
    let h = H::new().await;
    let (did, [mykey, _]) = level_one_from_named_keys(&h).await;
    let (key0, key0_record) = first_key(&h, &did).await;
    let spelled = reencoded(&key0_record.public_key);
    assert_ne!(spelled, key0_record.public_key);
    let retired = |scope: &crate::operations::dids::role_keys::RemovalScope| {
        scope
            .retire
            .iter()
            .map(|(_, _, r)| r.key_id.clone())
            .collect::<Vec<_>>()
    };

    // Named by id, re-encoded.
    let scope = removal_scope(
        &h.state.keys_ks,
        &did,
        Some(CONTEXT),
        &[(key0.clone(), spelled.clone())],
        &[],
    )
    .await
    .unwrap();
    assert!(scope.foreign.is_empty(), "{:?}", scope.foreign);
    let ids = retired(&scope);
    assert!(ids.contains(&key0) && ids.contains(&mykey), "{ids:?}");

    // Named by material alone, re-encoded.
    let scope = removal_scope(
        &h.state.keys_ks,
        &did,
        Some(CONTEXT),
        &[(format!("{did}#elsewhere"), spelled.clone())],
        &[],
    )
    .await
    .unwrap();
    let ids = retired(&scope);
    assert!(ids.contains(&key0) && ids.contains(&mykey), "{ids:?}");

    // A foreign holder of the same key is met through the re-encoding.
    let planted = format!("{did}#planted");
    plant_record(
        &h,
        &key0_record,
        &planted,
        Some("context-b"),
        &key0_record.public_key,
    )
    .await;
    let scope = removal_scope(
        &h.state.keys_ks,
        &did,
        Some(CONTEXT),
        &[(key0.clone(), spelled)],
        &[],
    )
    .await
    .unwrap();
    assert!(
        scope.foreign.iter().any(|r| r.key_id == planted),
        "{:?}",
        scope.foreign
    );
}

/// #3244 fourth review, low 4 / 5: another record of one of the identity's
/// secrets is retired with it — the same key under another seed generation
/// stamp, and an X25519 record at an Ed25519 key's path, whose secret is
/// converted from it.
#[tokio::test]
async fn every_record_of_the_same_secret_is_retired() {
    use crate::operations::dids::role_keys::removal_scope;
    let h = H::new().await;
    let did = h.level_one().await;
    let (key0, key0_record) = first_key(&h, &did).await;
    // The same key, stamped with another seed generation.
    let restamped = format!("{did}#restamped");
    plant_record(
        &h,
        &key0_record,
        &restamped,
        Some(CONTEXT),
        &key0_record.public_key,
    )
    .await;
    let mut r = record(&h, &restamped).await;
    r.seed_id = Some(r.seed_id.unwrap_or(0) + 7);
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&restamped), &r)
        .await
        .unwrap();
    // An X25519 record at the same path, of the same seed generation.
    let converted = "converted-x25519".to_string();
    let x_pub = multibase::encode(
        multibase::Base::Base58Btc,
        [&[0xec, 0x01][..], &[7u8; 32][..]].concat(),
    );
    plant_record(&h, &key0_record, &converted, Some(CONTEXT), &x_pub).await;
    let mut r = record(&h, &converted).await;
    r.key_type = vta_sdk::keys::KeyType::X25519;
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&converted), &r)
        .await
        .unwrap();
    let scope = removal_scope(
        &h.state.keys_ks,
        &did,
        Some(CONTEXT),
        &[(key0.clone(), key0_record.public_key.clone())],
        &[],
    )
    .await
    .unwrap();
    assert!(scope.foreign.is_empty(), "{:?}", scope.foreign);
    let ids: Vec<String> = scope
        .retire
        .iter()
        .map(|(_, _, r)| r.key_id.clone())
        .collect();
    for id in [&key0, &restamped, &converted] {
        assert!(ids.contains(id), "{id} not retired: {ids:?}");
    }
}

/// #3244 fourth review, should-fix 3 (b) and (c): a mark is spent only for
/// the plan it names — one a later plan wrote is left — and after a `keep`
/// raise, the named record's mark resolves to retire: its material is listed
/// under the role's id, which the role binding holds, not under its own.
#[tokio::test]
async fn an_orphaned_mark_is_spent_only_for_its_plan_and_by_its_own_listing() {
    use crate::operations::did_webvh::key_role_reconcile::MarkResolution;
    use crate::operations::dids::role_keys::{RetirementMark, resolve_mark};
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, [mykey, _]) = level_one_from_named_keys(&h).await;

    // (b) A mark rewritten by a later plan is not spent for the earlier one.
    let mark = |preview_id: &str| RetirementMark {
        preview_id: preview_id.into(),
        did: did.clone(),
        marked_at: None,
        also: Vec::new(),
    };
    h.state
        .keys_ks
        .insert(format!("retire_pending:{mykey}"), &mark("pv_later"))
        .await
        .unwrap();
    assert!(
        !resolve_mark(&h.state.keys_ks, &mykey, "pv_earlier", false)
            .await
            .unwrap()
    );
    assert!(
        !h.may(&mykey, KeyUse::GeneralSigning).await,
        "still refused"
    );
    assert!(
        resolve_mark(&h.state.keys_ks, &mykey, "pv_later", false)
            .await
            .unwrap()
    );

    // (c) After a `keep` raise, `mykey` brought back active with an orphaned
    // mark (a restore of `keys` taken mid-change) is retired, not lifted.
    raise_with(&h, &sa, &did, "keep").await;
    let mut r = record(&h, &mykey).await;
    r.status = vta_sdk::keys::KeyStatus::Active;
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&mykey), &r)
        .await
        .unwrap();
    h.state
        .keys_ks
        .insert(format!("retire_pending:{mykey}"), &mark("pv_restored"))
        .await
        .unwrap();
    assert_eq!(
        orphans(&h).await,
        vec![(mykey.clone(), MarkResolution::Retired)]
    );
    assert_eq!(
        record(&h, &mykey).await.status,
        vta_sdk::keys::KeyStatus::Revoked
    );
}

/// #3244 fourth review, low 5: a super-admin's `keys/create` at the explicit
/// derivation path of a retired key is refused, for Ed25519 and for X25519
/// (converted from the Ed25519 key at that path): either would bring the
/// retired secret back into use.
#[tokio::test]
async fn a_new_key_is_never_made_at_a_retired_keys_path() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, [mykey, _]) = level_one_from_named_keys(&h).await;
    raise_with(&h, &sa, &did, "retire").await;
    let retired = record(&h, &mykey).await;
    assert_eq!(retired.status, vta_sdk::keys::KeyStatus::Revoked);
    for (n, key_type) in [vta_keys::KeyType::Ed25519, vta_keys::KeyType::X25519]
        .into_iter()
        .enumerate()
    {
        let out = crate::operations::keys::create_key(
            &h.state.keys_ks,
            &h.state.internal_ks,
            &h.state.contexts_ks,
            &h.state.key_engine,
            &h.state.audit_sink,
            &h.state.acl_ks,
            &crate::test_support::super_admin_claims(),
            crate::operations::keys::CreateKeyParams {
                owner_handle: None,
                key_type,
                internal: false,
                derivation_path: Some(retired.derivation_path.clone()),
                key_id: Some(format!("revived-{n}")),
                mnemonic: None,
                label: None,
                context_id: Some(CONTEXT.into()),
            },
            "test",
        )
        .await;
        assert!(
            matches!(out, Err(vti_common::error::AppError::Conflict(_))),
            "{n}: {:?}",
            out.map(|r| r.key_id)
        );
    }
    assert!(h.audit_text().await.contains("retired, revoked or deleted"));
}

/// `path` with its last index re-spelled by `spell` (the digits in, the
/// spelling out), as the path parser still reads it.
fn respelled(path: &str, spell: impl Fn(&str) -> String) -> String {
    let (head, last) = path.rsplit_once('/').unwrap();
    let digits = last.trim_end_matches('\'');
    let hardened = if last.ends_with('\'') { "'" } else { "" };
    format!("{head}/{}{hardened}", spell(digits))
}

/// #3252 review, should-fix 1, and #3253 review: `05'`, `+5'` and `005'`
/// derive the same key as `5'`. The retired-path check compares parsed paths
/// and runs first, so a re-spelled retired path is refused as the custody
/// refusal it is, audited with `security_alert`; a non-canonical path to no
/// retired key is refused as malformed.
#[tokio::test]
async fn a_retired_keys_path_is_refused_however_it_is_spelled() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, [mykey, _]) = level_one_from_named_keys(&h).await;
    raise_with(&h, &sa, &did, "retire").await;
    let retired = record(&h, &mykey).await;
    assert_eq!(retired.status, vta_sdk::keys::KeyStatus::Revoked);
    for spelling in [
        respelled(&retired.derivation_path, |d| format!("0{d}")),
        respelled(&retired.derivation_path, |d| format!("+{d}")),
        respelled(&retired.derivation_path, |d| format!("00{d}")),
    ] {
        assert!(
            crate::operations::key_custody::same_derivation_path(
                &spelling,
                &retired.derivation_path
            ),
            "{spelling}"
        );
        for key_type in [vta_keys::KeyType::Ed25519, vta_keys::KeyType::X25519] {
            let out = crate::operations::keys::create_key(
                &h.state.keys_ks,
                &h.state.internal_ks,
                &h.state.contexts_ks,
                &h.state.key_engine,
                &h.state.audit_sink,
                &h.state.acl_ks,
                &crate::test_support::super_admin_claims(),
                crate::operations::keys::CreateKeyParams {
                    owner_handle: None,
                    key_type,
                    internal: false,
                    derivation_path: Some(spelling.clone()),
                    key_id: Some("respelled".into()),
                    mnemonic: None,
                    label: None,
                    context_id: Some(CONTEXT.into()),
                },
                "test",
            )
            .await;
            assert!(
                matches!(out, Err(vti_common::error::AppError::Conflict(_))),
                "{spelling}: {:?}",
                out.map(|r| r.key_id)
            );
        }
        // The check itself compares parsed paths: a record stored under any
        // spelling is met.
        let refused = crate::operations::key_custody::refuse_retired_path(
            &h.state.keys_ks,
            &crate::test_support::super_admin_claims(),
            &spelling,
            Some(CONTEXT),
            &h.state.audit_sink,
            "test",
        )
        .await;
        assert!(
            matches!(refused, Err(vti_common::error::AppError::Conflict(_))),
            "{spelling}"
        );
    }
    let audit = h.audit_text().await;
    assert!(audit.contains("retired, revoked or deleted"), "{audit}");

    // A non-canonical path no retired key holds: malformed.
    let fresh = respelled(&retired.derivation_path, |d| {
        format!("0{}", d.parse::<u32>().unwrap() + 1000)
    });
    let out = crate::operations::keys::create_key(
        &h.state.keys_ks,
        &h.state.internal_ks,
        &h.state.contexts_ks,
        &h.state.key_engine,
        &h.state.audit_sink,
        &h.state.acl_ks,
        &crate::test_support::super_admin_claims(),
        crate::operations::keys::CreateKeyParams {
            owner_handle: None,
            key_type: vta_keys::KeyType::Ed25519,
            internal: false,
            derivation_path: Some(fresh.clone()),
            key_id: Some("fresh".into()),
            mnemonic: None,
            label: None,
            context_id: Some(CONTEXT.into()),
        },
        "test",
    )
    .await;
    assert!(
        matches!(out, Err(vti_common::error::AppError::Validation(_))),
        "{fresh}: {:?}",
        out.map(|r| r.key_id)
    );
}

/// #3252 review, low 6: deleting a derived key's record with its identity or
/// context leaves a tombstone of its path, so the key is never derived again
/// at that path, whatever its type.
#[tokio::test]
async fn a_deleted_keys_path_stays_refused() {
    let h = H::new().await;
    let did = h.level_one().await;
    let (key0, key0_record) = first_key(&h, &did).await;
    crate::operations::key_custody::delete_key_record(&h.state.keys_ks, &key0)
        .await
        .unwrap();
    assert!(
        h.state
            .keys_ks
            .get_raw(crate::keys::store_key(&key0))
            .await
            .unwrap()
            .is_none()
    );
    for key_type in [vta_keys::KeyType::Ed25519, vta_keys::KeyType::X25519] {
        let out = crate::operations::keys::create_key(
            &h.state.keys_ks,
            &h.state.internal_ks,
            &h.state.contexts_ks,
            &h.state.key_engine,
            &h.state.audit_sink,
            &h.state.acl_ks,
            &crate::test_support::super_admin_claims(),
            crate::operations::keys::CreateKeyParams {
                owner_handle: None,
                key_type,
                internal: false,
                derivation_path: Some(key0_record.derivation_path.clone()),
                key_id: Some("revived".into()),
                mnemonic: None,
                label: None,
                context_id: Some(CONTEXT.into()),
            },
            "test",
        )
        .await;
        assert!(
            matches!(out, Err(vti_common::error::AppError::Conflict(_))),
            "{:?}",
            out.map(|r| r.key_id)
        );
    }
}

/// #3252 review, low 5: a record with no seed generation (`None`, read as
/// generation 0 when its key is derived) and one stamped `Some(0)` at the
/// same path hold one secret — the X25519 record at a legacy Ed25519 key's
/// path is retired with it.
#[tokio::test]
async fn a_legacy_records_seed_generation_is_generation_zero() {
    use crate::operations::dids::role_keys::removal_scope;
    let h = H::new().await;
    let did = h.level_one().await;
    let (key0, mut key0_record) = first_key(&h, &did).await;
    assert_eq!(key0_record.seed_id.unwrap_or(0), 0, "the fixture's seed");
    // The identity's key, a legacy record with no generation.
    key0_record.seed_id = None;
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&key0), &key0_record)
        .await
        .unwrap();
    // An X25519 record at its path, stamped generation 0.
    let converted = "converted-x25519-g0".to_string();
    let x_pub = multibase::encode(
        multibase::Base::Base58Btc,
        [&[0xec, 0x01][..], &[9u8; 32][..]].concat(),
    );
    plant_record(&h, &key0_record, &converted, Some(CONTEXT), &x_pub).await;
    let mut r = record(&h, &converted).await;
    r.key_type = vta_sdk::keys::KeyType::X25519;
    r.seed_id = Some(0);
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&converted), &r)
        .await
        .unwrap();
    let scope = removal_scope(
        &h.state.keys_ks,
        &did,
        Some(CONTEXT),
        &[(key0.clone(), key0_record.public_key.clone())],
        &[],
    )
    .await
    .unwrap();
    let ids: Vec<String> = scope
        .retire
        .iter()
        .map(|(_, _, r)| r.key_id.clone())
        .collect();
    assert!(ids.contains(&converted), "{ids:?}");
}

/// #3253 review: deleting a `did:webvh` leaves a tombstone of each derived
/// key's derivation path it deletes.
#[tokio::test]
async fn a_deleted_identitys_key_paths_are_tombstoned() {
    let h = H::new().await;
    let did = h.level_one().await;
    let (key0, key0_record) = first_key(&h, &did).await;
    let resolver = h.state.did_resolver.as_ref().unwrap();
    let deps = crate::operations::did_webvh::WebvhDeps::from_app_state(&h.state, resolver);
    crate::operations::did_webvh::delete_did_webvh(
        &deps,
        &crate::test_support::super_admin_claims(),
        &did,
        None,
        "test",
    )
    .await
    .expect("deleted");
    assert!(
        h.state
            .keys_ks
            .get_raw(crate::keys::store_key(&key0))
            .await
            .unwrap()
            .is_none()
    );
    let raw = crate::operations::key_custody::path_tombstone(
        &h.state.keys_ks,
        &key0_record.derivation_path,
    )
    .await
    .unwrap()
    .expect("the deleted identity's key path is tombstoned");
    let tombstone: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(tombstone["keyId"], json!(key0));
    assert_eq!(tombstone["publicKey"], json!(key0_record.public_key));
}

async fn import(
    h: &H,
    key_type: vta_keys::KeyType,
    bytes: &[u8],
    label: &str,
) -> Result<String, vti_common::error::AppError> {
    crate::operations::keys::import_key(
        &h.state.keys_ks,
        &h.state.imported_ks,
        &h.state.key_engine,
        &h.state.audit_sink,
        &crate::test_support::super_admin_claims(),
        crate::operations::keys::ImportKeyParams {
            key_type,
            private_key_bytes: bytes.to_vec(),
            label: Some(label.into()),
            context_id: Some(CONTEXT.into()),
            owner_handle: None,
        },
        "test",
    )
    .await
    .map(|r| r.key_id)
}

/// #3253 review: `keys/import` of a retired key's material is refused and
/// audited — as itself, as the X25519 key converted from it, and when only a
/// deleted record's tombstone remembers it.
#[tokio::test]
async fn importing_a_retired_keys_material_is_refused() {
    let h = H::new().await;
    let secret = [0x5au8; 32];
    let first = import(&h, vta_keys::KeyType::Ed25519, &secret, "imported-once")
        .await
        .expect("imported");
    let mut r = record(&h, &first).await;
    r.status = vta_sdk::keys::KeyStatus::Revoked;
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&first), &r)
        .await
        .unwrap();
    let again = import(&h, vta_keys::KeyType::Ed25519, &secret, "imported-again").await;
    assert!(
        matches!(again, Err(vti_common::error::AppError::Conflict(_))),
        "{again:?}"
    );
    let x = affinidi_crypto::ed25519::ed25519_private_to_x25519(&secret);
    let converted = import(&h, vta_keys::KeyType::X25519, &x, "imported-x").await;
    assert!(
        matches!(converted, Err(vti_common::error::AppError::Conflict(_))),
        "{converted:?}"
    );

    // Only a tombstone remembers the key.
    let other = [0x6bu8; 32];
    let public = {
        let sk = ed25519_dalek::SigningKey::from_bytes(&other);
        vta_sdk::did_key::ed25519_multibase_pubkey(&sk.verifying_key().to_bytes())
    };
    h.state
        .keys_ks
        .insert(
            format!(
                "{}m/26'/2'/1'/77'",
                crate::operations::key_custody::RETIRED_PATH_PREFIX
            ),
            &json!({ "keyId": "deleted-key", "publicKey": public }),
        )
        .await
        .unwrap();
    let tombstoned = import(&h, vta_keys::KeyType::Ed25519, &other, "imported-t").await;
    assert!(
        matches!(tombstoned, Err(vti_common::error::AppError::Conflict(_))),
        "{tombstoned:?}"
    );
    assert!(h.audit_text().await.contains("retired, revoked or deleted"));

    // Material no retired record holds still imports.
    import(
        &h,
        vta_keys::KeyType::Ed25519,
        &[0x7cu8; 32],
        "imported-fresh",
    )
    .await
    .expect("fresh material imports");
}

/// Revoke `key_id`'s record directly, as a concurrent retirement would.
async fn revoke_directly(h: &H, key_id: &str) {
    let mut r = record(h, key_id).await;
    r.status = vta_sdk::keys::KeyStatus::Revoked;
    h.state
        .keys_ks
        .insert(crate::keys::store_key(key_id), &r)
        .await
        .unwrap();
}

/// #3268 review, M1 (VTI-KEY-125): a revocation landing while
/// `keys/set-exportability` runs its checks is never overwritten by its stale
/// `active` copy — the write is conditional on the record as read.
#[tokio::test]
async fn a_revocation_during_set_exportability_is_never_overwritten() {
    use crate::operations::key_custody::test_hooks;
    let h = H::new().await;
    let id = import(
        &h,
        vta_keys::KeyType::Ed25519,
        &[0x11u8; 32],
        "exportability-race",
    )
    .await
    .expect("imported");
    let pause = test_hooks::arm("set-exportability", &id);
    let sa = crate::test_support::super_admin_claims();
    let set = crate::operations::keys::set_key_exportability(
        &h.state.keys_ks,
        &h.state.sessions_ks,
        &h.state.audit_sink,
        &sa,
        &id,
        false,
        "test",
    );
    let revoke = async {
        pause.reached.notified().await;
        revoke_directly(&h, &id).await;
        pause.go.notify_one();
    };
    let (out, ()) = tokio::join!(set, revoke);
    assert!(out.is_err(), "the stale write is refused: {out:?}");
    assert_eq!(
        record(&h, &id).await.status,
        vta_sdk::keys::KeyStatus::Revoked
    );
}

/// #3268 review, S4: `keys/revoke` writes `revoked` before it destroys an
/// imported secret. When its conditional write loses to a concurrent change,
/// nothing is destroyed — the record and its secret are as they were — and a
/// retry revokes it.
#[tokio::test]
async fn a_revoke_that_loses_its_race_destroys_nothing() {
    use crate::operations::key_custody::test_hooks;
    let h = H::new().await;
    let id = import(&h, vta_keys::KeyType::Ed25519, &[0x12u8; 32], "revoke-race")
        .await
        .expect("imported");
    let sa = crate::test_support::super_admin_claims();
    let revoke_once = || {
        crate::operations::keys::revoke_key(
            &h.state.keys_ks,
            &h.state.imported_ks,
            &h.state.audit_sink,
            &sa,
            &id,
            None,
            "test",
        )
    };
    let pause = test_hooks::arm("revoke", &id);
    let edit = async {
        pause.reached.notified().await;
        let mut r = record(&h, &id).await;
        r.label = Some("relabelled meanwhile".into());
        h.state
            .keys_ks
            .insert(crate::keys::store_key(&id), &r)
            .await
            .unwrap();
        pause.go.notify_one();
    };
    let (out, ()) = tokio::join!(revoke_once(), edit);
    assert!(out.is_err(), "the revocation lost its race: {out:?}");
    assert_eq!(
        record(&h, &id).await.status,
        vta_sdk::keys::KeyStatus::Active
    );
    assert!(
        h.state
            .imported_ks
            .prefix_iter_raw("")
            .await
            .unwrap()
            .iter()
            .any(|(k, _)| String::from_utf8_lossy(k).ends_with(&id)),
        "the secret is not destroyed for a revocation that did not happen"
    );
    revoke_once().await.expect("a retry revokes it");
    assert_eq!(
        record(&h, &id).await.status,
        vta_sdk::keys::KeyStatus::Revoked
    );
}

/// #3268 review, L1: an import whose material is retired between its two
/// checks is undone — record and secret — and answered with the refusal.
#[tokio::test]
async fn an_import_retired_between_its_checks_is_undone() {
    use crate::operations::key_custody::test_hooks;
    let h = H::new().await;
    let secret = [0x13u8; 32];
    let other = import(&h, vta_keys::KeyType::Ed25519, &secret, "held-elsewhere")
        .await
        .expect("imported");
    let pause = test_hooks::arm("import-recheck", "late-import");
    let retire = async {
        pause.reached.notified().await;
        revoke_directly(&h, &other).await;
        pause.go.notify_one();
    };
    let (out, ()) = tokio::join!(
        import(&h, vta_keys::KeyType::Ed25519, &secret, "late-import"),
        retire
    );
    assert!(
        matches!(out, Err(vti_common::error::AppError::Conflict(_))),
        "{out:?}"
    );
    assert!(
        h.state
            .keys_ks
            .get_raw(crate::keys::store_key("late-import"))
            .await
            .unwrap()
            .is_none(),
        "the import's record is undone"
    );
    assert!(
        !h.state
            .imported_ks
            .prefix_iter_raw("")
            .await
            .unwrap()
            .iter()
            .any(|(k, _)| String::from_utf8_lossy(k).ends_with("late-import")),
        "and its secret"
    );
}

/// #3268 review, L1: the undo removes only the record the import wrote. A
/// concurrent revocation of it lands first and is kept, never erased, and the
/// import still answers with the refusal.
#[tokio::test]
async fn an_import_undo_never_erases_a_concurrent_change() {
    use crate::operations::key_custody::test_hooks;
    let h = H::new().await;
    let secret = [0x14u8; 32];
    let other = import(&h, vta_keys::KeyType::Ed25519, &secret, "held-elsewhere-2")
        .await
        .expect("imported");
    let recheck = test_hooks::arm("import-recheck", "late-import-2");
    let undo = test_hooks::arm("import-undo", "late-import-2");
    let race = async {
        recheck.reached.notified().await;
        revoke_directly(&h, &other).await;
        recheck.go.notify_one();
        undo.reached.notified().await;
        revoke_directly(&h, "late-import-2").await;
        undo.go.notify_one();
    };
    let (out, ()) = tokio::join!(
        import(&h, vta_keys::KeyType::Ed25519, &secret, "late-import-2"),
        race
    );
    assert!(
        matches!(out, Err(vti_common::error::AppError::Conflict(_))),
        "{out:?}"
    );
    assert_eq!(
        record(&h, "late-import-2").await.status,
        vta_sdk::keys::KeyStatus::Revoked,
        "the concurrent revocation is kept"
    );
}

/// #3268 re-review, low 1 (VTI-KEY-125): a rename racing the undo of an
/// import of retired material does not leave the material in force under its
/// new name — the record now holding the import is revoked.
#[tokio::test]
async fn an_import_renamed_during_its_undo_is_revoked_under_its_new_name() {
    use crate::operations::key_custody::test_hooks;
    let h = H::new().await;
    let secret = [0x15u8; 32];
    let other = import(&h, vta_keys::KeyType::Ed25519, &secret, "held-elsewhere-3")
        .await
        .expect("imported");
    let recheck = test_hooks::arm("import-recheck", "late-import-3");
    let undo = test_hooks::arm("import-undo", "late-import-3");
    let race = async {
        recheck.reached.notified().await;
        revoke_directly(&h, &other).await;
        recheck.go.notify_one();
        undo.reached.notified().await;
        let mut moved = record(&h, "late-import-3").await;
        moved.key_id = "renamed-meanwhile".into();
        assert!(
            h.state
                .keys_ks
                .swap(
                    crate::keys::store_key("late-import-3"),
                    crate::keys::store_key("renamed-meanwhile"),
                    &moved,
                )
                .await
                .unwrap()
        );
        undo.go.notify_one();
    };
    let (out, ()) = tokio::join!(
        import(&h, vta_keys::KeyType::Ed25519, &secret, "late-import-3"),
        race
    );
    assert!(
        matches!(out, Err(vti_common::error::AppError::Conflict(_))),
        "{out:?}"
    );
    assert_eq!(
        record(&h, "renamed-meanwhile").await.status,
        vta_sdk::keys::KeyStatus::Revoked,
        "the renamed import is revoked, not left in force"
    );
}

/// Retire the record of `key_id`, optionally rewriting its public key as a
/// record written before #1743 spelled it.
async fn retire_record(h: &H, key_id: &str, public_key: Option<String>) {
    let mut r = record(h, key_id).await;
    r.status = vta_sdk::keys::KeyStatus::Revoked;
    if let Some(pk) = public_key {
        r.public_key = pk;
    }
    h.state
        .keys_ks
        .insert(crate::keys::store_key(key_id), &r)
        .await
        .unwrap();
}

fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*secret)).to_bytes()
}

/// #3253 re-review (VTI-KEY-125): the imported key is expanded too, so an
/// Ed25519 import is refused when a retired X25519 record holds the key
/// converted from it — the same secret, imported the other way round.
#[tokio::test]
async fn importing_the_ed25519_key_of_a_retired_converted_x25519_key_is_refused() {
    let h = H::new().await;
    let secret = [0x3cu8; 32];
    let x = affinidi_crypto::ed25519::ed25519_private_to_x25519(&secret);
    let held = import(&h, vta_keys::KeyType::X25519, &x, "converted-x")
        .await
        .expect("imported");
    retire_record(&h, &held, None).await;
    let ed = import(&h, vta_keys::KeyType::Ed25519, &secret, "the-ed25519-half").await;
    assert!(
        matches!(ed, Err(vti_common::error::AppError::Conflict(_))),
        "{ed:?}"
    );
}

/// #3253 re-review (VTI-KEY-125): a record written before #1743 holds a raw,
/// unprefixed 32-byte X25519 key. Read by its record's type, it is the same
/// material as the prefixed key an import computes, so the import is refused
/// — as the X25519 key itself and as the Ed25519 key it converts from.
#[tokio::test]
async fn a_pre_1743_raw_key_is_compared_by_its_records_type() {
    let h = H::new().await;
    let secret = [0x4du8; 32];
    let x = affinidi_crypto::ed25519::ed25519_private_to_x25519(&secret);
    let x_bytes: [u8; 32] = x.as_slice().try_into().unwrap();
    let held = import(&h, vta_keys::KeyType::X25519, &x, "legacy-raw-x")
        .await
        .expect("imported");
    let raw = multibase::encode(multibase::Base::Base58Btc, x25519_public(&x_bytes));
    retire_record(&h, &held, Some(raw)).await;
    let again = import(&h, vta_keys::KeyType::X25519, &x, "legacy-raw-x-again").await;
    assert!(
        matches!(again, Err(vti_common::error::AppError::Conflict(_))),
        "{again:?}"
    );
    let ed = import(&h, vta_keys::KeyType::Ed25519, &secret, "legacy-raw-ed").await;
    assert!(
        matches!(ed, Err(vti_common::error::AppError::Conflict(_))),
        "{ed:?}"
    );
}

/// #3253 re-review (VTI-KEY-125): an imported key's record deleted with its
/// identity or context (`key_custody::delete_key_record`) leaves a tombstone
/// of its material, since it has no derivation path to tombstone, and the
/// material is never imported again — nor the X25519 key converted from it.
#[tokio::test]
async fn a_deleted_imported_keys_material_is_never_imported_again() {
    let h = H::new().await;
    let secret = [0x2eu8; 32];
    let id = import(&h, vta_keys::KeyType::Ed25519, &secret, "deleted-imported")
        .await
        .expect("imported");
    let public = record(&h, &id).await.public_key;
    crate::operations::key_custody::delete_key_record(&h.state.keys_ks, &id)
        .await
        .expect("deleted");
    assert!(
        h.state
            .keys_ks
            .get_raw(crate::keys::store_key(&id))
            .await
            .unwrap()
            .is_none()
    );
    let tombstones = h
        .state
        .keys_ks
        .prefix_iter_raw(crate::operations::key_custody::RETIRED_MATERIAL_PREFIX)
        .await
        .unwrap();
    assert_eq!(tombstones.len(), 1);
    let tombstone: Value = serde_json::from_slice(&tombstones[0].1).unwrap();
    assert_eq!(tombstone["keyId"], json!(id));
    assert_eq!(tombstone["publicKey"], json!(public));
    let again = import(&h, vta_keys::KeyType::Ed25519, &secret, "deleted-imported").await;
    assert!(
        matches!(again, Err(vti_common::error::AppError::Conflict(_))),
        "{again:?}"
    );
    let x = affinidi_crypto::ed25519::ed25519_private_to_x25519(&secret);
    let converted = import(&h, vta_keys::KeyType::X25519, &x, "deleted-imported-x").await;
    assert!(
        matches!(converted, Err(vti_common::error::AppError::Conflict(_))),
        "{converted:?}"
    );
}

// `vta/dids/keys/retire` (key-roles step 10) shares this harness.
#[path = "dids_keys_retire_tests.rs"]
mod retire;

// `vta/dids/keys/revoke` (key-roles step 10c) shares this harness.
#[path = "dids_keys_revoke_tests.rs"]
mod revoke;

// The interim held-key guard (VTI-KEY-230, VTI-KEY-231, VTI-KEY-233) shares
// this harness.
#[path = "dids_held_key_guard_tests.rs"]
mod held;

/// VTI-ACL-074, VTI-ACL-075: deleting a `did:webvh` removes the ACL entry
/// naming it as a departure — what that entry wrote is suspended, never left
/// standing on an entry that is gone.
#[tokio::test]
async fn a_deleted_dids_entry_departs_and_suspends_what_it_wrote() {
    let h = H::new().await;
    let did = h.level_one().await;
    let writer = crate::acl::AclEntry::new(&did, crate::acl::Role::Admin, "seed")
        .with_contexts(vec![CONTEXT.into()]);
    crate::acl::store_acl_entry(&h.state.acl_ks, &writer)
        .await
        .unwrap();
    let dep = crate::acl::AclEntry::new("did:key:zWrittenByTheDid", crate::acl::Role::Admin, &did)
        .with_contexts(vec![CONTEXT.into()])
        .written_by(&writer);
    crate::acl::store_acl_entry(&h.state.acl_ks, &dep)
        .await
        .unwrap();
    let resolver = h.state.did_resolver.as_ref().unwrap();
    let deps = crate::operations::did_webvh::WebvhDeps::from_app_state(&h.state, resolver);
    crate::operations::did_webvh::delete_did_webvh(
        &deps,
        &crate::test_support::super_admin_claims(),
        &did,
        None,
        "test",
    )
    .await
    .expect("deleted");
    assert!(
        crate::acl::get_acl_entry(&h.state.acl_ks, &did)
            .await
            .unwrap()
            .is_none()
    );
    let dep = crate::acl::get_acl_entry(&h.state.acl_ks, "did:key:zWrittenByTheDid")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dep.suspension.expect("suspended").departed, did);
}
