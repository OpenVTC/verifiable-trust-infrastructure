//! `vta/dids/posture/set/1.0` and `vta/dids/create/1.5`'s `posture` end to
//! end through the handlers (`vta/dids/_shared/0.5` CONVENTIONS §21).

use affinidi_data_integrity::crypto_suites::CryptoSuite;
use affinidi_data_integrity::{DataIntegrityProof, prepare_sign_input};
use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
use ed25519_dalek::{Signer, SigningKey};
use multibase::Base;
use serde_json::{Value, json};
use trust_tasks_rs::Proof;
use vta_sdk::did_templates::PQ_HYBRID_ACCEPT;

use super::*;
use crate::acl::Role;
use crate::operations::did_webvh::key_role_append::read_head;

const CREATE: &str = "https://trusttasks.org/spec/vta/dids/create/1.3";
const CREATE_1_5: &str = "https://trusttasks.org/spec/vta/dids/create/1.5";
const POSTURE: &str = "https://trusttasks.org/spec/vta/dids/posture/set/1.0";
const POSTURE_1_1: &str = "https://trusttasks.org/spec/vta/dids/posture/set/1.1";
const UPDATE_1_3: &str = "https://trusttasks.org/spec/vta/dids/update/1.3";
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

    async fn call(&self, caller: &Caller, payload: Value) -> Value {
        body(
            &handle_posture_set(
                &self.state,
                &caller.auth,
                doc_with(&caller.auth.did, POSTURE, payload),
            )
            .await,
        )
    }

    /// The VTA's reply to `payload`, signed as the spine signs every reply.
    async fn signed_reply(&self, caller: &Caller, payload: Value) -> Value {
        let out = handle_posture_set(
            &self.state,
            &caller.auth,
            doc_with(&caller.auth.did, POSTURE, payload),
        )
        .await;
        body(&crate::trust_tasks::sign_response(&self.state, out).await)
    }

    /// Preview, hold, approve and apply `payload`; the applied response.
    async fn set(&self, caller: &Caller, payload: Value) -> Value {
        let b = self.call(caller, payload.clone()).await;
        let preview = b
            .pointer("/payload/expects/0/hint/preview")
            .or_else(|| b.pointer("/payload/preview"))
            .cloned()
            .unwrap_or_else(|| panic!("no preview: {b}"));
        let mut apply = payload;
        apply["previewId"] = preview["previewId"].clone();
        let held = self.call(caller, apply.clone()).await;
        if held["payload"]["expects"][0]["hint"]["challenge"].is_string() {
            self.approve(caller, &held).await;
        }
        let b = self.call(caller, apply).await;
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

    /// A level-2 identity with a DIDComm service; its DID.
    async fn with_didcomm(&self, caller: &Caller) -> String {
        let (did, _) = self.create(caller).await;
        let mut doc = self.document(&did).await;
        doc["service"] = json!([{
            "id": format!("{did}#didcomm"),
            "type": "DIDCommMessaging",
            "serviceEndpoint": [{ "uri": "did:web:mediator.example", "accept": ["didcomm/v2"] }],
        }]);
        let b = self.update(caller, &did, doc).await;
        assert_eq!(b["outcome"], "applied", "{b}");
        did
    }
}

fn accept(doc: &Value) -> Value {
    doc["service"][0]["serviceEndpoint"][0]["accept"].clone()
}

fn ops(preview: &Value) -> Vec<String> {
    preview["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["op"].as_str().unwrap().to_string())
        .collect()
}

/// CONVENTIONS §21.2 – §21.4, §21.7: `hybrid` mints the suite's keys this
/// build plans — the ML-KEM-1024 `messaging` key for the DIDComm service, the
/// attestation role keeping its ML-DSA key — and renders the `accept` list,
/// in one version; setting it again is a preview with no changes, and applying
/// that publishes nothing (conformance item 8).
#[tokio::test]
async fn hybrid_mints_the_suite_and_renders_the_accept_list_in_one_version() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.with_didcomm(&sa).await;
    let before = read_head(&h.state.webvh_ks, &did)
        .await
        .unwrap()
        .unwrap()
        .version_id;

    let b = h
        .call(
            &sa,
            json!({ "did": did, "posture": "hybrid", "dryRun": true }),
        )
        .await;
    let preview = &b["payload"]["preview"];
    let first = ops(preview);
    assert!(first.contains(&"addKey".to_string()), "{b}");
    assert!(first.contains(&"setServiceAccept".to_string()), "{b}");
    assert!(
        preview["warnings"]
            .as_array()
            .unwrap()
            .contains(&json!("cachedDocumentsSendClassical"))
    );

    let applied = h.set(&sa, json!({ "did": did, "posture": "hybrid" })).await;
    let after = applied["newVersionId"].as_str().unwrap().to_string();
    assert_ne!(after, before);
    let doc = h.document(&did).await;
    assert_eq!(accept(&doc), json!(["didcomm/v2", PQ_HYBRID_ACCEPT]));
    assert!(vta_key_roles::posture::reaches_pq_hybrid(&doc), "{doc}");

    // Again: nothing to do, nothing published.
    let b = h
        .call(
            &sa,
            json!({ "did": did, "posture": "hybrid", "dryRun": true }),
        )
        .await;
    assert_eq!(b["payload"]["preview"]["changes"], json!([]), "{b}");
    let b = h
        .call(
            &sa,
            json!({ "did": did, "posture": "hybrid", "previewId": "pv_0123456789abcdef0123456789abcdef" }),
        )
        .await;
    assert_eq!(b["payload"]["newVersionId"], json!(after), "{b}");
    assert!(h.audit_text().await.contains("did.posture.set"));

    // Down: the post-quantum keys are retired for good and the profile goes.
    let b = h
        .call(
            &sa,
            json!({ "did": did, "posture": "classical", "dryRun": true }),
        )
        .await;
    assert!(
        ops(&b["payload"]["preview"]).contains(&"retireKey".to_string()),
        "{b}"
    );
    assert!(
        b["payload"]["preview"]["warnings"]
            .as_array()
            .unwrap()
            .contains(&json!("keysRetiredForGood"))
    );
    h.set(&sa, json!({ "did": did, "posture": "classical" }))
        .await;
    let doc = h.document(&did).await;
    assert_eq!(accept(&doc), json!(["didcomm/v2"]));
    assert!(!vta_key_roles::posture::reaches_pq_hybrid(&doc));
}

/// CONVENTIONS §21.5: `pq` while the VTA's own identity cannot speak the
/// hybrid envelope is `vta/dids:ownIdentityClassical`.
#[tokio::test]
async fn pq_is_refused_while_the_own_identity_is_classical() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.with_didcomm(&sa).await;
    let b = h
        .call(&sa, json!({ "did": did, "posture": "pq", "dryRun": true }))
        .await;
    assert_eq!(code(&b), "vta/dids:ownIdentityClassical", "{b}");
}

/// A vault entry that signs as `did`.
fn persona_entry(did: &str) -> vti_common::vault::StoredVaultEntry {
    serde_json::from_value(json!({
        "entry": {
            "id": "persona-entry",
            "contextId": CONTEXT,
            "targets": [{ "kind": "web-origin", "origin": "https://rp.example" }],
            "label": "persona",
            "secretKind": "didSelfIssued",
            "tags": [],
            "createdAt": "2026-01-01T00:00:00Z",
            "updatedAt": "2026-01-01T00:00:00Z",
            "version": 1,
            "principalDid": did,
        },
        "secret": { "kind": "didSelfIssued", "did": did, "signingKeyId": format!("{did}#key-1") },
    }))
    .unwrap()
}

/// An identity a vault entry signs as is not moved to `pq`, whose single
/// classical proofs every recipient refuses, and may go `hybrid`; an archived
/// entry does not count.
#[tokio::test]
async fn pq_is_refused_for_an_identity_that_signs_through_the_vault() {
    use vti_common::vault::put_stored_vault_entry;
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.with_didcomm(&sa).await;
    let ask = |posture: &str| json!({ "did": did, "posture": posture, "dryRun": true });
    let mut stored = persona_entry(&did);
    put_stored_vault_entry(&h.state.vault_ks, &stored)
        .await
        .unwrap();

    let b = h.call(&sa, ask("pq")).await;
    assert_eq!(code(&b), "vta/dids:postureUnsupported", "{b}");
    let message = b["payload"]["message"].as_str().unwrap();
    assert!(message.contains("persona-entry"), "{b}");
    assert!(message.contains("`hybrid`"), "{b}");
    let b = h.call(&sa, ask("hybrid")).await;
    assert!(b["payload"]["preview"]["previewId"].is_string(), "{b}");

    stored.entry.archive("2026-01-02T00:00:00Z", None).unwrap();
    put_stored_vault_entry(&h.state.vault_ks, &stored)
        .await
        .unwrap();
    let b = h.call(&sa, ask("pq")).await;
    assert_eq!(code(&b), "vta/dids:ownIdentityClassical", "{b}");
}

/// The vault signs nothing as an identity whose document is `pq`, for an entry
/// added after the posture was set.
#[cfg(feature = "tsp")]
#[tokio::test]
async fn the_vault_does_not_sign_as_a_pq_identity() {
    use vti_common::vault::put_stored_vault_entry;
    let h = H::new().await;
    let sa = Caller::super_admin();
    // An own identity that speaks the hybrid envelope can reach a `pq` one.
    let (own, _held) = h.own_with_tsp(&sa, true).await;
    h.set(&sa, json!({ "did": own, "posture": "hybrid" })).await;
    let did = h.with_didcomm(&sa).await;
    put_stored_vault_entry(&h.state.vault_ks, &persona_entry(&did))
        .await
        .unwrap();
    let sign = || async {
        let envelope = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": "https://trusttasks.org/spec/acl/list/0.3",
            "issuer": did,
            "recipient": "did:web:rp.example",
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": {},
        });
        body(
            &super::super::vault::handle_sign_trust_task(
                &h.state,
                &sa.auth,
                doc_with(
                    &sa.auth.did,
                    "https://trusttasks.org/spec/vault/sign-trust-task/0.2",
                    json!({ "entryId": "persona-entry", "unsignedEnvelope": envelope }),
                ),
            )
            .await,
        )
    };

    h.set(&sa, json!({ "did": did, "posture": "hybrid" })).await;
    let b = sign().await;
    assert!(
        b["payload"]["signedEnvelope"]["proof"].is_object(),
        "one proof as a hybrid identity: {b}"
    );

    // The entry is not there when the posture is set.
    vti_common::vault::delete_vault_entry(&h.state.vault_ks, "persona-entry")
        .await
        .unwrap();
    h.set(&sa, json!({ "did": did, "posture": "pq" })).await;
    put_stored_vault_entry(&h.state.vault_ks, &persona_entry(&did))
        .await
        .unwrap();
    let b = sign().await;
    assert_eq!(code(&b), "taskFailed", "{b}");
    let message = b["payload"]["message"].as_str().unwrap();
    assert!(message.contains("policyDeny"), "{b}");
    assert!(message.contains("`pq` identity"), "{b}");
    assert!(h.audit_text().await.contains("policyDeny pq-principal"));
}

/// CONVENTIONS §21.3, §21.6; keys/_shared/0.5 §10: `hybrid` on an identity
/// with a TSP service mints its `mlkem768x25519` `messaging` key, publishes it
/// as a `Multikey` under `keyAgreement` and names it in the service's
/// `encryptionKey`; the context's secrets carry its seed, typed and unprefixed,
/// with the operational ML-DSA-65 key beside it; `classical` retires it and
/// drops the member.
#[tokio::test]
async fn a_tsp_service_gets_the_mlkem768x25519_key_and_its_secret_is_provisioned() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let mut doc = h.document(&did).await;
    doc["service"] = json!([{
        "id": format!("{did}#tsp"),
        "type": "TSPTransport",
        "serviceEndpoint": "did:web:mediator.example",
    }]);
    let b = h.update(&sa, &did, doc).await;
    assert_eq!(b["outcome"], "applied", "{b}");

    h.set(&sa, json!({ "did": did, "posture": "hybrid" })).await;
    let doc = h.document(&did).await;
    let tsp_key = vta_key_roles::posture::tsp_key_id(&doc).expect("a TSP key");
    assert_eq!(doc["service"][0]["encryptionKey"], json!(tsp_key), "{doc}");
    let vm = doc["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vm| vm["id"] == json!(tsp_key))
        .unwrap()
        .clone();
    assert_eq!(vm["type"], "Multikey");
    let published = vm["publicKeyMultibase"].as_str().unwrap().to_string();
    assert_eq!(
        vta_sdk::keys::KeyType::from_public_multibase(&published),
        Some(vta_sdk::keys::KeyType::MlKem768X25519)
    );
    if vta_key_roles::posture::PLAN_OPERATIONAL_ML_DSA {
        assert_eq!(doc["cryptoPosture"], "hybrid", "{doc}");
    }

    // The secrets a service operating the context fetches
    // (vta/contexts/secrets/1.0): the TSP seed under its own key type.
    let mut ctx = crate::contexts::get_context(&h.state.contexts_ks, CONTEXT)
        .await
        .unwrap()
        .unwrap();
    ctx.did = Some(did.clone());
    crate::contexts::store_context(&h.state.contexts_ks, &ctx)
        .await
        .unwrap();
    let deps = crate::operations::export::ExportDeps {
        approvers: Some(&h.state.approvers),
        keys_ks: &h.state.keys_ks,
        contexts_ks: &h.state.contexts_ks,
        imported_ks: &h.state.imported_ks,
        audit: &h.state.audit_sink,
        acl_ks: &h.state.acl_ks,
        plans_ks: &h.state.dids_plans_ks,
        #[cfg(feature = "webvh")]
        webvh_ks: &h.state.webvh_ks,
        webs_ks: &h.state.webs_ks,
        engine: &h.state.key_engine,
    };
    let bundle = crate::operations::export::build_did_secrets_bundle(
        &deps,
        &sa.auth,
        CONTEXT,
        crate::operations::keys::ExportChannel::EndToEnd("didcomm"),
    )
    .await
    .unwrap();
    let entry = bundle
        .secrets
        .iter()
        .find(|e| e.key_id == tsp_key)
        .expect("the TSP key's secret");
    assert_eq!(entry.key_type, vta_sdk::keys::KeyType::MlKem768X25519);
    assert!(entry.private_key_multibase.starts_with('u'));
    let (_, seed) = multibase::decode(&entry.private_key_multibase).unwrap();
    assert_eq!(seed.len(), 32);
    let secret =
        affinidi_tdk::secrets_resolver::secrets::Secret::from_mlkem768_x25519_seed(None, &seed)
            .unwrap();
    assert_eq!(secret.get_public_keymultibase().unwrap(), published);
    if vta_key_roles::posture::PLAN_OPERATIONAL_ML_DSA {
        assert!(
            bundle
                .secrets
                .iter()
                .any(|e| e.key_type == vta_sdk::keys::KeyType::MlDsa65),
            "the operational ML-DSA-65 key is provisioned for TSP signing"
        );
    }
    let wire = serde_json::to_value(
        vta_sdk::protocols::context_management::secrets::ContextSecretsResultBody::from(bundle),
    )
    .unwrap();
    assert!(
        wire["secrets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["keyType"] == "mlkem768x25519"),
        "{wire}"
    );

    // Down: retired for good, and the member that named it goes. The secrets
    // were just released, so the DID is held elsewhere and the break is
    // acknowledged (VTI-KEY-233).
    h.set(
        &sa,
        json!({
            "did": did,
            "posture": "classical",
            "ext": { "org.openvtc.holder-break": { "acknowledge": true } },
        }),
    )
    .await;
    let doc = h.document(&did).await;
    assert!(vta_key_roles::posture::tsp_key_id(&doc).is_none(), "{doc}");
    assert!(doc["service"][0].get("encryptionKey").is_none(), "{doc}");
}

/// keys/_shared/0.5 §10 end to end: a managed identity raised to `hybrid`
/// publishes an `mlkem768x25519` TSP key; the holder loads the secrets
/// `vta/contexts/secrets` releases through `vta_sdk::did_key::
/// secrets_from_bundle` (what `vti-witness`, `vti-voting-service`, the SDK's
/// bundle sessions and `vta-hcp-client` run), and a peer on the messaging SDK
/// seals TSP to it — hybrid, since the document names the key — which the
/// holder's session opens. Before, the holder could not load the seed, and a
/// message a 0.59 peer sealed to it could not be opened.
#[cfg(feature = "tsp")]
#[tokio::test]
async fn a_peer_seals_hybrid_tsp_to_a_raised_identity_and_its_holder_opens_it() {
    use affinidi_tdk::common::TDKSharedState;
    use affinidi_tdk::common::config::TDKConfig;
    use affinidi_tdk::messaging::ATM;
    use affinidi_tdk::messaging::config::ATMConfig;
    use affinidi_tdk::messaging::profiles::ATMProfile;
    use affinidi_tdk::secrets_resolver::SecretsResolver as _;
    use affinidi_tdk::secrets_resolver::secrets::KeyType as ResolverKeyType;
    use affinidi_tdk::tsp::message::direct::{self, DecryptionKey, VerifyingKey};

    const MEDIATOR: &str = "did:key:z6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv";

    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let mut doc = h.document(&did).await;
    doc["service"] = json!([{
        "id": format!("{did}#tsp"),
        "type": "TSPTransport",
        "serviceEndpoint": "did:web:mediator.example",
    }]);
    assert_eq!(h.update(&sa, &did, doc).await["outcome"], "applied");
    h.set(&sa, json!({ "did": did, "posture": "hybrid" })).await;
    let doc = h.document(&did).await;
    let tsp_key = vta_key_roles::posture::tsp_key_id(&doc).expect("a TSP key");

    // What the holder fetches: the context's secrets.
    let mut ctx = crate::contexts::get_context(&h.state.contexts_ks, CONTEXT)
        .await
        .unwrap()
        .unwrap();
    ctx.did = Some(did.clone());
    crate::contexts::store_context(&h.state.contexts_ks, &ctx)
        .await
        .unwrap();
    let deps = crate::operations::export::ExportDeps {
        approvers: Some(&h.state.approvers),
        keys_ks: &h.state.keys_ks,
        contexts_ks: &h.state.contexts_ks,
        imported_ks: &h.state.imported_ks,
        audit: &h.state.audit_sink,
        acl_ks: &h.state.acl_ks,
        plans_ks: &h.state.dids_plans_ks,
        #[cfg(feature = "webvh")]
        webvh_ks: &h.state.webvh_ks,
        webs_ks: &h.state.webs_ks,
        engine: &h.state.key_engine,
    };
    let bundle = crate::operations::export::build_did_secrets_bundle(
        &deps,
        &sa.auth,
        CONTEXT,
        crate::operations::keys::ExportChannel::EndToEnd("didcomm"),
    )
    .await
    .unwrap();

    // The holder's load path.
    let secrets = vta_sdk::did_key::secrets_from_bundle(&bundle).expect("the bundle loads");
    let hybrid = secrets
        .iter()
        .find(|s| s.id == tsp_key)
        .expect("the TSP key is loaded under the id the document names")
        .clone();
    assert_eq!(hybrid.get_key_type(), ResolverKeyType::MlKem768X25519);
    let hybrid_seed: [u8; 32] = hybrid.get_private_bytes().try_into().unwrap();

    // A party whose resolver knows the raised document and resolves did:key
    // locally; its session holds `secrets`.
    let host_doc: affinidi_tdk::did_common::Document = serde_json::from_value(doc).unwrap();
    let session = |own: String, secrets: Vec<affinidi_tdk::secrets_resolver::secrets::Secret>| {
        let did = did.clone();
        let host_doc = host_doc.clone();
        async move {
            let mut resolver = DIDCacheClient::new(
                DIDCacheConfigBuilder::default()
                    .with_max_did_size_in_bytes(vta_sdk::resolver::MAX_RESOLVABLE_DID_BYTES)
                    .build(),
            )
            .await
            .unwrap();
            resolver.add_did_document(&did, host_doc).await;
            let tdk = TDKSharedState::new(
                TDKConfig::builder()
                    .with_load_environment(false)
                    .with_did_resolver(resolver)
                    .build()
                    .unwrap(),
            )
            .await
            .unwrap();
            for secret in secrets {
                tdk.secrets_resolver().insert(secret).await;
            }
            // Opening is under test here, not the §7.2.2 relationship gate.
            let atm = ATM::new(
                ATMConfig::builder()
                    .with_tsp_relationship_gating(false)
                    .build()
                    .unwrap(),
                std::sync::Arc::new(tdk),
            )
            .await
            .unwrap();
            let profile = std::sync::Arc::new(
                ATMProfile::new(&atm, None, own, Some(MEDIATOR.to_string()))
                    .await
                    .unwrap(),
            );
            (atm, profile)
        }
    };

    let peer_sk = SigningKey::from_bytes(&[42u8; 32]);
    let (peer_did, _) = did_key(&peer_sk);
    let peer_secrets = vta_sdk::did_key::secrets_from_did_key(&peer_did, &[42u8; 32]).unwrap();
    let (peer_atm, peer) = session(
        peer_did.clone(),
        vec![peer_secrets.signing, peer_secrets.key_agreement],
    )
    .await;
    let (host_atm, host) = session(did.clone(), secrets).await;

    let wire = peer_atm
        .tsp()
        .pack(&peer, &did, b"sealed to the hybrid key")
        .await
        .expect("the peer seals");
    let (payload, sender) = host_atm
        .tsp()
        .unpack_bytes(&host, &wire)
        .await
        .expect("the holder opens it");
    assert_eq!(payload, b"sealed to the hybrid key");
    assert_eq!(sender, peer_did);

    // Sealed to the hybrid KEM: the X-Wing seed alone opens it.
    let peer_public = peer_sk.verifying_key().to_bytes();
    let (_, opened) = direct::unpack_trying(
        &wire,
        &[DecryptionKey::MlKem768X25519(&hybrid_seed)],
        VerifyingKey::Ed25519(&peer_public),
        false,
    )
    .expect("the X-Wing key opens it");
    assert!(opened.is_post_quantum());
}

/// Conformance item 3: a single-key (level-1) identity asked for `hybrid` is
/// `vta/dids:postureUnsupported`, naming the raise to run first; nothing is
/// minted.
#[tokio::test]
async fn a_level_one_identity_is_posture_unsupported_naming_the_raise() {
    use crate::operations::did_webvh::{
        CreateDidWebvhDeps, CreateDidWebvhParams, create_did_webvh,
    };
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = {
        let config = h.state.config.read().await;
        let resolver = h.state.did_resolver.as_ref().unwrap();
        let deps = CreateDidWebvhDeps::from_app_state(&h.state, &config, resolver);
        create_did_webvh(
            &deps,
            &sa.auth,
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
    };
    let b = h
        .call(
            &sa,
            json!({ "did": did, "posture": "hybrid", "dryRun": true }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:postureUnsupported", "{b}");
    assert!(
        b["payload"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("dids upgrade")),
        "{b}"
    );
}

/// CONVENTIONS §21.5: under `[crypto] posture = "pq"` a request with no
/// verifying ML-DSA proof is `vta/dids:pqRequired`.
#[tokio::test]
async fn an_own_pq_posture_refuses_a_classical_request_pq_required() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    h.state.config.write().await.crypto.posture =
        Some(vti_common::config::CryptoPostureSetting::Pq);
    let b = h
        .call(
            &sa,
            json!({ "did": did, "posture": "hybrid", "dryRun": true }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:pqRequired", "{b}");
}

/// CONVENTIONS §21.5: a `pq` VTA accepts a request that carries a proof set
/// with an ML-DSA member that verifies — here from a post-quantum did:peer
/// operator (`pnm auth upgrade-pq`) — and still refuses that same operator's
/// request signed with its Ed25519 key alone.
#[tokio::test]
async fn an_own_pq_posture_accepts_a_request_with_a_verifying_ml_dsa_proof_set() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    h.state.config.write().await.crypto.posture =
        Some(vti_common::config::CryptoPostureSetting::Pq);
    let peer = vta_sdk::did_peer::mint_pq_client_peer(Some("did:web:mediator.example")).unwrap();
    let auth = auth_as(&peer.did, Role::Admin, &[]);
    let payload = json!({ "did": did, "posture": "hybrid", "dryRun": true });

    let send = |key: vta_sdk::trust_task_sign::HolderKey| {
        let state = h.state.clone();
        let auth = auth.clone();
        let mut doc = doc_with(&peer.did, POSTURE, payload.clone());
        async move {
            vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &key)
                .await
                .unwrap();
            let received = std::sync::Arc::new(serde_json::to_value(&doc).unwrap());
            body(
                &crate::trust_tasks::received::scope(
                    received,
                    handle_posture_set(&state, &auth, doc),
                )
                .await,
            )
        }
    };

    let hybrid = send(vta_sdk::did_peer::pq_client_holder_key(&peer).unwrap()).await;
    assert_ne!(code(&hybrid), "vta/dids:pqRequired", "{hybrid}");
    assert!(
        hybrid.pointer("/payload/preview").is_some()
            || hybrid.pointer("/payload/expects/0/hint/preview").is_some(),
        "a dry run answers its preview: {hybrid}"
    );

    let ed = peer
        .trust_task_signing_key()
        .expect("the peer's Ed25519 key");
    let classical = vta_sdk::trust_task_sign::HolderKey::new(
        ed.key_id.clone(),
        ed.private_key_multibase.clone(),
    )
    .unwrap();
    let refused = send(classical).await;
    assert_eq!(code(&refused), "vta/dids:pqRequired", "{refused}");
}

/// Only a super-admin sets a posture.
#[tokio::test]
async fn a_context_admin_is_denied() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let b = h
        .call(
            &Caller::context_admin(),
            json!({ "did": did, "posture": "hybrid", "dryRun": true }),
        )
        .await;
    assert!(
        code(&b).contains("permission") || b.to_string().contains("super-admin"),
        "{b}"
    );
}

/// `vta/dids/create/1.5`: `posture: hybrid` mints the suite's keys with the
/// layout and renders the accept lists in the first version.
#[tokio::test]
async fn create_1_5_starts_an_identity_hybrid() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let payload = json!({
        "contextId": CONTEXT,
        "method": "webvh",
        "template": "vtc-key-roles",
        "templateVars": {
            "URL": "https://vtc.example",
            "SERVICE_DIDCOMM": {
                "id": "{DID}#didcomm",
                "type": "DIDCommMessaging",
                "serviceEndpoint": [{ "uri": "did:web:mediator.example", "accept": ["didcomm/v2"] }],
            },
        },
        "assuranceLevel": 2,
        "posture": "hybrid",
        "methodParameters": { "url": "https://vtc.example/" },
        "dryRun": true,
    });
    let b = body(
        &super::super::dids_create::handle_create(
            &h.state,
            &sa.auth,
            doc_with(&sa.auth.did, CREATE_1_5, payload),
        )
        .await,
    );
    let doc = &b["payload"]["preview"]["document"];
    assert!(doc.is_object(), "{b}");
    let has_didcomm = doc["service"]
        .as_array()
        .is_some_and(|s| s.iter().any(|s| s["type"] == "DIDCommMessaging"));
    if has_didcomm {
        assert!(vta_key_roles::posture::reaches_pq_hybrid(doc), "{doc}");
    }
}

/// `pnm did-mgmt dids posture`'s flow: the dry run's plan is applied by its
/// `previewId`, held for the step-up, and the same request then applies it.
#[tokio::test]
async fn a_dry_runs_plan_is_applied_by_its_preview_id() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.with_didcomm(&sa).await;
    let b = h
        .call(
            &sa,
            json!({ "did": did, "posture": "hybrid", "dryRun": true }),
        )
        .await;
    let preview_id = b["payload"]["preview"]["previewId"].clone();
    let apply = json!({ "did": did, "posture": "hybrid", "previewId": preview_id });
    let held = h.call(&sa, apply.clone()).await;
    if held["payload"]["expects"][0]["hint"]["challenge"].is_string() {
        h.approve(&sa, &held).await;
    }
    let b = h.call(&sa, apply).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
    // The whole suite is published (the operational ML-DSA-65 key with it),
    // so the document declares the posture (CONVENTIONS §21.1).
    assert_eq!(b["payload"]["posture"], "hybrid", "{b}");
    let doc = h.document(&did).await;
    assert_eq!(doc["cryptoPosture"], "hybrid", "{doc}");
    assert!(vta_key_roles::posture::reaches_pq_hybrid(&doc), "{doc}");
}

/// The method `doc` lists under `authentication` whose key's multibase
/// starts with `multibase_prefix`.
fn authentication_vm(doc: &Value, multibase_prefix: &str) -> String {
    let ids: Vec<&str> = doc["authentication"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    doc["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vm| {
            ids.contains(&vm["id"].as_str().unwrap())
                && vm["publicKeyMultibase"]
                    .as_str()
                    .is_some_and(|m| m.starts_with(multibase_prefix))
        })
        .unwrap_or_else(|| panic!("no {multibase_prefix} authentication key: {doc}"))["id"]
        .as_str()
        .unwrap()
        .to_string()
}

/// A verifier that is not itself `hybrid` or `pq` accepts a single Ed25519
/// proof from a `hybrid` DID, although the DID publishes an ML-DSA-65 key
/// under `authentication`; and a `classical` VTA's replies keep one proof.
///
/// This holds because the VTA here is `classical`: its row of
/// `vta/dids/_shared/0.5` §21.5 is "as today". It is not a limit on the key.
/// VTI-KEY-223 puts it in `operational` "wherever it signs messages or Trust
/// Task requests and replies", and by §21.5 a `hybrid` identity signs its
/// requests with "a proof set: Ed25519 and ML-DSA-65", while a `hybrid`
/// verifier "requires the ML-DSA proof wherever the signer publishes an
/// ML-DSA key". `verify_trust_task_proof_value` does not look at the
/// verifier's posture yet; once it does, this test stays as the `classical`
/// case.
#[tokio::test]
async fn a_hybrid_dids_ed25519_trust_task_requests_are_accepted_and_replies_unchanged() {
    use affinidi_data_integrity::DataIntegrityProof;
    use affinidi_data_integrity::SignOptions;

    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.with_didcomm(&sa).await;
    let before = h
        .signed_reply(
            &sa,
            json!({ "did": did, "posture": "classical", "dryRun": true }),
        )
        .await;
    h.set(&sa, json!({ "did": did, "posture": "hybrid" })).await;
    let doc = h.document(&did).await;
    assert_eq!(doc["cryptoPosture"], "hybrid", "{doc}");
    let ed_vm = authentication_vm(&doc, "z6Mk");
    // An ML-DSA-65 key published beside it, for TSP.
    let pq_vm = doc["authentication"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .find(|id| *id != ed_vm)
        .unwrap_or_else(|| panic!("no ML-DSA-65 authentication key: {doc}"));
    let pq = doc["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vm| vm["id"] == *pq_vm)
        .unwrap();
    assert!(
        matches!(
            vta_sdk::keys::KeyType::from_public_multibase(
                pq["publicKeyMultibase"].as_str().unwrap()
            ),
            Some(vta_sdk::keys::KeyType::MlDsa65)
        ),
        "{pq}"
    );

    // The DID's Ed25519 operational key signs a Trust Task request alone.
    let record: vta_sdk::keys::KeyRecord = h
        .state
        .keys_ks
        .get(crate::keys::store_key(&ed_vm))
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
    let seed: [u8; 32] = *key.ed25519_signing_key_bytes().unwrap();
    let secret = affinidi_tdk::secrets_resolver::secrets::Secret::generate_ed25519(
        Some(&ed_vm),
        Some(&seed),
    );
    let mut request = serde_json::to_value(doc_with(
        &did,
        "https://trusttasks.org/spec/vta/dids/keys/list/1.2",
        json!({ "did": did }),
    ))
    .unwrap();
    let proof = DataIntegrityProof::sign(
        &request,
        &secret,
        SignOptions::new().with_proof_purpose("authentication"),
    )
    .await
    .unwrap();
    request["proof"] = serde_json::to_value(&proof).unwrap();

    let mut cache = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .unwrap();
    cache
        .add_did_document(&did, serde_json::from_value(doc.clone()).unwrap())
        .await;
    let resolver = vti_common::auth::TrustTaskVmResolver::new(cache);
    let signer = vti_common::auth::verify_trust_task_issuer(&request, &resolver)
        .await
        .expect("a single Ed25519 proof from a hybrid DID is accepted");
    assert_eq!(signer, did);

    // The VTA's replies: one Ed25519 proof, as before the change.
    let after = h
        .signed_reply(
            &sa,
            json!({ "did": did, "posture": "hybrid", "dryRun": true }),
        )
        .await;
    for reply in [&before, &after] {
        let proof = &reply["proof"];
        assert!(proof.is_object(), "one proof, not a set: {reply}");
        assert_eq!(proof["cryptosuite"], "eddsa-jcs-2022", "{reply}");
    }
    assert_eq!(
        before["proof"]["verificationMethod"], after["proof"]["verificationMethod"],
        "the same signing key"
    );
}

/// VTI-KEY-228 (`operations::did_webvh::holder_guard`): raising the posture of
/// a DID held outside this VTA publishes keys its holder has never had, so it
/// is refused at the preview and at the apply, minting and publishing nothing,
/// unless the holder break is acknowledged — in the form of the request's
/// version — and audited; on the mediator's DID whatever the acknowledgement.
/// Once the keys are published, setting the same posture again is not refused.
#[tokio::test]
async fn vti_key_228_raising_a_held_dids_posture_needs_the_acknowledgement() {
    use crate::operations::did_webvh::holder_guard::Family;
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.with_didcomm(&sa).await;
    let raise = json!({ "did": did, "posture": "hybrid" });
    let with = |extra: Value| {
        let mut p = raise.clone();
        p.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        p
    };
    let typed = |p: Value| async {
        body(&handle_posture_set(&h.state, &sa.auth, doc_with(&sa.auth.did, POSTURE_1_1, p)).await)
    };
    // Previewed before the keys left the VTA: the apply is held to it too.
    let b = h.call(&sa, with(json!({ "dryRun": true }))).await;
    let stale = b["payload"]["preview"]["previewId"].clone();
    assert!(stale.is_string(), "{b}");
    crate::operations::collection::mark_provisioned(&h.state.collection_ks, &did)
        .await
        .unwrap();
    let before = h.document(&did).await;

    for refused in [json!({ "dryRun": true }), json!({ "previewId": stale })] {
        let b = h.call(&sa, with(refused)).await;
        assert_eq!(code(&b), "taskFailed", "{b}");
        let message = b["payload"]["message"].as_str().unwrap();
        for part in [
            &format!("{}:", Family::Dids.held_elsewhere()) as &str,
            "a new mldsa65 key in `operational`",
            "a new mlkem1024 key in `messaging`",
            "VTI-KEY-228",
        ] {
            assert!(message.contains(part), "{part}: {b}");
        }
        // Only a key the holder uses; `attestation` never leaves the VTA.
        assert!(!message.contains("`attestation`"), "{b}");
    }
    let b = typed(with(json!({ "dryRun": true }))).await;
    assert_eq!(code(&b), Family::Dids.held_elsewhere(), "{b}");
    assert_eq!(
        b["payload"]["details"]["holders"][0]["kind"], "provisioned",
        "{b}"
    );
    assert!(
        b["payload"]["details"]["safeSequence"]
            .as_str()
            .unwrap()
            .contains("Leave the posture as it is"),
        "{b}"
    );
    assert_eq!(h.document(&did).await, before, "nothing was published");
    assert!(!h.audit_text().await.contains("did.keys.holder_break"));

    let b = typed(with(
        json!({ "dryRun": true, "acknowledgeHolderBreak": true }),
    ))
    .await;
    assert!(b["payload"]["preview"].is_object(), "{b}");
    let acknowledged = with(json!({ "ext": {
        "org.openvtc.holder-break": { "acknowledge": true }
    } }));
    h.state.config.write().await.messaging =
        Some(serde_json::from_value(json!({ "mediator_did": did })).unwrap());
    let b = h.call(&sa, acknowledged.clone()).await;
    assert!(
        b["payload"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains(&format!("{}:", Family::Dids.would_strand_transport())),
        "{b}"
    );
    h.state.config.write().await.messaging = None;

    h.set(&sa, acknowledged).await;
    assert_eq!(h.document(&did).await["cryptoPosture"], "hybrid");
    assert!(h.audit_text().await.contains("did.keys.holder_break"));
    let b = h.call(&sa, with(json!({ "dryRun": true }))).await;
    assert!(b["payload"]["preview"].is_object(), "nothing to mint: {b}");
}

/// VTI-KEY-233, VTI-KEY-231 (`operations::did_webvh::holder_guard`):
/// lowering the posture of a DID held outside this VTA retires the key its
/// holder decrypts with, so it is refused unless acknowledged
/// (`ext["org.openvtc.holder-break"]`), audited when it is; on the mediator's
/// DID it is refused whatever the acknowledgement.
#[tokio::test]
async fn vti_key_233_lowering_a_held_dids_posture_needs_the_acknowledgement() {
    use crate::operations::did_webvh::holder_guard::Family;
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.with_didcomm(&sa).await;
    h.set(&sa, json!({ "did": did, "posture": "hybrid" })).await;
    crate::operations::collection::mark_provisioned(&h.state.collection_ks, &did)
        .await
        .unwrap();

    let lower = json!({ "did": did, "posture": "classical", "dryRun": true });
    let b = h.call(&sa, lower.clone()).await;
    assert_eq!(code(&b), "taskFailed", "{b}");
    assert_eq!(b["payload"]["details"]["reason"], "conflict", "{b}");
    let message = b["payload"]["message"].as_str().unwrap();
    assert!(
        message.contains(&format!("{}:", Family::Dids.held_elsewhere())),
        "{b}"
    );

    let mut acknowledged = lower.clone();
    acknowledged["ext"] = json!({ "org.openvtc.holder-break": { "acknowledge": true } });
    let b = h.call(&sa, acknowledged.clone()).await;
    assert!(b["payload"]["preview"].is_object(), "{b}");
    assert!(
        !h.audit_text().await.contains("did.keys.holder_break"),
        "a dry run breaks nothing"
    );

    h.state.config.write().await.messaging =
        Some(serde_json::from_value(json!({ "mediator_did": did })).unwrap());
    let b = h.call(&sa, acknowledged).await;
    assert!(
        b["payload"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains(&format!("{}:", Family::Dids.would_strand_transport())),
        "{b}"
    );
}

impl H {
    /// A level-2 identity with a TSP and a DIDComm service, made this VTA's
    /// own (`[crypto]` advertising the hybrid profile as given), with a
    /// shared resolver of its own secrets standing in for the one boot
    /// installs; its DID and that resolver.
    async fn own_with_tsp(
        &self,
        caller: &Caller,
        pq_hybrid: bool,
    ) -> (
        String,
        affinidi_tdk::secrets_resolver::ThreadedSecretsResolver,
    ) {
        let (did, _) = self.create(caller).await;
        let mut doc = self.document(&did).await;
        doc["service"] = json!([
            {
                "id": format!("{did}#tsp"),
                "type": "TSPTransport",
                "serviceEndpoint": "did:web:mediator.example",
            },
            {
                "id": format!("{did}#didcomm"),
                "type": "DIDCommMessaging",
                "serviceEndpoint": [{ "uri": "did:web:mediator.example", "accept": ["didcomm/v2"] }],
            },
        ]);
        let b = self.update(caller, &did, doc).await;
        assert_eq!(b["outcome"], "applied", "{b}");
        let mut config = self.state.config.write().await;
        config.vta_did = Some(did.clone());
        config.crypto.pq_hybrid_didcomm = pq_hybrid;
        drop(config);
        let (resolver, _) =
            affinidi_tdk::secrets_resolver::ThreadedSecretsResolver::new(None).await;
        self.state.didcomm_bridge.set_document_signer(
            std::sync::Arc::new(resolver.clone()),
            format!("{did}#unused"),
        );
        (did, resolver)
    }
}

/// The ids `doc` lists under `relationship`.
fn listed(doc: &Value, relationship: &str) -> Vec<String> {
    doc[relationship]
        .as_array()
        .unwrap_or_else(|| panic!("{relationship}: {doc}"))
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

/// The first id `doc` lists under `relationship` whose key is `key_type`.
fn listed_of_type(doc: &Value, relationship: &str, key_type: vta_sdk::keys::KeyType) -> String {
    listed(doc, relationship)
        .into_iter()
        .find(|id| {
            doc["verificationMethod"]
                .as_array()
                .unwrap()
                .iter()
                .find(|m| m["id"] == json!(id))
                .and_then(|m| m["publicKeyMultibase"].as_str())
                .and_then(vta_sdk::keys::KeyType::from_public_multibase)
                .is_some_and(|t| t == key_type)
        })
        .unwrap_or_else(|| panic!("no {key_type} key under {relationship}: {doc}"))
}

/// The VTA's own identity moves from classical to hybrid in place: the entry
/// only adds keys, so the keys the running VTA signs and decrypts with stay
/// first in their roles, and once it applies the VTA holds the secrets of
/// the post-quantum keys it published — the ML-KEM-1024 key that opens the
/// hybrid DIDComm envelope, and the ML-DSA-65 and `mlkem768x25519` keys its
/// messaging SDK signs and opens TSP with. A switch to the stored document,
/// as boot runs it, loads the TSP keys again.
#[tokio::test]
async fn the_vtas_own_identity_moves_to_hybrid_in_place_and_holds_its_new_keys() {
    use affinidi_tdk::secrets_resolver::SecretsResolver as _;
    use affinidi_tdk::secrets_resolver::secrets::KeyType as SecretKeyType;
    use vta_sdk::keys::KeyType;

    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, own) = h.own_with_tsp(&sa, true).await;
    // Classical: no post-quantum key to sign a DIDComm reply with (VTI-KEY-152).
    assert!(
        crate::self_keys::pq_authentication_key(&did, Some(&h.state.webvh_ks), None)
            .await
            .is_none()
    );
    let before = h.document(&did).await;
    let operational = listed(&before, "authentication")[0].clone();
    let messaging = listed(&before, "keyAgreement")[0].clone();

    let applied = h.set(&sa, json!({ "did": did, "posture": "hybrid" })).await;
    assert_eq!(applied["posture"], "hybrid", "{applied}");
    let doc = h.document(&did).await;
    assert_eq!(doc["cryptoPosture"], "hybrid", "{doc}");
    assert_eq!(
        doc["service"][1]["serviceEndpoint"][0]["accept"],
        json!(["didcomm/v2", PQ_HYBRID_ACCEPT]),
        "{doc}"
    );
    // Additive: what the VTA signs and decrypts with is still first.
    assert_eq!(listed(&doc, "authentication")[0], operational, "{doc}");
    assert_eq!(listed(&doc, "keyAgreement")[0], messaging, "{doc}");

    // Held at once, under the ids the document lists.
    let ml_dsa = listed_of_type(&doc, "authentication", KeyType::MlDsa65);
    let ml_kem = listed_of_type(&doc, "keyAgreement", KeyType::MlKem1024);
    let tsp = listed_of_type(&doc, "keyAgreement", KeyType::MlKem768X25519);
    assert_eq!(
        vta_key_roles::posture::tsp_key_id(&doc).as_deref(),
        Some(tsp.as_str())
    );
    for (vm, key_type) in [
        (&ml_dsa, SecretKeyType::MlDsa65),
        (&ml_kem, SecretKeyType::MlKem1024),
        (&tsp, SecretKeyType::MlKem768X25519),
    ] {
        let secret = own
            .get_secret(vm)
            .await
            .unwrap_or_else(|| panic!("{vm} is not held"));
        assert_eq!(secret.get_key_type(), key_type, "{vm}");
    }

    // Boot's loaders read the same keys from the stored document.
    let keys = crate::self_keys::pq_tsp_keys(&did, Some(&h.state.webvh_ks), None).await;
    let ids: Vec<&str> = keys.iter().map(|k| k.vm_id.as_str()).collect();
    assert_eq!(ids, [ml_dsa.as_str(), tsp.as_str()]);
    // `[crypto] pq_signed_didcomm` signs replies with the ML-DSA-65 key, never
    // the hybrid TSP key-agreement one (VTI-KEY-152).
    let signer = crate::self_keys::pq_authentication_key(&did, Some(&h.state.webvh_ks), None)
        .await
        .expect("a post-quantum authentication key once hybrid");
    assert_eq!(signer.vm_id, ml_dsa);
    let secrets = crate::server::load_own_pq_tsp_secrets(
        &did,
        &keys,
        &h.state.contexts_ks,
        &h.state.keys_ks,
        &h.state.key_engine,
        &h.state.audit_sink,
        "boot",
    )
    .await;
    assert_eq!(secrets.len(), 2, "both derive and match their records");
}

/// Only the additive raise runs in place: lowering the own posture retires
/// keys the running VTA holds, and `pq` turns classical peers away from it,
/// so both are `vta/dids:ownIdentityPostureUnsupported`, nothing minted.
#[tokio::test]
async fn the_vtas_own_identity_is_not_lowered_or_moved_to_pq_in_place() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _own) = h.own_with_tsp(&sa, true).await;
    h.set(&sa, json!({ "did": did, "posture": "hybrid" })).await;
    let head = h.document(&did).await;

    for posture in ["classical", "pq"] {
        let b = h
            .call(
                &sa,
                json!({ "did": did, "posture": posture, "dryRun": true }),
            )
            .await;
        assert_eq!(
            code(&b),
            "vta/dids:ownIdentityPostureUnsupported",
            "{posture}: {b}"
        );
    }
    assert_eq!(h.document(&did).await, head, "nothing published");
}

/// The VTA's own identity is not moved to hybrid while `[crypto]` withholds
/// the hybrid DIDComm profile from it.
#[tokio::test]
async fn the_vtas_own_identity_stays_classical_while_its_config_withholds_the_profile() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _own) = h.own_with_tsp(&sa, false).await;
    let b = h
        .call(
            &sa,
            json!({ "did": did, "posture": "hybrid", "dryRun": true }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:ownIdentityPostureUnsupported", "{b}");
    assert!(
        b.to_string().contains("pq_hybrid_didcomm"),
        "the refusal names the setting: {b}"
    );
}

// ── `vta/contexts/secrets/1.0` under `context-secrets-release` (VTI-CTX-030 – 036) ──

#[path = "context_secrets_release_tests.rs"]
mod context_secrets_release;
