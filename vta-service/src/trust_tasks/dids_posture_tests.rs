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
        keys_ks: &h.state.keys_ks,
        contexts_ks: &h.state.contexts_ks,
        imported_ks: &h.state.imported_ks,
        audit: &h.state.audit_sink,
        acl_ks: &h.state.acl_ks,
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
        keys_ks: &h.state.keys_ks,
        contexts_ks: &h.state.contexts_ks,
        imported_ks: &h.state.imported_ks,
        audit: &h.state.audit_sink,
        acl_ks: &h.state.acl_ks,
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

/// VTI-KEY-223 scope: the operational ML-DSA-65 key signs TSP only. A
/// `hybrid` DID publishing it under `authentication` still has its single
/// Ed25519-signed Trust Task requests accepted — the published-algorithm rule
/// (VTI-KEY-222) is not applied to authentication proofs — and the VTA's
/// replies keep their single Ed25519 proof.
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
    let signer = vti_common::auth::verify_trust_task_proof_value(&request, &resolver)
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

/// VTI-KEY-233, VTI-KEY-231 (`operations::did_webvh::holder_guard`):
/// lowering the posture of a DID held outside this VTA retires the key its
/// holder decrypts with, so it is refused unless acknowledged
/// (`ext["org.openvtc.holder-break"]`), audited when it is; on the mediator's
/// DID it is refused whatever the acknowledgement. Raising one retires
/// nothing and is not held up.
#[tokio::test]
async fn vti_key_233_lowering_a_held_dids_posture_needs_the_acknowledgement() {
    use crate::operations::did_webvh::holder_guard::Family;
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.with_didcomm(&sa).await;
    crate::operations::collection::mark_provisioned(&h.state.collection_ks, &did)
        .await
        .unwrap();
    h.set(&sa, json!({ "did": did, "posture": "hybrid" })).await;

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
    assert!(h.audit_text().await.contains("did.keys.holder_break"));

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

// ── a context's owner fetching its DID's secrets (`vta/contexts/secrets/1.0`) ──

mod owner_release {
    use super::*;
    use crate::operations::export::{ExportDeps, get_context_secrets};
    use crate::operations::keys::ExportChannel;

    const OWNER: &str = "did:key:zOwnerGw";

    fn deps(h: &H) -> ExportDeps<'_> {
        ExportDeps {
            keys_ks: &h.state.keys_ks,
            contexts_ks: &h.state.contexts_ks,
            imported_ks: &h.state.imported_ks,
            audit: &h.state.audit_sink,
            acl_ks: &h.state.acl_ks,
            #[cfg(feature = "webvh")]
            webvh_ks: &h.state.webvh_ks,
            webs_ks: &h.state.webs_ks,
            engine: &h.state.key_engine,
        }
    }

    /// A level-1 did:webvh in [`CONTEXT`] with `pre_rotation_count` pre-rotation keys.
    async fn level1(h: &H, pre_rotation_count: u32) -> String {
        use crate::operations::did_webvh::{
            CreateDidWebvhDeps, CreateDidWebvhParams, create_did_webvh,
        };
        let sa = Caller::super_admin();
        let config = h.state.config.read().await;
        let resolver = h.state.did_resolver.as_ref().unwrap();
        let deps = CreateDidWebvhDeps::from_app_state(&h.state, &config, resolver);
        create_did_webvh(
            &deps,
            &sa.auth,
            CreateDidWebvhParams {
                context_id: CONTEXT.into(),
                server_id: None,
                url: Some("https://owner.example/".into()),
                path_mode: Default::default(),
                domain: None,
                label: Some("owner".into()),
                portable: false,
                add_mediator_service: false,
                add_tsp_service: Some(false),
                additional_services: None,
                pre_rotation_count,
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

    /// Give [`CONTEXT`] `did` and make [`OWNER`] its recorded provisioner.
    async fn owned_by_owner(h: &H, did: &str) -> AuthClaims {
        owned_by(h, did, OWNER).await
    }

    async fn owned_by(h: &H, did: &str, owner: &str) -> AuthClaims {
        let mut record = crate::contexts::get_context(&h.state.contexts_ks, CONTEXT)
            .await
            .unwrap()
            .unwrap();
        record.did = Some(did.to_string());
        crate::contexts::delete_context(&h.state.contexts_ks, CONTEXT)
            .await
            .unwrap();
        assert!(
            crate::contexts::store_new_provisioned_context(&h.state.contexts_ks, &record, owner)
                .await
                .unwrap()
        );
        vti_common::acl::store_acl_entry(
            &h.state.acl_ks,
            &crate::acl::AclEntry::new(owner, Role::Initiator, "did:key:zRoot")
                .with_contexts(vec![CONTEXT.into()])
                .with_capabilities(vec![vti_common::acl::Capability::ContextCreate]),
        )
        .await
        .unwrap();
        auth_as(owner, Role::Initiator, &[CONTEXT])
    }

    /// Keeps every audit row it is given.
    #[derive(Default)]
    struct Rows(tokio::sync::Mutex<Vec<vta_sdk::protocols::audit_management::list::AuditLogEntry>>);

    #[async_trait::async_trait]
    impl vta_audit::AuditSink for Rows {
        async fn record(
            &self,
            entry: &vta_sdk::protocols::audit_management::list::AuditLogEntry,
        ) -> Result<(), crate::error::AppError> {
            self.0.lock().await.push(entry.clone());
            Ok(())
        }
    }

    impl Rows {
        /// `(resource, outcome, detail)` of every `key.secret_export` row.
        async fn exports(&self) -> Vec<(String, String, Option<String>)> {
            self.0
                .lock()
                .await
                .iter()
                .filter(|r| r.action == "key.secret_export")
                .map(|r| {
                    (
                        r.resource.clone().unwrap_or_default(),
                        r.outcome.clone(),
                        r.detail.clone(),
                    )
                })
                .collect()
        }

        async fn released(&self) -> Vec<String> {
            let mut ids: Vec<String> = self
                .exports()
                .await
                .into_iter()
                .filter(|(_, outcome, _)| outcome == "success")
                .map(|(resource, _, _)| resource)
                .collect();
            ids.sort();
            ids
        }
    }

    /// `get_context_secrets` as `auth`, auditing into a fresh [`Rows`].
    async fn fetch_rows(
        h: &H,
        auth: &AuthClaims,
        channel: ExportChannel<'_>,
    ) -> (
        Result<Vec<String>, crate::error::AppError>,
        std::sync::Arc<Rows>,
    ) {
        let rows = std::sync::Arc::new(Rows::default());
        let sink: vta_audit::SharedAuditSink = rows.clone();
        let mut d = deps(h);
        d.audit = &sink;
        let out = get_context_secrets(&d, auth, CONTEXT, channel)
            .await
            .map(|b| {
                let mut ids: Vec<String> = b.secrets.iter().map(|s| s.key_id.clone()).collect();
                ids.sort();
                ids
            });
        (out, rows)
    }

    async fn fetch(h: &H, auth: &AuthClaims) -> Result<Vec<String>, crate::error::AppError> {
        fetch_rows(h, auth, ExportChannel::EndToEnd("didcomm"))
            .await
            .0
    }

    fn forbidden(r: Result<Vec<String>, crate::error::AppError>) -> String {
        match r {
            Err(crate::error::AppError::Forbidden(m)) => m,
            other => panic!("expected Forbidden, got {other:?}"),
        }
    }

    /// Every key of [`CONTEXT`] by id.
    async fn key_ids(h: &H) -> Vec<String> {
        crate::operations::keys::list_keys(
            &h.state.keys_ks,
            &Caller::super_admin().auth,
            crate::operations::keys::ListKeysParams {
                owner_handle: None,
                cursor: None,
                limit: Some(100),
                status: None,
                context_id: Some(CONTEXT.into()),
            },
            "t",
        )
        .await
        .unwrap()
        .keys
        .into_iter()
        .map(|k| k.key_id)
        .collect()
    }

    async fn mint_free_standing(h: &H, key_id: &str) -> vta_sdk::keys::KeyRecord {
        crate::operations::keys::create_key(
            &h.state.keys_ks,
            &h.state.internal_ks,
            &h.state.contexts_ks,
            &h.state.key_engine,
            &h.state.audit_sink,
            &h.state.acl_ks,
            &Caller::super_admin().auth,
            crate::operations::keys::CreateKeyParams {
                owner_handle: None,
                internal: false,
                key_type: vta_sdk::keys::KeyType::Ed25519,
                derivation_path: None,
                key_id: Some(key_id.into()),
                mnemonic: None,
                label: None,
                context_id: Some(CONTEXT.into()),
            },
            "test",
        )
        .await
        .expect("mint a key");
        h.state
            .keys_ks
            .get(crate::keys::store_key(key_id))
            .await
            .unwrap()
            .unwrap()
    }

    async fn acl_subject(h: &H, did: &str) {
        vti_common::acl::store_acl_entry(
            &h.state.acl_ks,
            &crate::acl::AclEntry::new(did, Role::Admin, "did:key:zRoot"),
        )
        .await
        .unwrap();
    }

    fn vm(did: &str, fragment: &str) -> String {
        format!("{did}#{fragment}")
    }

    /// The owner gets the DID's two verification methods and nothing else: not
    /// the pre-rotation key, not a free-standing key of the context even when
    /// it is an ACL subject. Every row says `context-owner`, and none exists for
    /// a key that was not released.
    #[tokio::test]
    async fn the_owner_gets_the_verification_methods_only_and_each_row_says_so() {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let credential = mint_free_standing(&h, "k-credential").await;
        acl_subject(&h, &format!("did:key:{}", credential.public_key)).await;
        let owner = owned_by_owner(&h, &did).await;

        let (out, rows) = fetch_rows(&h, &owner, ExportChannel::EndToEnd("didcomm")).await;
        assert_eq!(out.unwrap(), vec![vm(&did, "key-0"), vm(&did, "key-1")]);
        assert_eq!(
            rows.released().await,
            vec![vm(&did, "key-0"), vm(&did, "key-1")]
        );
        for (resource, _, detail) in rows.exports().await {
            assert_eq!(
                detail.as_deref(),
                Some("authority=context-owner"),
                "{resource}: the owner path never runs under key-export"
            );
        }
    }

    /// A level-1 DID without pre-rotation signs its log with `#key-0`: the owner
    /// is refused the bundle, with no key released; an admin is unaffected.
    #[tokio::test]
    async fn the_owner_is_refused_a_signing_key_that_is_the_update_key() {
        let h = H::new().await;
        let did = level1(&h, 0).await;
        let owner = owned_by_owner(&h, &did).await;
        let (out, rows) = fetch_rows(&h, &owner, ExportChannel::EndToEnd("didcomm")).await;
        assert!(forbidden(out).contains("update authority"));
        assert!(
            rows.released().await.is_empty(),
            "nothing was released first"
        );
        assert!(
            rows.exports()
                .await
                .iter()
                .any(|(_, outcome, _)| outcome == "denied"),
            "the refusal is audited"
        );
        assert_eq!(
            fetch(&h, &Caller::super_admin().auth).await.unwrap(),
            vec![vm(&did, "key-0"), vm(&did, "key-1")]
        );
    }

    /// An admin-credential DID is not released to the owner under any name it
    /// is known by: the DID itself, or its did:scid form.
    #[tokio::test]
    async fn the_owner_is_refused_a_did_that_is_an_acl_subject() {
        for alias in [false, true] {
            let h = H::new().await;
            let did = level1(&h, 1).await;
            let owner = owned_by_owner(&h, &did).await;
            let subject = if alias {
                vta_sdk::did_scid::scid_forms(&did).unwrap().0
            } else {
                did.clone()
            };
            acl_subject(&h, &subject).await;
            let (out, rows) = fetch_rows(&h, &owner, ExportChannel::EndToEnd("didcomm")).await;
            assert!(
                forbidden(out).contains("access credential"),
                "alias={alias}"
            );
            assert!(rows.released().await.is_empty(), "alias={alias}");
        }
    }

    /// One of the keys is an ACL subject: the whole release is refused before
    /// any key (here `#key-0`, which sorts first) has a success row.
    #[tokio::test]
    async fn a_refused_key_leaves_no_success_rows_for_the_ones_before_it() {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let owner = owned_by_owner(&h, &did).await;
        let key_1 = h
            .state
            .keys_ks
            .get::<vta_sdk::keys::KeyRecord>(crate::keys::store_key(&vm(&did, "key-1")))
            .await
            .unwrap()
            .unwrap();
        acl_subject(&h, &format!("did:key:{}", key_1.public_key)).await;
        let (out, rows) = fetch_rows(&h, &owner, ExportChannel::EndToEnd("didcomm")).await;
        assert!(forbidden(out).contains("access credential"));
        assert!(rows.released().await.is_empty());
        assert!(rows.exports().await.iter().any(|(_, o, _)| o == "denied"));
    }

    /// A key held out of use (here: a retirement being published) refuses the
    /// owner's release, with no row for the others.
    #[tokio::test]
    async fn a_key_held_out_of_use_refuses_the_owners_release() {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let owner = owned_by_owner(&h, &did).await;
        h.state
            .keys_ks
            .insert_raw(
                format!(
                    "{}{}",
                    crate::operations::dids::role_keys::RETIRE_PENDING_PREFIX,
                    vm(&did, "key-1")
                ),
                b"{}".to_vec(),
            )
            .await
            .unwrap();
        let (out, rows) = fetch_rows(&h, &owner, ExportChannel::EndToEnd("didcomm")).await;
        assert!(forbidden(out).contains("held out of use"));
        assert!(rows.released().await.is_empty());
    }

    /// An ACL that cannot be read is not "no entry": the owner is refused.
    #[tokio::test]
    async fn an_unreadable_acl_refuses_the_owner() {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let owner = owned_by_owner(&h, &did).await;
        h.state
            .acl_ks
            .insert_raw(format!("acl:{did}"), b"not an entry".to_vec())
            .await
            .unwrap();
        let (out, rows) = fetch_rows(&h, &owner, ExportChannel::EndToEnd("didcomm")).await;
        assert!(forbidden(out).contains("ACL could not be read"));
        assert!(rows.released().await.is_empty());
    }

    /// REST stays refused for the owner, with nothing released.
    #[tokio::test]
    async fn the_owner_is_refused_over_rest() {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let owner = owned_by_owner(&h, &did).await;
        let (out, rows) = fetch_rows(&h, &owner, ExportChannel::HopByHop("rest")).await;
        assert!(forbidden(out).contains("REST"));
        assert!(rows.released().await.is_empty());
    }

    /// A caller that is not the owner is told exactly what `ensure_may_export`
    /// says, so nothing is learned about which contexts have owners.
    #[tokio::test]
    async fn a_non_owner_is_refused_with_the_key_export_text() {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        owned_by_owner(&h, &did).await;
        let stranger = "did:key:zStranger";
        vti_common::acl::store_acl_entry(
            &h.state.acl_ks,
            &crate::acl::AclEntry::new(stranger, Role::Initiator, "did:key:zRoot")
                .with_contexts(vec![CONTEXT.into()])
                .with_capabilities(vec![vti_common::acl::Capability::ContextCreate]),
        )
        .await
        .unwrap();
        let auth = auth_as(stranger, Role::Initiator, &[CONTEXT]);
        let got = forbidden(fetch(&h, &auth).await);
        let want = forbidden(
            crate::operations::keys::ensure_may_export(
                &h.state.acl_ks,
                &auth,
                "vta/contexts/secrets",
            )
            .await
            .map(|()| Vec::new()),
        );
        assert_eq!(got, want);
    }

    /// A level-2 identity: the owner gets what an admin gets (its operational
    /// keys), never an `attestation` or `update` role key.
    #[tokio::test]
    async fn the_owner_of_a_level_2_identity_gets_what_an_admin_gets() {
        let h = H::new().await;
        let (did, _) = h.create(&Caller::super_admin()).await;
        let owner = owned_by_owner(&h, &did).await;
        let admin = fetch(&h, &Caller::super_admin().auth).await.unwrap();
        let (out, rows) = fetch_rows(&h, &owner, ExportChannel::EndToEnd("didcomm")).await;
        assert!(!admin.is_empty());
        assert_eq!(out.unwrap(), admin);
        assert_eq!(rows.released().await, admin);
        for id in key_ids(&h).await {
            if let Some(b) = crate::operations::dids::role_keys::binding(&h.state.keys_ks, &id)
                .await
                .unwrap()
                && b.export.never_exportable
            {
                assert!(!admin.contains(&id), "{id} is never exported");
            }
        }
    }

    /// Edit a stored key record.
    async fn edit_key(h: &H, key_id: &str, edit: impl FnOnce(&mut vta_sdk::keys::KeyRecord)) {
        let mut record = h
            .state
            .keys_ks
            .get::<vta_sdk::keys::KeyRecord>(crate::keys::store_key(key_id))
            .await
            .unwrap()
            .unwrap();
        edit(&mut record);
        h.state
            .keys_ks
            .insert(crate::keys::store_key(key_id), &record)
            .await
            .unwrap();
    }

    fn assert_refused(out: Result<Vec<String>, crate::error::AppError>, needle: &str) {
        let msg = forbidden(out);
        assert!(msg.contains(needle), "{needle:?} not in {msg:?}");
    }

    /// A `did:key` context DID, with its VTA-minted key (`{did}#{mb}`, purpose
    /// `DidKeyIdentity`): an admin gets that key, the owner is refused outright,
    /// and the refusal is audited. (The key IS the DID, and may be a credential.)
    #[tokio::test]
    async fn a_did_key_context_did_is_refused_to_the_owner_and_served_to_an_admin() {
        let h = H::new().await;
        let derived = mint_free_standing(&h, "k-a").await;
        let did = format!("did:key:{}", derived.public_key);
        let mut minted = derived.clone();
        minted.key_id = vm(&did, &derived.public_key);
        minted.purpose = Some(vta_sdk::keys::KeyPurpose::DidKeyIdentity);
        h.state
            .keys_ks
            .insert(crate::keys::store_key(&minted.key_id), &minted)
            .await
            .unwrap();
        let owner = owned_by_owner(&h, &did).await;

        let (out, rows) = fetch_rows(&h, &owner, ExportChannel::EndToEnd("didcomm")).await;
        assert_refused(out, "did:key context DID");
        assert!(rows.released().await.is_empty());
        assert!(rows.exports().await.iter().any(|(_, o, _)| o == "denied"));
        assert_eq!(
            fetch(&h, &Caller::super_admin().auth).await.unwrap(),
            vec![minted.key_id.clone()]
        );
    }

    /// Only `DidVerificationMethod` keys are the owner's: a key of the DID's
    /// own `#extra` id recorded as a `did:key` identity is never loaded for it.
    #[tokio::test]
    async fn the_owner_never_gets_a_key_that_is_not_recorded_as_a_verification_method() {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let owner = owned_by_owner(&h, &did).await;
        let mut extra = h
            .state
            .keys_ks
            .get::<vta_sdk::keys::KeyRecord>(crate::keys::store_key(&vm(&did, "key-1")))
            .await
            .unwrap()
            .unwrap();
        extra.key_id = vm(&did, "extra");
        extra.purpose = Some(vta_sdk::keys::KeyPurpose::DidKeyIdentity);
        h.state
            .keys_ks
            .insert(crate::keys::store_key(&extra.key_id), &extra)
            .await
            .unwrap();
        let (out, rows) = fetch_rows(&h, &owner, ExportChannel::EndToEnd("didcomm")).await;
        assert_eq!(out.unwrap(), vec![vm(&did, "key-0"), vm(&did, "key-1")]);
        assert_eq!(
            rows.released().await,
            vec![vm(&did, "key-0"), vm(&did, "key-1")]
        );
    }

    /// With pre-rotation the update authority is the key whose hash is committed:
    /// that key, even recorded as a verification method, is refused.
    #[tokio::test]
    async fn the_owner_is_refused_the_key_a_pre_rotation_commitment_names() {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let owner = owned_by_owner(&h, &did).await;
        edit_key(&h, &vm(&did, "pre-rotation-0"), |k| {
            k.purpose = Some(vta_sdk::keys::KeyPurpose::DidVerificationMethod);
        })
        .await;
        let (out, rows) = fetch_rows(&h, &owner, ExportChannel::EndToEnd("didcomm")).await;
        assert_refused(out, "update authority");
        assert!(rows.released().await.is_empty());
    }

    /// A non-exportable or internal key refuses the whole release before any
    /// key (`#key-0` sorts first) is released.
    #[tokio::test]
    async fn a_non_exportable_or_internal_key_refuses_before_any_release() {
        for internal in [false, true] {
            let h = H::new().await;
            let did = level1(&h, 1).await;
            let owner = owned_by_owner(&h, &did).await;
            edit_key(&h, &vm(&did, "key-1"), |k| {
                if internal {
                    k.origin = vta_sdk::keys::KeyOrigin::Internal;
                } else {
                    k.exportable = Some(false);
                }
            })
            .await;
            let (out, rows) = fetch_rows(&h, &owner, ExportChannel::EndToEnd("didcomm")).await;
            assert_refused(
                out,
                if internal {
                    "internal key"
                } else {
                    "non-exportable"
                },
            );
            assert!(rows.released().await.is_empty(), "internal={internal}");
        }
    }

    /// A context whose DID is the `did:scid` form of a held `did:webvh`: served
    /// when its identity is recorded (kids under the did:scid), refused when it
    /// is not, and refused when the did:webvh alias is an ACL subject.
    #[tokio::test]
    async fn a_did_scid_context_did_is_served_only_through_its_held_log() {
        let h = H::new().await;
        let webvh = level1(&h, 1).await;
        let (scid, _) = vta_sdk::did_scid::scid_forms(&webvh).unwrap();
        let owner = owned_by_owner(&h, &scid).await;

        // No identity recorded: the log is not held under that name.
        assert_refused(fetch(&h, &owner).await, "log is not held");

        crate::webvh_store::store_scid_identity(
            &h.state.webvh_ks,
            &crate::webvh_store::ScidIdentity::of(&webvh, true, true).unwrap(),
        )
        .await
        .unwrap();
        let ids = fetch(&h, &owner).await.unwrap();
        assert_eq!(ids, vec![vm(&scid, "key-0"), vm(&scid, "key-1")]);

        // The did:webvh name of the same log is an access credential.
        acl_subject(&h, &webvh).await;
        assert_refused(fetch(&h, &owner).await, "access credential");
    }

    /// Any other DID method is refused, whatever its keys look like.
    #[tokio::test]
    async fn the_owner_is_refused_any_other_did_method() {
        for did in ["did:peer:2.Vz6Mkabc", "did:webs:example.com:abc"] {
            let h = H::new().await;
            let webvh = level1(&h, 1).await;
            let owner = owned_by_owner(&h, did).await;
            // A key named under that DID, as the DID's own would be.
            edit_key(&h, &vm(&webvh, "key-1"), |k| k.key_id = vm(did, "key-1")).await;
            let record = h
                .state
                .keys_ks
                .get::<vta_sdk::keys::KeyRecord>(crate::keys::store_key(&vm(&webvh, "key-1")))
                .await
                .unwrap()
                .unwrap();
            let mut renamed = record;
            renamed.key_id = vm(did, "key-1");
            h.state
                .keys_ks
                .insert(crate::keys::store_key(&renamed.key_id), &renamed)
                .await
                .unwrap();
            let (out, rows) = fetch_rows(&h, &owner, ExportChannel::EndToEnd("didcomm")).await;
            assert_refused(out, "only a did:webvh or did:scid");
            assert!(rows.released().await.is_empty(), "{did}");
        }
    }

    /// REST is refused for an owner even when nothing would be released.
    #[tokio::test]
    async fn an_owner_request_with_an_empty_set_is_still_refused_over_rest() {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let owner = owned_by_owner(&h, &did).await;
        for id in [vm(&did, "key-0"), vm(&did, "key-1")] {
            edit_key(&h, &id, |k| {
                k.purpose = Some(vta_sdk::keys::KeyPurpose::FreeStanding)
            })
            .await;
        }
        let (out, _) = fetch_rows(&h, &owner, ExportChannel::EndToEnd("didcomm")).await;
        assert_eq!(out.unwrap(), Vec::<String>::new());
        let (out, _) = fetch_rows(&h, &owner, ExportChannel::HopByHop("rest")).await;
        assert_refused(out, "REST");
    }

    /// The owner as a caller that can sign: a `did:key` of `sk`, scoped to [`CONTEXT`].
    async fn signing_owner(h: &H, did: &str, sk: &SigningKey) -> AuthClaims {
        let owner_did = did_key(sk).0;
        let auth = owned_by(h, did, &owner_did).await;
        assert_eq!(auth.did, owner_did);
        auth
    }

    /// The Trust Task route end to end (`dispatch_trust_task_core`: payload
    /// schema, spec checks incl. proof, policy gate, then the handler) with a
    /// document signed by `sk`.
    async fn route(
        h: &H,
        auth: &AuthClaims,
        sk: &SigningKey,
        confidentiality: crate::trust_tasks::transport::TransportConfidentiality,
    ) -> Value {
        let vta_did = h
            .state
            .config
            .read()
            .await
            .vta_did
            .clone()
            .expect("a vta_did");
        let type_uri = vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_1_0;
        let mut doc: TrustTask<Value> = serde_json::from_value(json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": type_uri,
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "issuer": auth.did,
            "recipient": vta_did,
            "payload": { "id": CONTEXT },
        }))
        .unwrap();
        let (issuer, mb) = did_key(sk);
        let mut di = DataIntegrityProof::new(
            CryptoSuite::EddsaJcs2022,
            format!("{issuer}#{mb}"),
            "authentication".to_string(),
            None,
            Some(vta_sdk::tt_time::now_rfc3339_secs()),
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
        let body = serde_json::to_vec(&doc).unwrap();
        let outcome =
            crate::trust_tasks::dispatch_trust_task_core(&h.state, auth, &body, confidentiality)
                .await;
        serde_json::from_slice(&outcome.body).expect("a response document")
    }

    /// The real route (`dispatch_trust_task_core`: payload schema, proof check,
    /// the policy gate, then `handle_secrets`) serves an `Initiator`-role owner
    /// over an end-to-end channel and refuses it over REST; nothing before the
    /// operation stops a non-admin. With `policy.enforcement` on and no rules
    /// loaded the gate default-denies every caller (an admin too), so an
    /// operator who enables it must write an allow rule for this task.
    #[tokio::test]
    async fn the_trust_task_route_serves_an_initiator_owner_end_to_end_and_refuses_rest() {
        use crate::trust_tasks::transport::TransportConfidentiality as C;
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let sk = SigningKey::from_bytes(&[0x74; 32]);
        let owner = signing_owner(&h, &did, &sk).await;
        assert_eq!(owner.role, Role::Initiator);

        let ok = route(&h, &owner, &sk, C::EndToEnd).await;
        let ids: Vec<&str> = ok["payload"]["secrets"]
            .as_array()
            .unwrap_or_else(|| panic!("{ok}"))
            .iter()
            .map(|e| e["keyId"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec![vm(&did, "key-0"), vm(&did, "key-1")]);

        let refused = route(&h, &owner, &sk, C::HopByHop).await;
        assert_eq!(refused["payload"]["code"], "permissionDenied", "{refused}");
        assert!(refused.to_string().contains("REST"), "{refused}");

        h.state.config.write().await.policy.enforcement = true;
        let denied = route(&h, &owner, &sk, C::EndToEnd).await;
        assert!(denied.to_string().contains("default-deny"), "{denied}");
        let admin = Caller::super_admin();
        let denied = route(&h, &admin.auth, &admin.sk, C::EndToEnd).await;
        assert!(denied.to_string().contains("default-deny"), "{denied}");
    }
}
