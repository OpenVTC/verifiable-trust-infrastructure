//! A VTA whose own identity was minted at key assurance level 2 at first-boot
//! setup (PQC step 9, slice 6; VTI-KEY-196, VTI-KEY-197, VTI-KEY-223,
//! VTI-KEY-224, VTI-VTA-008), booted: its own keys are the role keys, it
//! declares and establishes level 2, issues and provisions with proof sets a
//! level-2 verifier accepts (VTI-KEY-222, VTI-KEY-103), speaks DIDComm and
//! TSP on its `messaging` key, and signs Trust Task replies and audit
//! checkpoints with its `operational` key (VTI-KEY-101, VTI-KEY-106).
//!
//! The VTA is minted through the first-boot minter setup calls
//! (`did_webvh::key_roles::create_own_identity`), with the services setup
//! builds for it (`setup::from_toml::own_level2_services`), and its keys are
//! loaded from the stored document exactly as boot loads them (a forced
//! switch from the stored document, which runs boot's loaders — the ML-KEM
//! one included).

use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};

use serde_json::{Value, json};

use super::*;
use crate::first_boot::FirstBootAuthority;
use crate::operations::did_webvh::key_roles::{
    KeyRoleCreate, OwnKeyRoleIdentity, create_key_role_identity, create_own_identity,
};
use crate::operations::did_webvh::own_raise;
use crate::operations::own_identity as own;

const MEDIATOR: &str = "did:webvh:QmMediator:mediator.example";
const VTA_URL: &str = "https://vta.example/";

struct H {
    state: AppState,
    did: String,
    doc: Value,
    _dir: tempfile::TempDir,
}

/// The services setup gives a level-2 VTA that speaks TSP, DIDComm and REST.
fn setup_services() -> Vec<Value> {
    let services = crate::config::ServicesConfig {
        rest: true,
        didcomm: true,
        webauthn: false,
        tsp: true,
    };
    crate::setup::from_toml::own_level2_services(
        &services,
        Some("https://vta.test"),
        Some(MEDIATOR),
        true,
        true,
    )
}

impl H {
    /// A VTA with no identity yet, its own did:webvh minted at level 2 by the
    /// first-boot minter, then booted.
    async fn booted() -> Self {
        let (mut state, dir) = crate::test_support::build_signing_test_app_state().await;
        state.did_resolver = Some(
            DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .unwrap(),
        );
        // First boot: no identity before setup mints one.
        state.config.write().await.vta_did = None;
        let created = {
            let config = state.config.read().await;
            let resolver = state.did_resolver.as_ref().unwrap();
            let deps = crate::operations::did_webvh::CreateDidWebvhDeps::from_app_state(
                &state, &config, resolver,
            );
            create_own_identity(
                &deps,
                &state.dids_plans_ks,
                &FirstBootAuthority::for_tests(),
                OwnKeyRoleIdentity::new(VTA_URL, setup_services(), true),
            )
            .await
            .expect("the first-boot minter mints the level-2 identity")
        };
        let did = created.did.clone();
        assert_eq!(did, created.webvh_did, "presented as did:webvh by default");

        // Boot: `vta_did` from the config setup wrote, the keys loaded from
        // the stored document.
        own_raise::refuse_boot_if_unreadable(&did, Some(&state.webvh_ks), None)
            .await
            .expect("a level-2 install with a readable document starts");
        state.config.write().await.vta_did = Some(did.clone());
        crate::operations::own_key_switch::mark_owed(&did);
        crate::operations::own_key_switch::switch_to_own_document(
            &did,
            &crate::server::own_key_stores(&state),
            &state,
            "test",
        )
        .await
        .expect("the role keys load");
        let doc = Self::document_of(&state, &did).await;
        Self {
            state,
            did,
            doc,
            _dir: dir,
        }
    }

    async fn document_of(state: &AppState, did: &str) -> Value {
        let log = crate::webvh_store::get_did_log(&state.webvh_ks, did)
            .await
            .unwrap()
            .expect("the log");
        let entry: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
        entry["state"].clone()
    }

    /// The ids `doc` lists under `relationship`.
    fn ids(&self, relationship: &str) -> Vec<String> {
        self.doc[relationship]
            .as_array()
            .unwrap_or_else(|| panic!("{relationship}: {}", self.doc))
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    }

    /// The raw public key of the method `vm`, from its multikey.
    fn public_key(&self, vm: &str) -> Vec<u8> {
        let method = self.doc["verificationMethod"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["id"] == vm)
            .unwrap_or_else(|| panic!("{vm} is not listed"));
        let (_, multikey) = multibase::decode(method["publicKeyMultibase"].as_str().unwrap())
            .expect("a multibase key");
        multikey[2..].to_vec()
    }

    fn operational(&self) -> String {
        self.ids("authentication").remove(0)
    }

    /// The messaging X25519 key (the first key-agreement key; ML-KEM-1024
    /// follows it).
    fn messaging(&self) -> String {
        self.ids("keyAgreement").remove(0)
    }

    async fn held(&self, vm: &str) -> Option<affinidi_tdk::secrets_resolver::secrets::Secret> {
        let shared = self.state.secrets_resolver.as_ref().unwrap();
        own::own_secret(&**shared, vm).await.expect("not refused")
    }
}

/// The issuer of a Trust Task reply the running VTA signs now.
async fn reply_signer(state: &AppState) -> String {
    let reply = crate::trust_tasks::sign_response(
        state,
        crate::trust_tasks::TrustTaskOutcome {
            status: axum::http::StatusCode::OK,
            body: serde_json::to_vec(&json!({
                "id": "urn:uuid:level-two-reply",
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

/// VTI-KEY-196, VTI-KEY-197, VTI-KEY-224: the minted document declares level
/// 2 and a verifier establishes level 2 from its log, with one committed
/// update key (pre-rotation on). The in-memory own keys are the role keys —
/// `operational` authenticates, `messaging` agrees keys — and the ML-KEM-1024
/// messaging key is held, so the DIDComm service accepts the hybrid profile.
#[tokio::test]
async fn a_level_two_install_boots_on_its_role_keys() {
    let h = H::booted().await;
    assert_eq!(h.doc["keyAssurance"]["level"], 2, "{}", h.doc);

    let log = crate::webvh_store::get_did_log(&h.state.webvh_ks, &h.did)
        .await
        .unwrap()
        .unwrap();
    let state = crate::operations::did_webvh::state_from_jsonl_pub(&log).unwrap();
    let history = vta_sdk::key_assurance::webvh::history(&state).expect("a verified history");
    let established = vta_sdk::key_assurance::establish_levels(&history);
    assert_eq!(
        established.last().map(|l| l.level().number()),
        Some(2),
        "a verifier establishes level 2: {:?}",
        established.last().map(|l| l.caps().to_vec())
    );
    let first: Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
    assert_eq!(
        first["parameters"]["nextKeyHashes"]
            .as_array()
            .map(Vec::len),
        Some(1),
        "pre-rotation is on"
    );

    // The own keys are the role keys, under their key-derived ids.
    let live = h.state.own_keys.snapshot();
    assert_eq!(live.signing.as_deref(), Some(h.operational().as_str()));
    assert!(h.held(&h.operational()).await.is_some());
    assert!(h.held(&h.messaging()).await.is_some());
    let ka = h.ids("keyAgreement");
    assert_eq!(ka.len(), 2, "X25519 + ML-KEM-1024: {}", h.doc);
    assert!(
        h.held(&ka[1]).await.is_some(),
        "the ML-KEM-1024 messaging key is loaded by the one loader"
    );
    for id in &h.ids("assertionMethod") {
        assert!(
            h.held(id).await.is_none(),
            "an attestation key is never resident: {id}"
        );
    }
    assert!(
        !h.doc.to_string().contains("#key-0"),
        "no level-1 convention: {}",
        h.doc
    );

    // TSP > DIDComm > REST, as a level-1 VTA advertises them; the hybrid
    // profile on DIDComm, the VTA holding the key it names.
    let types: Vec<&str> = h.doc["service"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["type"].as_str().unwrap())
        .collect();
    assert_eq!(types, ["TSPTransport", "DIDCommMessaging", "VTARest"]);
    let accept = h.doc["service"][1]["serviceEndpoint"][0]["accept"].to_string();
    assert!(accept.contains("didcomm/v2;env=pq-hybrid"), "{accept}");
}

/// VTI-KEY-101, VTI-KEY-106: replies and audit checkpoints are signed with
/// the `operational` key the document lists under `authentication`, never an
/// attestation key.
#[tokio::test]
async fn replies_and_audit_checkpoints_are_signed_with_the_operational_key() {
    let h = H::booted().await;
    assert_eq!(reply_signer(&h.state).await, h.operational());

    let deps = crate::operations::audit_checkpoint::CheckpointDeps::of(&h.state).await;
    assert!(
        crate::operations::audit_checkpoint::emit(&deps).await,
        "a checkpoint is signed"
    );
    let checkpoint = vta_audit::checkpoint::latest_checkpoint(&h.state.audit_checkpoint_ks)
        .await
        .unwrap()
        .expect("the checkpoint is kept");
    assert_eq!(checkpoint.verification_method, h.operational());
    let public: [u8; 32] = h.public_key(&h.operational()).try_into().unwrap();
    assert!(checkpoint.verify_signature(&public));
}

/// VTI-KEY-222, VTI-KEY-103: `vta/credentials/issue` at level 2 answers a
/// credential carrying one proof per attestation key (Ed25519 and
/// ML-DSA-44), which a level-2 verifier accepts against the VTA's document
/// and refuses with a proof stripped.
#[tokio::test]
async fn a_level_two_vta_issues_proof_sets_a_level_two_verifier_accepts() {
    use vta_sdk::trust_task_proof::TrustTaskVmResolver;
    use vta_sdk::trust_task_proof::proof_set::verify_proof_set;
    use vti_common::auth::ProofPurpose;

    let h = H::booted().await;
    let auth = AuthClaims {
        acr: "aal2".into(),
        ..crate::test_support::super_admin_claims()
    };
    let out = crate::trust_tasks::credentials::handle_issue(
        &h.state,
        &auth,
        doc_with(
            &auth.did,
            vta_sdk::trust_tasks::TASK_VTA_CREDENTIALS_ISSUE_0_2,
            json!({
                "holder": "did:key:z6MkHolderOfALevelTwoCredential",
                "claims": { "role": "member" },
                "validitySeconds": 3600u64,
            }),
        ),
    )
    .await;
    let body: Value = serde_json::from_slice(&out.body).unwrap();
    assert!(out.status.is_success(), "{body}");
    let credential = body["payload"]["credential"].clone();
    assert_eq!(credential["issuer"], json!(h.did), "{credential}");
    let proofs = credential["proof"].as_array().expect("a proof set").clone();
    assert_eq!(proofs.len(), 2, "{credential}");
    let attestation = h.ids("assertionMethod");
    for proof in &proofs {
        assert!(
            attestation
                .iter()
                .any(|a| proof["verificationMethod"] == **a),
            "{proof}"
        );
    }

    let resolver = TrustTaskVmResolver::new(h.state.did_resolver.clone().unwrap());
    let verified = verify_proof_set(&credential, ProofPurpose::AssertionMethod, &resolver)
        .await
        .expect("a level-2 verifier accepts the proof set");
    assert_eq!(verified.proofs().len(), 2);
    let mut stripped = credential.clone();
    stripped["proof"] = Value::Array(vec![proofs[0].clone()]);
    let err = verify_proof_set(&stripped, ProofPurpose::AssertionMethod, &resolver)
        .await
        .expect_err("a proof stripped from the hybrid set is refused");
    assert!(format!("{err:?}").contains("VTI-KEY-222"), "{err:?}");
}

/// VTI-VTA-009, VTI-KEY-080: a level-2 VTA whose document binds no
/// `attestation` key issues no credential — `vta/credentials/issue` goes
/// through the attestation door and is refused as `noAttestationKey`, never
/// signed with another key — while its `operational` key still loads and
/// signs its replies.
#[tokio::test]
async fn a_level_two_vta_without_an_attestation_key_issues_nothing_and_still_authenticates() {
    let h = H::booted().await;
    // The stored document, its `attestation` role and keys removed.
    let log = crate::webvh_store::get_did_log(&h.state.webvh_ks, &h.did)
        .await
        .unwrap()
        .unwrap();
    let mut lines: Vec<String> = log.lines().map(str::to_string).collect();
    let mut entry: Value = serde_json::from_str(lines.last().unwrap()).unwrap();
    let attestation: Vec<Value> = entry["state"]["keyRoles"]["attestation"]
        .as_array()
        .expect("attestation keys")
        .clone();
    entry["state"]["keyRoles"]
        .as_object_mut()
        .unwrap()
        .remove("attestation");
    entry["state"]["assertionMethod"] = json!([]);
    *lines.last_mut().unwrap() = entry.to_string();
    crate::webvh_store::store_did_log(&h.state.webvh_ks, &h.did, &lines.join("\n"))
        .await
        .unwrap();
    assert!(!attestation.is_empty());

    let auth = AuthClaims {
        acr: "aal2".into(),
        ..crate::test_support::super_admin_claims()
    };
    let out = crate::trust_tasks::credentials::handle_issue(
        &h.state,
        &auth,
        doc_with(
            &auth.did,
            vta_sdk::trust_tasks::TASK_VTA_CREDENTIALS_ISSUE_0_2,
            json!({
                "holder": "did:key:z6MkHolderOfALevelTwoCredential",
                "claims": { "role": "member" },
                "validitySeconds": 3600u64,
            }),
        ),
    )
    .await;
    let body: Value = serde_json::from_slice(&out.body).unwrap();
    assert!(!out.status.is_success(), "{body}");
    assert!(
        body.to_string()
            .contains("vta/dids/attest:noAttestationKey"),
        "{body}"
    );

    // The operational key still loads from the document and signs.
    let keys = crate::self_keys::self_keys(&h.did, Some(&h.state.webvh_ks), None).await;
    assert_eq!(keys.authentication.vm_id, h.operational());
    assert!(keys.attestation.is_empty());
    assert_eq!(reply_signer(&h.state).await, h.operational());
}

/// VTI-KEY-103 and the #3328 consumer: a provision-integration bundle from a
/// level-2 VTA — its authorization credential signed through the attestation
/// door by every attestation key, its producer assertion by the operational
/// key — opens and is accepted by the SDK's bundle verifier against the VTA's
/// own document.
#[tokio::test]
async fn a_level_two_vta_provisions_a_bundle_the_level_two_consumer_accepts() {
    use crate::operations::provision_integration::{
        AssertionMode, ProvisionIntegrationDeps, ProvisionIntegrationParams, provision_integration,
    };
    use vta_sdk::provision_integration::http::AdminScope;

    let h = H::booted().await;
    crate::contexts::create_context(&h.state.contexts_ks, "prod-mediator", "Mediator")
        .await
        .unwrap();
    let deps = ProvisionIntegrationDeps::from(&h.state);
    let mut vars = std::collections::BTreeMap::new();
    vars.insert("URL".into(), json!("https://mediator.test"));
    vars.insert("WS_URL".into(), json!("wss://mediator.test/ws"));
    vars.insert("ROUTING_KEYS".into(), json!([]));
    let request =
        crate::test_support::signed_request_with_vars("didcomm-mediator", "prod-mediator", vars)
            .await;
    let output = provision_integration(
        &deps,
        &crate::test_support::super_admin_claims(),
        ProvisionIntegrationParams {
            origin_id: None,
            origin_task: None,
            request,
            context: "prod-mediator".into(),
            admin_scope: AdminScope::Context,
            assertion_mode: AssertionMode::DidSigned,
            vc_validity: None,
        },
    )
    .await
    .expect("a super-admin provisions from a level-2 VTA");

    let bundles = vta_sdk::sealed_transfer::armor::decode(&output.armored).unwrap();
    let x_secret = vta_sdk::sealed_transfer::ed25519_seed_to_x25519_secret(&[7u8; 32]);
    let opened =
        vta_sdk::sealed_transfer::open_bundle(&x_secret, &bundles[0], Some(&output.digest))
            .expect("the bundle opens");
    let payload = match opened.payload {
        vta_sdk::sealed_transfer::SealedPayloadV1::TemplateBootstrap(p) => *p,
        other => panic!("expected TemplateBootstrap, got {other:?}"),
    };
    let proofs = payload.authorization["proof"].as_array().map(Vec::len);
    assert_eq!(proofs, Some(2), "{}", payload.authorization);
    vta_sdk::provision_integration::template_verify::verify_template_bootstrap(
        payload,
        &h.did,
        std::time::Duration::from_secs(60),
    )
    .expect("the level-2 consumer accepts the bundle");
}

/// DIDComm on the `messaging` key: an authcrypt envelope a peer packs to the
/// X25519 key the document lists under `keyAgreement` opens through the
/// messaging SDK's (gated) resolver, which holds the key under its
/// key-derived id.
#[tokio::test]
async fn didcomm_reaches_a_level_two_vta_on_its_messaging_key() {
    use affinidi_tdk::affinidi_crypto::jose::key_agreement::{Curve, PublicKeyAgreement};
    use affinidi_tdk::common::TDKSharedState;
    use affinidi_tdk::common::config::TDKConfig;
    use affinidi_tdk::messaging::ATM;
    use affinidi_tdk::messaging::config::ATMConfig;
    use vti_common::auth::authcrypt_test_support::{
        DidKeyParty, genuine_authcrypt, plaintext_message,
    };

    let h = H::booted().await;
    let shared = (**h.state.secrets_resolver.as_ref().unwrap()).clone();
    let tdk = TDKSharedState::new(
        TDKConfig::builder()
            .with_load_environment(false)
            .with_secrets_resolver(own::gated_sdk_resolver(shared).await)
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let atm = ATM::new(
        ATMConfig::builder().build().unwrap(),
        std::sync::Arc::new(tdk),
    )
    .await
    .unwrap();

    let caller = DidKeyParty::from_seed([0x71; 32]);
    let messaging = h.messaging();
    let public = PublicKeyAgreement::from_raw_bytes(Curve::X25519, &h.public_key(&messaging))
        .expect("an X25519 key");
    let plaintext = plaintext_message(
        "https://example.org/level-two-probe/0.1/message",
        &caller.did,
        &h.did,
        json!({ "secret": "s3cr3t" }),
    );
    let jwe = genuine_authcrypt(&plaintext, &caller, (&messaging, &public));
    // Unpacked and bound to its caller: only the body (not a vault secret)
    // is left to refuse.
    match crate::operations::vault::upsert::unseal_secret(&atm, &caller.did, &jwe).await {
        Ok(_) | Err(crate::operations::vault::upsert::UnsealError::CleartextInvalid(_)) => {}
        Err(crate::operations::vault::upsert::UnsealError::UnpackFailed(e)) => {
            panic!("the messaging key does not open it: {e}")
        }
        Err(_) => panic!("unpacked but not bound to its authenticated caller"),
    }
}

/// TSP on the role keys: a peer resolving the VTA's DID finds its
/// `operational` key as the VID's signing key and its `messaging` X25519 key
/// as the encryption key, and a relationship invite sealed to that VID opens
/// with the keys the VTA holds.
#[cfg(feature = "tsp")]
#[tokio::test]
async fn tsp_reaches_a_level_two_vta_on_its_role_keys() {
    use affinidi_tsp::{DidVidResolver, PrivateVid, TspAgent};

    let h = H::booted().await;
    let vid = DidVidResolver::new(h.state.did_resolver.clone().unwrap())
        .resolve_did(&h.did)
        .await
        .expect("TSP resolves the VTA");
    assert_eq!(
        vid.signing_key.as_slice(),
        h.public_key(&h.operational()).as_slice()
    );
    assert_eq!(
        vid.encryption_key.as_slice(),
        h.public_key(&h.messaging()).as_slice()
    );

    let bytes = |s: affinidi_tdk::secrets_resolver::secrets::Secret| -> [u8; 32] {
        s.get_private_bytes().try_into().expect("32 bytes")
    };
    let signing = bytes(h.held(&h.operational()).await.unwrap());
    let decryption = bytes(h.held(&h.messaging()).await.unwrap());
    let vta = TspAgent::new();
    vta.add_private_vid(PrivateVid::from_keys(h.did.clone(), signing, decryption));

    let peer = TspAgent::new();
    let peer_vid = peer.create_vid("did:example:tsp-peer");
    peer.add_verified_vid(vid);
    vta.add_verified_vid(peer_vid);
    let invite = peer
        .send_relationship_invite("did:example:tsp-peer", &h.did)
        .expect("sealed to the VTA's VID");
    let received = vta
        .receive(&h.did, &invite.bytes)
        .expect("the VTA's held role keys open it");
    assert_eq!(received.sender, "did:example:tsp-peer");
}

/// HARD REQUIREMENT (ii) from the first boot: a level-2 install is read
/// strictly at once (it was minted raised), so a reboot with an unreadable
/// document refuses to start, and nothing falls back to `#key-0`.
#[tokio::test]
async fn a_level_two_install_with_an_unreadable_document_refuses_to_start() {
    let h = H::booted().await;
    assert!(
        crate::webvh_store::own_raised(&h.state.webvh_ks, &h.did)
            .await
            .unwrap()
    );
    h.state
        .webvh_ks
        .remove(format!("log:{}", h.did))
        .await
        .unwrap();
    let refused = own_raise::refuse_boot_if_unreadable(&h.did, Some(&h.state.webvh_ks), None)
        .await
        .expect_err("a level-2 VTA does not start on an unreadable document");
    assert!(refused.to_string().contains("level 2"), "{refused}");
    let keys = crate::self_keys::self_keys(&h.did, Some(&h.state.webvh_ks), None).await;
    assert!(
        !keys.authentication.vm_id.ends_with("#key-0"),
        "fell back to the convention: {}",
        keys.authentication.vm_id
    );
}

/// VTI-VTA-008: the minter is first boot's alone. Once the VTA has an
/// identity it refuses, and the network path to the same creation —
/// `vta/dids/create/1.4` at level 2 — is still held for its bound step-up,
/// for a super-admin too: the first-boot authority opened nothing on it.
#[tokio::test]
async fn the_first_boot_minter_opens_no_network_path() {
    let h = H::booted().await;
    let config = h.state.config.read().await.clone();
    let resolver = h.state.did_resolver.as_ref().unwrap();
    let deps = crate::operations::did_webvh::CreateDidWebvhDeps::from_app_state(
        &h.state, &config, resolver,
    );

    let again = create_own_identity(
        &deps,
        &h.state.dids_plans_ks,
        &FirstBootAuthority::for_tests(),
        OwnKeyRoleIdentity::new(VTA_URL, setup_services(), true),
    )
    .await
    .expect_err("an identity exists");
    assert!(
        again
            .to_string()
            .contains("already holds this VTA's identity"),
        "{again}"
    );

    let auth = AuthClaims {
        acr: "aal2".into(),
        ..crate::test_support::super_admin_claims()
    };
    let payload = json!({
        "contextId": "vta",
        "method": "webvh",
        "template": "vta-key-roles",
        "assuranceLevel": 2,
        "methodParameters": { "url": "https://other.example/" },
        "templateVars": { "URL": "https://other.example/" },
    });
    let uri = vta_sdk::trust_tasks::TASK_VTA_DIDS_CREATE_1_4;
    let preview =
        match create_key_role_identity(&deps, &h.state.dids_plans_ks, &auth, uri, &payload).await {
            Ok(KeyRoleCreate::Previewed { response, held }) => {
                assert!(
                    held,
                    "a level-2 creation over the network waits for its step-up"
                );
                response
            }
            Ok(other) => panic!("expected a held preview, got {other:?}"),
            Err(e) => panic!("the preview: {e}"),
        };
    let mut apply = payload;
    apply["previewId"] = preview["preview"]["previewId"].clone();
    match create_key_role_identity(&deps, &h.state.dids_plans_ks, &auth, uri, &apply).await {
        Ok(KeyRoleCreate::AwaitingStepUp(_)) => {}
        Ok(KeyRoleCreate::Applied(b)) => panic!("applied without a step-up: {b}"),
        Ok(other) => panic!("expected the step-up hold, got {other:?}"),
        Err(e) => panic!("the apply: {e}"),
    }
}
