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

/// A super-admin whose entry names other keys than the VTA's attestation keys is
/// told that, and not to restore a capability it holds.
#[tokio::test]
async fn a_level_two_vta_says_when_the_callers_key_filter_refuses_a_credential() {
    let h = H::booted().await;
    let auth = AuthClaims {
        acr: "aal2".into(),
        ..crate::test_support::super_admin_claims()
    };
    let entry = crate::acl::AclEntry::new(&auth.did, crate::acl::Role::Admin, "test");
    for (entry, says, never) in [
        (
            entry.clone().with_allowed_keys(Some(Default::default())),
            "not in the caller's allowed keys",
            "capabilit",
        ),
        (
            entry.with_capabilities(vec![vti_common::acl::Capability::Sign]),
            "--capabilities-all",
            "allowed keys",
        ),
    ] {
        crate::acl::store_acl_entry(&h.state.acl_ks, &entry)
            .await
            .unwrap();
        let out = crate::trust_tasks::credentials::handle_issue(
            &h.state,
            &auth,
            doc_with(
                &auth.did,
                vta_sdk::trust_tasks::TASK_VTA_CREDENTIALS_ISSUE_0_2,
                json!({ "holder": "did:key:z6MkHolderOfALevelTwoCredential",
                    "claims": { "role": "member" }, "validitySeconds": 3600u64 }),
            ),
        )
        .await;
        let body = String::from_utf8(out.body.to_vec()).unwrap();
        assert!(!out.status.is_success(), "{body}");
        assert!(body.contains(says) && !body.contains(never), "{body}");
    }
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

/// A level-2 VTA moved to the `hybrid` posture in place: its replies carry one
/// proof per key (`vta/contexts/secrets/2.0` *Conformance* item 10).
#[cfg(feature = "webvh")]
mod hybrid_replies {
    use super::*;
    use crate::acl::{AclEntry, Role};
    use vti_common::acl::Capability;

    const CONTEXT: &str = "holder-context";
    const POSTURE: &str = "https://trusttasks.org/spec/vta/dids/posture/set/1.0";

    /// An administrator unrestricted in context, signing as a fresh `did:key`
    /// (to answer its own step-ups).
    struct Admin {
        auth: AuthClaims,
        key: vta_sdk::trust_task_sign::HolderKey,
    }

    impl Admin {
        fn new() -> Self {
            let (did, seed, _) = vta_sdk::did_key::generate_did_key().unwrap();
            Self {
                auth: AuthClaims {
                    did: did.clone(),
                    role: Role::Admin,
                    allowed_contexts: Vec::new(),
                    session_id: "internal:test".into(),
                    access_expires_at: 0,
                    issued_at: 0,
                    amr: vec!["internal".into()],
                    acr: "aal2".into(),
                },
                key: vta_sdk::trust_task_sign::HolderKey::from_did_key(&did, seed).unwrap(),
            }
        }

        /// One asking on its own stored entry, as setup writes it for the
        /// first administrator: nothing narrowed, nothing granted.
        async fn first_of(state: &AppState) -> Self {
            let mut admin = Self::new();
            admin.auth.session_id = "a-session".into();
            admin.auth.amr = vec!["did".into()];
            let entry = AclEntry::new(&admin.auth.did, Role::Admin, "cli:bootstrap-admin");
            crate::acl::store_acl_entry(&state.acl_ks, &entry)
                .await
                .unwrap();
            admin
        }

        async fn posture(&self, state: &AppState, payload: Value) -> Value {
            use crate::auth::standing::{ClaimsSource, with_dispatch};
            let asked = crate::trust_tasks::dids_posture::handle_posture_set(
                state,
                &self.auth,
                doc_with(&self.auth.did, POSTURE, payload),
            );
            let out =
                with_dispatch(state, ClaimsSource::Unbacked, &self.auth, Vec::new(), asked).await;
            serde_json::from_slice(&out.body).unwrap()
        }

        /// Answer the step-up `held` asks of this administrator.
        async fn approve(&self, state: &AppState, held: &Value) {
            let hint = &held["payload"]["expects"][0]["hint"];
            let mut doc = doc_with(
                &self.auth.did,
                vta_sdk::trust_tasks::TASK_AUTH_STEP_UP_APPROVE_RESPONSE_0_7,
                json!({
                    "subject": self.auth.did,
                    "challenge": hint["challenge"],
                    "decision": "approved",
                }),
            );
            vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &self.key)
                .await
                .unwrap();
            let out =
                crate::trust_tasks::step_up::handle_approve_response(state, &self.auth, doc).await;
            let b: Value = serde_json::from_slice(&out.body).unwrap();
            assert_eq!(b["payload"]["status"], "recorded", "{b}");
        }

        /// Preview, hold, approve and apply `payload`.
        async fn set_posture(&self, state: &AppState, payload: Value) {
            let b = self.posture(state, payload.clone()).await;
            let preview = b
                .pointer("/payload/expects/0/hint/preview")
                .or_else(|| b.pointer("/payload/preview"))
                .cloned()
                .unwrap_or_else(|| panic!("no preview: {b}"));
            let mut apply = payload;
            apply["previewId"] = preview["previewId"].clone();
            let held = self.posture(state, apply.clone()).await;
            if held["payload"]["expects"][0]["hint"]["challenge"].is_string() {
                self.approve(state, &held).await;
            }
            let b = self.posture(state, apply).await;
            assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        }
    }

    /// A reply signed now by the VTA, as the spine signs every reply.
    async fn signed_now(state: &AppState) -> TrustTaskOutcome {
        crate::trust_tasks::sign_response(
            state,
            TrustTaskOutcome {
                status: axum::http::StatusCode::OK,
                body: serde_json::to_vec(&json!({
                    "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                    "type": "https://example.org/t#response",
                    "threadId": "urn:uuid:a-request",
                    "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
                    "recipient": "did:key:z6MkCaller",
                    "payload": {},
                }))
                .unwrap(),
                restart: false,
            },
        )
        .await
    }

    /// The first method `doc` lists under `authentication` whose key is
    /// ML-DSA-65.
    fn ml_dsa_65(doc: &Value) -> String {
        let listed: Vec<String> = doc["authentication"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        listed
            .into_iter()
            .find(|id| {
                doc["verificationMethod"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|m| m["id"] == json!(id))
                    .and_then(|m| m["publicKeyMultibase"].as_str())
                    .and_then(vta_sdk::keys::KeyType::from_public_multibase)
                    == Some(vta_sdk::keys::KeyType::MlDsa65)
            })
            .unwrap_or_else(|| panic!("no ML-DSA-65 authentication key: {doc}"))
    }

    impl H {
        /// [`H::booted`], whose replies carry one proof (its operational
        /// key's), then moved to `hybrid` in place and booted again, as a
        /// restart loads it: it holds the ML-DSA-65 key its document now lists
        /// under `authentication`. That key's method.
        async fn hybrid() -> (Self, String) {
            let (mut h, ml_dsa) = Self::raised_in_place().await;
            crate::operations::own_key_switch::mark_owed(&h.did);
            crate::operations::own_key_switch::switch_to_own_document(
                &h.did,
                &crate::server::own_key_stores(&h.state),
                &h.state,
                "test",
            )
            .await
            .expect("the keys load");
            let operational = h.operational();
            h.doc = Self::document_of(&h.state, &h.did).await;
            assert_eq!(h.operational(), operational, "still first: {}", h.doc);
            assert_eq!(ml_dsa_65(&h.doc), ml_dsa);
            (h, ml_dsa)
        }

        /// The booted level-2 VTA moved to `hybrid` through
        /// `vta/dids/posture/set` alone, asked by its first administrator: no
        /// switch, no restart.
        async fn raised_in_place() -> (Self, String) {
            let mut h = Self::booted().await;
            let reply: Value = serde_json::from_slice(&signed_now(&h.state).await.body).unwrap();
            assert!(
                reply["proof"].is_object(),
                "a classical VTA signs one proof: {reply}"
            );
            assert_eq!(reply["proof"]["verificationMethod"], json!(h.operational()));

            h.state.config.write().await.crypto.pq_hybrid_didcomm = true;
            Admin::first_of(&h.state)
                .await
                .set_posture(&h.state, json!({ "did": h.did, "posture": "hybrid" }))
                .await;
            let operational = h.operational();
            h.doc = Self::document_of(&h.state, &h.did).await;
            assert_eq!(h.doc["cryptoPosture"], "hybrid", "{}", h.doc);
            assert_eq!(h.operational(), operational, "still first: {}", h.doc);
            let ml_dsa = ml_dsa_65(&h.doc);
            (h, ml_dsa)
        }

        /// A level-1 did:webvh the VTA mints in [`CONTEXT`], set as its DID;
        /// what its creation answered.
        async fn context_did(
            &self,
        ) -> vta_sdk::protocols::did_management::create::CreateDidWebvhResultBody {
            use crate::operations::did_webvh::{
                CreateDidWebvhDeps, CreateDidWebvhParams, create_did_webvh,
            };
            crate::contexts::create_context(&self.state.contexts_ks, CONTEXT, "Holder")
                .await
                .unwrap();
            let created = {
                let config = self.state.config.read().await;
                let resolver = self.state.did_resolver.as_ref().unwrap();
                let deps = CreateDidWebvhDeps::from_app_state(&self.state, &config, resolver);
                create_did_webvh(
                    &deps,
                    &crate::test_support::super_admin_claims(),
                    CreateDidWebvhParams {
                        context_id: CONTEXT.into(),
                        server_id: None,
                        url: Some("https://holder.example/".into()),
                        path_mode: Default::default(),
                        domain: None,
                        label: Some("holder".into()),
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
            };
            let mut record = crate::contexts::get_context(&self.state.contexts_ks, CONTEXT)
                .await
                .unwrap()
                .unwrap();
            record.did = Some(created.did.clone());
            crate::contexts::store_context(&self.state.contexts_ks, &record)
                .await
                .unwrap();
            created
        }

        /// `request`, sent end to end through the spine as `auth`: the reply.
        async fn through_spine(&self, auth: &AuthClaims, request: &Value) -> Value {
            let outcome = crate::trust_tasks::dispatch_trust_task_core(
                &self.state,
                auth,
                &serde_json::to_vec(request).unwrap(),
                crate::trust_tasks::transport::TransportConfidentiality::EndToEnd,
            )
            .await;
            serde_json::from_slice(&outcome.body).expect("a reply document")
        }
    }

    /// The SDK's detached client for the VTA `h`, reading its document from a
    /// resolver seeded with it; the client's DID.
    async fn sdk_client(h: &H) -> (vta_sdk::client::detached::DetachedTrustTasks, String) {
        let (client_did, client_seed, _) = vta_sdk::did_key::generate_did_key().unwrap();
        let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        resolver
            .add_did_document(&h.did, serde_json::from_value(h.doc.clone()).unwrap())
            .await;
        let tasks =
            vta_sdk::client::detached::DetachedTrustTasks::new(vta_sdk::client::ClientIdentity {
                client_did: client_did.clone(),
                private_key_multibase: client_seed,
                vta_did: h.did.clone(),
                verification_method: None,
                ml_dsa_65: None,
            })
            .with_reply_resolver(resolver);
        (tasks, client_did)
    }

    /// The reply's proofs: the operational key's `eddsa-jcs-2022` proof and
    /// the ML-DSA-65 key's `mldsa65-jcs-2024` proof, both `authentication`,
    /// with one `created`.
    fn assert_dual_signed(reply: &Value, operational: &str, ml_dsa: &str) {
        let proofs = reply["proof"]
            .as_array()
            .unwrap_or_else(|| panic!("a proof set: {reply}"));
        let members: Vec<(&str, &str, &str)> = proofs
            .iter()
            .map(|p| {
                (
                    p["verificationMethod"].as_str().unwrap_or_default(),
                    p["cryptosuite"].as_str().unwrap_or_default(),
                    p["proofPurpose"].as_str().unwrap_or_default(),
                )
            })
            .collect();
        assert_eq!(
            members,
            [
                (operational, "eddsa-jcs-2022", "authentication"),
                (ml_dsa, "mldsa65-jcs-2024", "authentication"),
            ],
            "{reply}"
        );
        assert_eq!(proofs[0]["created"], proofs[1]["created"], "{reply}");
    }

    /// `reply` with only its classical proof.
    fn classical_only(reply: &Value) -> Value {
        let mut stripped = reply.clone();
        stripped["proof"] = reply["proof"][0].clone();
        stripped
    }

    /// `vta/contexts/secrets/2.0` *Conformance* item 10, producer item 4: a
    /// VTA whose DID lists an ML-DSA authentication key answers
    /// `vta/contexts/secrets` 2.0 and 1.0, and every other task, with a proof
    /// set — its operational key's proof and its ML-DSA key's — and the SDK,
    /// which refuses a reply from such a VTA without the ML-DSA proof, opens
    /// each. The same reply with the ML-DSA proof taken out is refused
    /// (`ClassicalReplyProof`).
    #[tokio::test]
    async fn a_hybrid_vta_signs_every_reply_with_both_keys_and_the_sdk_opens_them() {
        use vta_sdk::error::VtaError;
        let (h, ml_dsa) = H::hybrid().await;
        let operational = h.operational();
        let created = h.context_did().await;
        let did = created.did.clone();
        let (tasks, client_did) = sdk_client(&h).await;
        vti_common::acl::store_acl_entry(
            &h.state.acl_ks,
            // An admin of the context alone, which 1.0 needs to export
            // (VTI-VTA-003) and 2.0 accepts.
            &AclEntry::new(&client_did, Role::Admin, "did:key:zRoot")
                .with_contexts(vec![CONTEXT.to_string()])
                .with_capabilities(vec![
                    Capability::ContextSecretsRelease,
                    Capability::KeyExport,
                ]),
        )
        .await
        .unwrap();
        let auth = AuthClaims {
            did: client_did.clone(),
            role: Role::Admin,
            allowed_contexts: vec![CONTEXT.to_string()],
            ..crate::test_support::super_admin_claims()
        };

        // 2.0: sealed to the request's key, opened by it.
        let mut request = tasks.context_secrets_sealed_request(CONTEXT).await.unwrap();
        let reply = h.through_spine(&auth, request.request().document()).await;
        assert_dual_signed(&reply, &operational, &ml_dsa);
        let err = tasks
            .open_context_secrets_sealed_reply(&mut request, classical_only(&reply), Some(&did))
            .await
            .expect_err("a classical proof alone is refused");
        assert!(matches!(err, VtaError::ClassicalReplyProof(_)), "{err:?}");
        let release = tasks
            .open_context_secrets_sealed_reply(&mut request, reply, Some(&did))
            .await
            .expect("the SDK opens the dual-signed 2.0 reply");
        assert_eq!(release.did(), did);
        release
            .check_against(&created.did_document.expect("the created document"))
            .expect("the released keys are the published ones");

        // 1.0: the keys under the same two proofs.
        let request = tasks
            .request(
                vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_1_0,
                json!({ "id": CONTEXT }),
            )
            .await
            .unwrap();
        let reply = h.through_spine(&auth, request.document()).await;
        assert_dual_signed(&reply, &operational, &ml_dsa);
        let err = tasks
            .open_reply(&request, classical_only(&reply))
            .await
            .expect_err("a classical proof alone is refused");
        assert!(matches!(err, VtaError::ClassicalReplyProof(_)), "{err:?}");
        let payload = tasks
            .open_reply(&request, reply)
            .await
            .expect("the SDK opens the dual-signed 1.0 reply");
        assert!(payload["secrets"].is_array(), "{payload}");

        // Another task: a proof set too, and it verifies.
        let request = tasks
            .request(
                vta_sdk::trust_tasks::TASK_CONTEXTS_GET_1_0,
                json!({ "id": CONTEXT }),
            )
            .await
            .unwrap();
        let reply = h.through_spine(&auth, request.document()).await;
        assert_dual_signed(&reply, &operational, &ml_dsa);
        let context = tasks
            .open_reply(&request, reply)
            .await
            .expect("another task's dual-signed reply verifies");
        assert_eq!(context["id"], CONTEXT, "{context}");
    }

    /// A hybrid VTA never answers with its classical proof alone: with its
    /// ML-DSA authentication key's secret gone, a success is withheld as a
    /// 500 naming that key — the work done, the answer not signed short.
    #[tokio::test]
    async fn a_hybrid_vta_without_its_ml_dsa_key_sends_no_classical_only_reply() {
        use affinidi_tdk::secrets_resolver::SecretsResolver as _;
        let (h, ml_dsa) = H::hybrid().await;
        assert!(h.held(&ml_dsa).await.is_some(), "it was held");
        let shared = h.state.secrets_resolver.as_ref().unwrap();
        shared.remove_secret(&ml_dsa).await;
        assert!(h.held(&ml_dsa).await.is_none(), "it is gone");

        let out = signed_now(&h.state).await;
        assert_eq!(out.status, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        let b: Value = serde_json::from_slice(&out.body).unwrap();
        assert_eq!(b["payload"]["code"], "internalError", "{b}");
        let message = b["payload"]["message"].as_str().unwrap();
        assert!(message.contains(&ml_dsa), "{b}");
        assert!(message.contains("ML-DSA"), "{b}");
        assert!(b.get("proof").is_none(), "{b}");
    }

    /// A refusal from a hybrid VTA that holds its ML-DSA key is a proof set
    /// too: the same two proofs as a success.
    #[tokio::test]
    async fn a_hybrid_vtas_refusal_carries_both_proofs() {
        let (h, ml_dsa) = H::hybrid().await;
        let out = crate::trust_tasks::sign_response(
            &h.state,
            TrustTaskOutcome {
                status: axum::http::StatusCode::BAD_REQUEST,
                body: serde_json::to_vec(&json!({
                    "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                    "type": "https://trusttasks.org/spec/trust-task-error/0.5",
                    "threadId": "urn:uuid:a-request",
                    "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
                    "recipient": "did:key:z6MkCaller",
                    "payload": { "code": "permissionDenied", "message": "no" },
                }))
                .unwrap(),
                restart: false,
            },
        )
        .await;
        assert_eq!(out.status, axum::http::StatusCode::BAD_REQUEST);
        let b: Value = serde_json::from_slice(&out.body).unwrap();
        assert_dual_signed(&b, &h.operational(), &ml_dsa);
    }

    /// A retired ML-DSA authentication key signs no reply, and its retirement
    /// does not leave the classical proof to answer alone: the success is
    /// withheld (VTI-KEY-125).
    #[tokio::test]
    async fn a_retired_ml_dsa_key_signs_no_reply() {
        let (h, ml_dsa) = H::hybrid().await;
        let secret = h.held(&ml_dsa).await.expect("held");
        crate::operations::own_identity::retire_own_material(&secret);
        let out = signed_now(&h.state).await;
        assert_eq!(out.status, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        let b: Value = serde_json::from_slice(&out.body).unwrap();
        let message = b["payload"]["message"].as_str().unwrap();
        assert!(
            message.contains("retired") && message.contains(&ml_dsa),
            "{b}"
        );
        assert!(b.get("proof").is_none(), "{b}");
    }

    /// Replies read what their post-quantum proof needs from the live ids,
    /// never the store: a hybrid VTA whose own document can no longer be read
    /// still signs both proofs until its ids are read again. Read again — as
    /// boot and a switch read them — an unreadable document withholds
    /// successes rather than signing them classical-only.
    #[tokio::test]
    async fn an_unreadable_own_document_never_makes_replies_classical() {
        use crate::operations::own_identity::ReplyPqKey;
        let (h, ml_dsa) = H::hybrid().await;
        assert_eq!(
            h.state.own_keys.snapshot().reply_pq,
            ReplyPqKey::MlDsa65(ml_dsa.clone())
        );
        crate::webvh_store::store_did_log(&h.state.webvh_ks, &h.did, "not a log")
            .await
            .unwrap();
        // No per-reply read: the snapshot still holds.
        let b: Value = serde_json::from_slice(&signed_now(&h.state).await.body).unwrap();
        assert_dual_signed(&b, &h.operational(), &ml_dsa);

        // Boot's and an in-place change's read: unreadable, so withheld.
        assert_eq!(
            crate::self_keys::reply_pq_key(&h.did, Some(&h.state.webvh_ks), None).await,
            ReplyPqKey::Unreadable
        );
        let stores = crate::server::own_key_stores(&h.state);
        crate::operations::own_key_switch::refresh_reply_pq(&h.did, &stores, &h.state.own_keys)
            .await;
        let out = signed_now(&h.state).await;
        assert_eq!(out.status, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        let b: Value = serde_json::from_slice(&out.body).unwrap();
        assert!(b.get("proof").is_none(), "{b}");

        // A switch on the unreadable document fails closed as well: no
        // success is ever signed with the classical proof alone.
        crate::operations::own_key_switch::mark_owed(&h.did);
        assert!(
            crate::operations::own_key_switch::switch_to_own_document(
                &h.did, &stores, &h.state, "test",
            )
            .await
            .is_err()
        );
        let out = signed_now(&h.state).await;
        let b: Value = serde_json::from_slice(&out.body).unwrap();
        assert!(
            !(out.status.is_success() && b["proof"].is_object()),
            "never a classical-only success: {b}"
        );
    }

    /// The own document read with its keys published as JWKs instead of
    /// Multikeys: the same reply key, whose secret this VTA holds, so replies
    /// carry both proofs.
    #[tokio::test]
    async fn an_own_document_publishing_jwks_still_gives_both_proofs() {
        use crate::operations::own_identity::ReplyPqKey;
        let (h, ml_dsa) = H::hybrid().await;
        let mut doc = h.doc.clone();
        let mut rewritten = 0;
        for method in doc["verificationMethod"].as_array_mut().unwrap() {
            let multikey = method["publicKeyMultibase"].as_str().unwrap().to_string();
            // Key-agreement keys with no JWK form stay as they are.
            if let Ok(jwk) = affinidi_crypto::JWK::from_multikey(&multikey) {
                let method = method.as_object_mut().unwrap();
                method.remove("publicKeyMultibase");
                method.insert("type".into(), json!("JsonWebKey"));
                method.insert("publicKeyJwk".into(), serde_json::to_value(&jwk).unwrap());
                rewritten += usize::from(method["id"] == json!(ml_dsa));
            }
        }
        assert_eq!(rewritten, 1, "the ML-DSA key became a JWK: {doc}");

        h.state.own_keys.set_reply_pq(ReplyPqKey::None);
        h.state
            .own_keys
            .set_reply_pq(crate::self_keys::reply_pq_key_of(&h.did, &doc));
        let reply: Value = serde_json::from_slice(&signed_now(&h.state).await.body).unwrap();
        assert_dual_signed(&reply, &h.operational(), &ml_dsa);
    }

    /// The HCP push's embedded response is signed as every reply is: both
    /// proofs.
    #[cfg(feature = "hcp")]
    #[tokio::test]
    async fn an_hcp_outbound_response_carries_both_proofs() {
        let (h, ml_dsa) = H::hybrid().await;
        let mut doc = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": "https://example.org/t#response",
            "threadId": "urn:uuid:a-request",
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "recipient": "did:key:z6MkCaller",
            "payload": {},
        });
        assert!(crate::trust_tasks::sign_outbound_response(&h.state, &mut doc).await);
        assert_dual_signed(&doc, &h.operational(), &ml_dsa);
    }

    /// A hybrid VTA's request carries both proofs to a recipient that is `pq`,
    /// or `hybrid` and known to accept them, and one classical proof to any
    /// other, one whose document cannot be read included: at every door it
    /// signs a request or an approval prompt.
    #[tokio::test]
    async fn a_hybrid_vtas_request_carries_both_proofs_where_the_recipient_needs_them() {
        const HYBRID: &str = "did:web:hybrid.example";
        const UNKNOWN: &str = "did:web:not-seen-yet.example";
        const PQ: &str = "did:web:pq.example";
        const CLASSICAL: &str = "did:web:classical.example";
        let (mut h, ml_dsa) = H::hybrid().await;
        // Without this VTA's own document: its store has it.
        let resolver = crate::operations::request_proofs::tests::resolver_with(&[
            (HYBRID, Some("hybrid")),
            (UNKNOWN, Some("hybrid")),
            (PQ, Some("pq")),
            (CLASSICAL, None),
        ])
        .await;
        h.state.did_resolver = Some(resolver.clone());
        let set = json!({ "proof": [
            { "cryptosuite": "eddsa-jcs-2022" },
            { "cryptosuite": "mldsa65-jcs-2024" },
        ]});
        assert!(
            crate::operations::proof_set_peers::learn(
                &h.state.service_state_ks,
                Some(&resolver),
                HYBRID,
                &set
            )
            .await
        );
        let request = |recipient: Option<&str>| {
            let mut doc = json!({
                "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                "type": "https://example.org/t",
                "issuer": h.did,
                "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
                "payload": {},
            });
            if let Some(recipient) = recipient {
                doc["recipient"] = json!(recipient);
            }
            doc
        };
        let check = |doc: &Value, both: bool| {
            if both {
                assert_dual_signed(doc, &h.operational(), &ml_dsa);
            } else {
                assert_eq!(doc["proof"]["cryptosuite"], "eddsa-jcs-2022", "{doc}");
                assert_eq!(doc["proof"]["verificationMethod"], h.operational(), "{doc}");
                assert_eq!(doc["proof"]["proofPurpose"], "authentication", "{doc}");
            }
        };
        let prompt = |recipient: Option<&'static str>| {
            let (state, did) = (h.state.clone(), h.did.clone());
            let mut doc = request(recipient);
            async move {
                let classical = load_operational_secret(&state, &did, "test").await.unwrap();
                let keys = own_prompt_keys(&state, classical, recipient).await.unwrap();
                assert!(sign_prompt_with(&keys, &mut doc).await);
                doc
            }
        };
        for (recipient, both) in [
            (HYBRID, true),
            (UNKNOWN, false),
            (PQ, true),
            (CLASSICAL, false),
            (
                "did:key:z6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv",
                false,
            ),
            ("did:web:nowhere.invalid", false),
        ] {
            let mut doc = request(Some(recipient));
            assert!(sign_outbound_request(&h.state, &mut doc).await);
            check(&doc, both);
            #[cfg(any(feature = "didcomm", feature = "tsp"))]
            {
                let bridge = crate::didcomm_bridge::DIDCommBridge::placeholder();
                bridge.set_live_document_signer(
                    h.state.secrets_resolver.clone().unwrap(),
                    h.state.own_keys.clone(),
                );
                bridge.set_proof_set_peers(h.state.service_state_ks.clone());
                let mut doc = request(Some(recipient));
                assert!(bridge.sign_request_to_recipient(&resolver, &mut doc).await);
                check(&doc, both);
            }
            check(&prompt(Some(recipient)).await, both);
        }
        // Any of several approvers may answer: no recipient, one proof.
        check(&prompt(None).await, false);

        // The ML-DSA key gone: what needs it is not signed, the rest is.
        let secret = h.held(&ml_dsa).await.expect("held");
        crate::operations::own_identity::retire_own_material(&secret);
        let mut doc = request(Some(HYBRID));
        assert!(!sign_outbound_request(&h.state, &mut doc).await);
        assert!(doc.get("proof").is_none(), "{doc}");
        let mut doc = request(Some(CLASSICAL));
        assert!(sign_outbound_request(&h.state, &mut doc).await);
        check(&doc, false);
    }

    /// A document from `h` to itself: `h` stands for the service too, the one
    /// hybrid identity these tests hold keys of.
    fn to_itself(h: &H, type_uri: &str, payload: Value) -> Value {
        json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": type_uri,
            "issuer": h.did,
            "recipient": h.did,
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": payload,
        })
    }

    /// `h` with a resolver that has its document, where nothing is known of it.
    async fn hybrid_and_resolvable() -> (H, String) {
        let (mut h, ml_dsa) = H::hybrid().await;
        let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        // Without its services: the test's own endpoint answers for it.
        let mut doc = h.doc.clone();
        doc["service"] = json!([]);
        resolver
            .add_did_document(&h.did, serde_json::from_value(doc).unwrap())
            .await;
        h.state.did_resolver = Some(resolver);
        h.state.endpoint_policy = vta_sdk::http::EndpointPolicy::private_allowed();
        (h, ml_dsa)
    }

    /// A hybrid service this VTA does not know refuses its one proof. The
    /// refusal, signed with a set, teaches that the service accepts one: the
    /// caller hears that trying again may work, nothing is sent again by
    /// itself, and the next request carries a set. A later reply with one
    /// proof leaves that as it is.
    #[tokio::test]
    async fn a_refusal_signed_with_a_set_teaches_that_the_service_accepts_one() {
        use crate::error::AppError;
        use crate::operations::outbound::{Outbound, ReplyTrust};
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let (h, ml_dsa) = hybrid_and_resolvable().await;
        let secrets = h.state.secrets_resolver.clone().unwrap();
        let both = own_keys_of(&secrets, &h.state.own_keys.snapshot())
            .await
            .unwrap()
            .unwrap_or_else(|_| panic!("the keys load"));
        let answer = async |keys: &[affinidi_secrets_resolver::secrets::Secret],
                            type_uri: &str,
                            payload: Value| {
            let server = MockServer::start().await;
            let mut reply = to_itself(&h, type_uri, payload);
            reply["threadId"] = json!("urn:uuid:the-request");
            assert!(sign_as_authentication_with(keys, &mut reply, EnvelopeRole::Response).await);
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&reply))
                .expect(1)
                .mount(&server)
                .await;
            server
        };
        let own = crate::operations::internal_authority::claims_everywhere("internal:test");
        let send = async |server: &MockServer, doc: Value| {
            Outbound::from_app_state(&h.state, h.state.did_resolver.as_ref().unwrap(), &own)
                .with_https_base(Some(server.uri()))
                .rest_only()
                .send(&h.did, doc, ReplyTrust::SignedByRecipient)
                .await
        };
        let request = async || {
            let mut doc = to_itself(&h, "https://example.org/spec/vta/test/0.1", json!({}));
            assert!(sign_outbound_request(&h.state, &mut doc).await);
            doc
        };
        const ERROR: &str = "https://trusttasks.org/spec/trust-task-error/0.5";
        let invalid = json!({ "code": "proofInvalid", "message": "no" });

        // By another identity, which has no proof to add: the refusal stands.
        let mut other = request().await;
        other["issuer"] = json!("did:web:persona.example");
        let server = answer(&both, ERROR, invalid.clone()).await;
        let reply = send(&server, other).await.unwrap();
        assert_eq!(reply["payload"]["code"], "proofInvalid");
        assert!(
            crate::operations::proof_set_peers::forget(&h.state.service_state_ks, &h.did)
                .await
                .unwrap(),
            "learned all the same"
        );

        let first = request().await;
        assert_eq!(first["proof"]["cryptosuite"], "eddsa-jcs-2022", "{first}");
        let server = answer(&both, ERROR, invalid.clone()).await;
        let refused = send(&server, first).await.unwrap_err();
        assert!(matches!(&refused, AppError::Conflict(m) if m.contains("trying again may work")));

        let second = request().await;
        assert_dual_signed(&second, &h.operational(), &ml_dsa);
        // Refused with a set on it: that is the service's answer, as before.
        let server = answer(&both, ERROR, invalid).await;
        let reply = send(&server, second).await.unwrap();
        assert_eq!(reply["payload"]["code"], "proofInvalid");

        let server = answer(
            &both[..1],
            "https://example.org/spec/vta/test/0.1#response",
            json!({}),
        )
        .await;
        send(&server, request().await).await.unwrap();
        assert_dual_signed(&request().await, &h.operational(), &ml_dsa);
    }

    /// A caller that signs its request with a set accepts one. Only a caller in
    /// the ACL is remembered, and only for a set that verified.
    #[tokio::test]
    async fn a_callers_proof_set_teaches_only_of_a_caller_in_the_acl() {
        use crate::operations::proof_set_peers::{is_known, list};
        let (h, _) = hybrid_and_resolvable().await;
        let ks = &h.state.service_state_ks;
        let auth = AuthClaims {
            did: h.did.clone(),
            ..crate::test_support::super_admin_claims()
        };
        let secrets = h.state.secrets_resolver.clone().unwrap();
        let both = own_keys_of(&secrets, &h.state.own_keys.snapshot())
            .await
            .unwrap()
            .unwrap_or_else(|_| panic!("the keys load"));
        let request = async || {
            let mut doc = to_itself(&h, vta_sdk::trust_tasks::TASK_ACL_LIST_0_4, json!({}));
            assert!(sign_as_authentication_with(&both, &mut doc, EnvelopeRole::Request).await);
            doc
        };
        crate::acl::delete_acl_entry(&h.state.acl_ks, &h.did)
            .await
            .ok();
        h.through_spine(&auth, &request().await).await;
        assert!(list(ks).await.unwrap().0.is_empty(), "not in the ACL");

        crate::acl::store_acl_entry(
            &h.state.acl_ks,
            &crate::acl::AclEntry::new(h.did.clone(), crate::acl::Role::Admin, "test"),
        )
        .await
        .unwrap();
        let mut forged = request().await;
        forged["payload"] = json!({ "changed": true });
        h.through_spine(&auth, &forged).await;
        assert!(list(ks).await.unwrap().0.is_empty(), "it does not verify");
        h.through_spine(&auth, &request().await).await;
        assert!(is_known(ks, &h.did).await);
    }

    /// What this VTA's own document asks for decides before any recipient's: a
    /// `pq` VTA's requests and prompts always carry both proofs, and one whose
    /// own document cannot be read signs neither with one classical proof. No
    /// resolver is configured here: the own document comes from the store.
    #[tokio::test]
    async fn a_vtas_own_document_decides_its_requests_before_the_recipients_do() {
        use crate::operations::own_identity::ReplyPqKey;
        let (mut h, ml_dsa) = H::hybrid().await;
        h.state.did_resolver = None;
        let document = |h: &H| {
            json!({
                "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                "type": "https://example.org/t",
                "issuer": h.did,
                "recipient": "did:web:classical.example",
                "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
                "payload": {},
            })
        };
        let recipients = [Some("did:web:classical.example"), None];

        h.state
            .own_keys
            .set_reply_pq(ReplyPqKey::MlDsa65Always(ml_dsa.clone()));
        let mut doc = document(&h);
        assert!(sign_outbound_request(&h.state, &mut doc).await);
        assert_dual_signed(&doc, &h.operational(), &ml_dsa);
        let classical = load_operational_secret(&h.state, &h.did, "test")
            .await
            .unwrap();
        let keys = own_prompt_keys_each(&h.state, classical.clone(), &recipients)
            .await
            .unwrap();
        assert_eq!(keys.iter().map(Vec::len).collect::<Vec<_>>(), [2, 2]);

        // Read from the store, as boot and a switch read it.
        crate::webvh_store::store_did_log(&h.state.webvh_ks, &h.did, "not a log")
            .await
            .unwrap();
        crate::operations::own_key_switch::refresh_reply_pq(
            &h.did,
            &crate::server::own_key_stores(&h.state),
            &h.state.own_keys,
        )
        .await;
        assert_eq!(h.state.own_keys.snapshot().reply_pq, ReplyPqKey::Unreadable);
        let mut doc = document(&h);
        assert!(!sign_outbound_request(&h.state, &mut doc).await);
        assert!(doc.get("proof").is_none(), "{doc}");
        assert!(
            own_prompt_keys_each(&h.state, classical, &recipients)
                .await
                .is_err()
        );
    }

    /// The in-place raise alone — `vta/dids/posture/set`, no switch and no
    /// restart — makes the very next reply carry the ML-DSA proof, or withhold
    /// a success while the key is not yet held: never one classical proof from
    /// a DID that now lists an ML-DSA authentication key.
    #[tokio::test]
    async fn the_reply_after_an_in_place_raise_is_never_classical_only() {
        use crate::operations::own_identity::ReplyPqKey;
        crate::operations::did_webvh::key_roles_posture::AT_INSTALL
            .with(|at| at.borrow_mut().take());
        let (h, ml_dsa) = H::raised_in_place().await;
        assert_eq!(
            h.state.own_keys.snapshot().reply_pq,
            ReplyPqKey::MlDsa65(ml_dsa.clone()),
            "set by the raise itself"
        );
        // Set before the keys loaded: as the install began, the reply key was
        // already named and not yet held, so a reply then was withheld.
        let at_install = crate::operations::did_webvh::key_roles_posture::AT_INSTALL
            .with(|at| at.borrow_mut().take())
            .expect("the raise installed its keys");
        assert_eq!(at_install.reply_pq, ReplyPqKey::MlDsa65(ml_dsa.clone()));
        assert!(
            !at_install.held.contains(&ml_dsa),
            "not yet held: {:?}",
            at_install.held
        );
        let out = signed_now(&h.state).await;
        let b: Value = serde_json::from_slice(&out.body).unwrap();
        if out.status.is_success() {
            assert_dual_signed(&b, &h.operational(), &ml_dsa);
        } else {
            assert_eq!(out.status, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
            assert!(b.get("proof").is_none(), "{b}");
        }
    }

    /// A refresh whose document read is overtaken — by a switch's `store`, by
    /// a posture change's set, or by `note_held` as keys are installed — leaves
    /// what overtook it: compare-and-set against the ids read first.
    #[tokio::test]
    async fn a_stale_reply_key_read_never_overwrites_a_newer_one() {
        use crate::operations::own_identity::ReplyPqKey;
        let (h, ml_dsa) = H::hybrid().await;
        let live = &h.state.own_keys;
        let want = ReplyPqKey::MlDsa65(ml_dsa.clone());

        // `note_held`: keys installed while the read is in flight.
        let before = live.snapshot();
        let secret = h.held(&ml_dsa).await.expect("held");
        crate::operations::own_identity::replace_own_secrets(&h.state, &[], &[secret], false).await;
        assert!(!live.set_reply_pq_if_current(&before, ReplyPqKey::None));
        assert_eq!(live.snapshot().reply_pq, want);

        // `store`: a switch stores ids while the read is in flight.
        let before = live.snapshot();
        live.store((*before).clone());
        assert!(!live.set_reply_pq_if_current(&before, ReplyPqKey::None));
        assert_eq!(live.snapshot().reply_pq, want);

        // A posture change's set.
        let before = live.snapshot();
        live.set_reply_pq(ReplyPqKey::NotSignable);
        assert!(!live.set_reply_pq_if_current(&before, ReplyPqKey::None));
        assert_eq!(live.snapshot().reply_pq, ReplyPqKey::NotSignable);

        // Not overtaken: set.
        let current = live.snapshot();
        assert!(live.set_reply_pq_if_current(&current, want.clone()));
        assert_eq!(live.snapshot().reply_pq, want);
    }

    /// The post-quantum keys `doc` lists — ML-DSA-65, X-Wing
    /// (`mlkem768x25519`) and ML-KEM-1024 — by method id.
    fn pq_ids(doc: &Value) -> Vec<String> {
        use vta_sdk::keys::KeyType;
        doc["verificationMethod"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|m| {
                m["publicKeyMultibase"]
                    .as_str()
                    .and_then(KeyType::from_public_multibase)
                    .is_some_and(|t| {
                        matches!(
                            t,
                            KeyType::MlDsa65 | KeyType::MlKem768X25519 | KeyType::MlKem1024
                        )
                    })
            })
            .map(|m| m["id"].as_str().unwrap().to_string())
            .collect()
    }

    /// A switch racing a raise: the raise publishes and installs its keys
    /// between the switch's load and its store. The store finds the document
    /// moved and loads again, so the switch lands on the new document and
    /// retires none of the post-quantum keys the raise installed.
    #[tokio::test]
    async fn a_document_moving_between_load_and_store_reloads_and_retires_no_new_key() {
        use crate::operations::own_key_switch::{
            between_load_and_store, clear_owed, mark_owed, switch_to_own_document,
        };
        let mut h = H::booted().await;
        h.state.config.write().await.crypto.pq_hybrid_didcomm = true;
        mark_owed(&h.did);
        let (state, did) = (h.state.clone(), h.did.clone());
        between_load_and_store().insert(
            h.did.clone(),
            Box::pin(async move {
                // A posture change is refused while a switch is owed; the race
                // is with one not owed (an own rotation's switch).
                clear_owed(&did);
                Admin::new()
                    .set_posture(&state, json!({ "did": did, "posture": "hybrid" }))
                    .await;
            }),
        );
        let switched = switch_to_own_document(
            &h.did,
            &crate::server::own_key_stores(&h.state),
            &h.state,
            "test",
        )
        .await
        .expect("loaded again and switched");
        assert!(
            !between_load_and_store().contains_key(&h.did),
            "the raise ran"
        );
        h.doc = H::document_of(&h.state, &h.did).await;
        assert_eq!(h.doc["cryptoPosture"], "hybrid", "{}", h.doc);
        let pq = pq_ids(&h.doc);
        let ml_dsa = ml_dsa_65(&h.doc);
        assert!(pq.contains(&ml_dsa), "{pq:?}");
        assert!(
            pq.len() >= 2,
            "the raise lists more than its ML-DSA key: {pq:?}"
        );
        for id in &pq {
            assert!(h.held(id).await.is_some(), "{id} held and not retired");
        }
        if let Some(switched) = switched {
            for id in &pq {
                assert!(!switched.retired.contains(id), "{id} retired: {switched:?}");
            }
        }
        let b: Value = serde_json::from_slice(&signed_now(&h.state).await.body).unwrap();
        assert_dual_signed(&b, &h.operational(), &ml_dsa);
    }

    /// The running VTA as a holder, counting how often its session is ended.
    struct Counting<'a>(&'a AppState, std::sync::atomic::AtomicUsize);

    impl crate::operations::own_identity::OwnSecretHolders for Counting<'_> {
        fn holders(&self) -> Vec<affinidi_tdk::secrets_resolver::ThreadedSecretsResolver> {
            self.0.holders()
        }
        fn end_sessions(&self) -> crate::operations::own_identity::EndSessions<'_> {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.0.end_sessions()
        }
        fn live_keys(&self) -> Option<crate::operations::own_identity::LiveOwnKeys> {
            self.0.live_keys()
        }
    }

    impl Counting<'_> {
        fn ended(&self) -> usize {
            self.1.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    /// An own rotation's switch (`switch_after_replace`, owing the end of the
    /// session a replaced key authenticated) racing a raise between its load
    /// and its store: it loads again and switches, and the session is ended.
    #[tokio::test]
    async fn an_own_rotation_switch_racing_a_raise_ends_the_replaced_keys_session() {
        use crate::operations::own_key_switch::{between_load_and_store, switch_after_replace};
        let h = H::booted().await;
        h.state.config.write().await.crypto.pq_hybrid_didcomm = true;
        // Owed, so the switch runs though the ids are unchanged. A posture
        // change is refused while a switch is owed, so the raise clears it:
        // the race is with a switch that is not owed.
        crate::operations::own_key_switch::mark_owed(&h.did);
        let (state, did) = (h.state.clone(), h.did.clone());
        between_load_and_store().insert(
            h.did.clone(),
            Box::pin(async move {
                crate::operations::own_key_switch::clear_owed(&did);
                Admin::new()
                    .set_posture(&state, json!({ "did": did, "posture": "hybrid" }))
                    .await;
            }),
        );
        let holders = Counting(&h.state, std::sync::atomic::AtomicUsize::new(0));
        let out = switch_after_replace(
            &h.did,
            &crate::server::own_key_stores(&h.state),
            &holders,
            "test",
            true,
        )
        .await;
        assert!(out.is_ok(), "{out:?}");
        assert_eq!(
            holders.ended(),
            1,
            "the replaced key's session is ended once"
        );
        let doc = H::document_of(&h.state, &h.did).await;
        let ml_dsa = ml_dsa_65(&doc);
        assert!(
            h.held(&ml_dsa).await.is_some(),
            "the raise's key stays held"
        );
    }

    /// A switch owing a session's end that fails — its document unreadable
    /// once the keys are loaded — ends that session: whatever the failure, a
    /// session a replaced key authenticated never outlives it.
    #[tokio::test]
    async fn a_failed_switch_after_a_replace_ends_the_replaced_keys_session() {
        use crate::operations::own_key_switch::{between_load_and_store, switch_after_replace};
        let h = H::booted().await;
        let (ks, did) = (h.state.webvh_ks.clone(), h.did.clone());
        between_load_and_store().insert(
            h.did.clone(),
            Box::pin(async move {
                crate::webvh_store::store_did_log(&ks, &did, "not a log")
                    .await
                    .unwrap();
            }),
        );
        crate::operations::own_key_switch::mark_owed(&h.did);
        let holders = Counting(&h.state, std::sync::atomic::AtomicUsize::new(0));
        let out = switch_after_replace(
            &h.did,
            &crate::server::own_key_stores(&h.state),
            &holders,
            "test",
            true,
        )
        .await;
        assert!(out.is_err(), "{out:?}");
        assert_eq!(
            holders.ended(),
            1,
            "the replaced key's session is ended once"
        );
        assert!(crate::operations::own_key_switch::switch_owed(&h.did));
    }

    /// A store error reading a post-quantum key's record fails the switch —
    /// the document lists a key the VTA cannot load — rather than leaving
    /// the key out as if unlisted.
    #[tokio::test]
    async fn a_store_error_loading_a_pq_key_fails_the_switch() {
        let (h, ml_dsa) = H::hybrid().await;
        let record = crate::self_keys::pq_tsp_keys(&h.did, Some(&h.state.webvh_ks), None)
            .await
            .into_iter()
            .find(|k| k.vm_id == ml_dsa)
            .expect("the ML-DSA key is a TSP key")
            .record_id;
        // An unreadable record: not a `KeyRecord`.
        h.state
            .keys_ks
            .insert_raw(crate::keys::store_key(&record), b"not a record".to_vec())
            .await
            .unwrap();
        let err = crate::operations::own_key_switch::load_own_live_keys(
            &h.did,
            &crate::server::own_key_stores(&h.state),
            "test",
        )
        .await
        .expect_err("a load error, not a key left out");
        assert!(err.contains("post-quantum TSP key"), "{err}");
        crate::operations::own_key_switch::mark_owed(&h.did);
        let out = crate::operations::own_key_switch::switch_to_own_document(
            &h.did,
            &crate::server::own_key_stores(&h.state),
            &h.state,
            "test",
        )
        .await;
        assert!(out.is_err(), "{out:?}");
        assert!(crate::operations::own_key_switch::switch_owed(&h.did));
    }

    /// The own keys of a hybrid VTA by kind, and fresh material of the same
    /// kind under the same id.
    fn stale_of_every_kind(
        h: &H,
    ) -> Vec<(String, affinidi_tdk::secrets_resolver::secrets::Secret)> {
        use affinidi_tdk::secrets_resolver::secrets::Secret;
        use vta_sdk::keys::KeyType;
        h.doc["verificationMethod"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| {
                let id = m["id"].as_str().unwrap().to_string();
                if !h.ids("authentication").contains(&id) && !h.ids("keyAgreement").contains(&id) {
                    return None;
                }
                let kind = KeyType::from_public_multibase(m["publicKeyMultibase"].as_str()?)?;
                let mut stale = match kind {
                    KeyType::Ed25519 => Secret::generate_ed25519(None, None),
                    KeyType::X25519 => Secret::generate_x25519(None, None).unwrap(),
                    KeyType::MlDsa65 => Secret::generate_ml_dsa_65(None, None),
                    KeyType::MlKem1024 => Secret::generate_ml_kem_1024(None, None),
                    KeyType::MlKem768X25519 => Secret::generate_mlkem768_x25519(None, None),
                    other => panic!("an own key of an unexpected kind: {other}"),
                };
                stale.id = id.clone();
                Some((id, stale))
            })
            .collect()
    }

    /// Run a switch that fails with the own document readable: the record of
    /// one key it lists (`ml_dsa`) cannot be read. The record is put back.
    async fn fail_a_switch(h: &H, ml_dsa: &str) {
        let record = crate::self_keys::pq_tsp_keys(&h.did, Some(&h.state.webvh_ks), None)
            .await
            .into_iter()
            .find(|k| k.vm_id == ml_dsa)
            .expect("the ML-DSA key is a TSP key")
            .record_id;
        let key = crate::keys::store_key(&record);
        let kept = h.state.keys_ks.get_raw(key.clone()).await.unwrap().unwrap();
        h.state
            .keys_ks
            .insert_raw(key.clone(), b"not a record".to_vec())
            .await
            .unwrap();
        crate::operations::own_key_switch::mark_owed(&h.did);
        crate::operations::own_key_switch::switch_to_own_document(
            &h.did,
            &crate::server::own_key_stores(&h.state),
            &h.state,
            "test",
        )
        .await
        .expect_err("a listed key cannot be loaded");
        h.state.keys_ks.insert_raw(key, kept).await.unwrap();
    }

    /// #3524, VTI-KEY-125: a failed switch withdraws a secret held under an id
    /// the document lists when the document lists other material there, for
    /// every kind of own key; and every key it lists as held stays in force.
    #[tokio::test]
    async fn a_failed_switch_withdraws_a_listed_id_holding_other_material() {
        use crate::operations::own_identity::{own_secret_retired, replace_own_secrets};
        use affinidi_tdk::secrets_resolver::SecretsResolver as _;
        let (h, ml_dsa) = H::hybrid().await;
        let kinds = stale_of_every_kind(&h);
        assert_eq!(kinds.len(), 5, "one of each kind: {}", h.doc);
        let mut survived = Vec::new();
        for (id, stale) in &kinds {
            let genuine = h.held(id).await.expect("held");
            assert_eq!(genuine.get_key_type(), stale.get_key_type(), "{id}");
            for resolver in crate::operations::own_identity::OwnSecretHolders::holders(&h.state) {
                resolver.insert(stale.clone()).await;
            }

            fail_a_switch(&h, &ml_dsa).await;

            let kind = stale.get_key_type();
            if h.held(id).await.is_some() || !own_secret_retired(stale) {
                survived.push(kind);
                continue;
            }
            assert!(
                !own_secret_retired(&genuine),
                "{kind:?}: the listed key is not"
            );
            assert!(!h.state.own_keys.snapshot().held.contains(id), "{id}");
            for (other, _) in kinds.iter().filter(|(other, _)| other != id) {
                assert!(
                    h.held(other).await.is_some(),
                    "{other} is listed as held, and was withdrawn with {kind:?}"
                );
            }
            // As it was, for the next kind.
            replace_own_secrets(&h.state, &[], &[genuine], false).await;
        }
        assert!(survived.is_empty(), "held under a listed id: {survived:?}");
    }

    /// #3524: while an own rotation is not confirmed on its host, the stored
    /// document lists the successor and the host still serves the key held.
    /// A switch that fails then keeps that key, which completes the rotation;
    /// once the head is confirmed, it is withdrawn.
    #[tokio::test]
    async fn a_failed_switch_keeps_the_key_an_unconfirmed_rotation_replaces() {
        use crate::operations::did_webvh::set_own_rotation_pending;
        use affinidi_tdk::secrets_resolver::SecretsResolver as _;
        let (h, ml_dsa) = H::hybrid().await;
        let ks = &h.state.webvh_ks;
        let id = h.operational();
        let (_, held) = stale_of_every_kind(&h)
            .into_iter()
            .find(|(k, _)| *k == id)
            .unwrap();
        // The state an unconfirmed in-place rotation leaves: the document
        // lists another key under the id than the one held and recorded.
        for resolver in crate::operations::own_identity::OwnSecretHolders::holders(&h.state) {
            resolver.insert(held.clone()).await;
        }
        let key = crate::keys::store_key(&id);
        let mut record: crate::keys::KeyRecord =
            h.state.keys_ks.get(key.clone()).await.unwrap().unwrap();
        record.public_key = held.get_public_keymultibase().unwrap();
        h.state.keys_ks.insert(key, &record).await.unwrap();
        let mut did = crate::webvh_store::get_did(ks, &h.did)
            .await
            .unwrap()
            .unwrap();
        did.server_id = "host".into();
        crate::webvh_store::store_did(ks, &did).await.unwrap();
        crate::webvh_store::set_published_version(ks, &h.did, "0-earlier")
            .await
            .unwrap();
        set_own_rotation_pending(&h.did, true);

        fail_a_switch(&h, &ml_dsa).await;
        assert!(h.held(&id).await.is_some(), "the key in force stays held");
        assert!(!crate::operations::own_identity::own_secret_retired(&held));

        let log = crate::webvh_store::get_did_log(ks, &h.did)
            .await
            .unwrap()
            .unwrap();
        let head: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
        crate::webvh_store::set_published_version(ks, &h.did, head["versionId"].as_str().unwrap())
            .await
            .unwrap();
        fail_a_switch(&h, &ml_dsa).await;
        assert!(h.held(&id).await.is_none(), "the head is served: withdrawn");
        set_own_rotation_pending(&h.did, false);
    }

    /// The state a published in-place rotation of the own key `id` leaves
    /// when its records were not promoted: the document lists the successor,
    /// whose record is still a staging one, and the replaced key is held under
    /// the id and in its active record. The replaced key.
    async fn leave_unpromoted(h: &H, id: &str) -> affinidi_tdk::secrets_resolver::secrets::Secret {
        use affinidi_tdk::secrets_resolver::SecretsResolver as _;
        let key = crate::keys::store_key(id);
        let successor: crate::keys::KeyRecord =
            h.state.keys_ks.get(key.clone()).await.unwrap().unwrap();
        let mut staged = successor.clone();
        staged.key_id = format!("{id}@rotating-{}", uuid::Uuid::new_v4());
        staged.status = vta_sdk::keys::KeyStatus::Revoked;
        h.state
            .keys_ks
            .insert(crate::keys::store_key(&staged.key_id), &staged)
            .await
            .unwrap();
        let mut replaced = successor;
        replaced.derivation_path = format!("{}/9'", replaced.derivation_path);
        let derived = crate::operations::key_custody::derive_record_key(
            &h.state.contexts_ks,
            &h.state.keys_ks,
            &h.state.key_engine,
            &h.state.audit_sink,
            "test",
            &replaced,
            "test",
        )
        .await
        .unwrap();
        let mut secret = match replaced.key_type {
            vta_sdk::keys::KeyType::Ed25519 => derived.ed25519_secret().unwrap(),
            vta_sdk::keys::KeyType::X25519 => derived.x25519_secret().unwrap(),
            ref other => panic!("not a key this rotates: {other}"),
        };
        secret.id = id.to_string();
        replaced.public_key = secret.get_public_keymultibase().unwrap();
        h.state.keys_ks.insert(key, &replaced).await.unwrap();
        for resolver in crate::operations::own_identity::OwnSecretHolders::holders(&h.state) {
            resolver.insert(secret.clone()).await;
        }
        secret
    }

    /// The raw public key held under `id`, if any.
    async fn held_key(h: &H, id: &str) -> Option<Vec<u8>> {
        h.held(id).await.map(|s| s.get_public_bytes().to_vec())
    }

    /// VTI-KEY-125: an owed switch installs no key the served document does
    /// not list, though the key's record is active: the rotation that replaced
    /// it is published and its records are not promoted yet.
    #[tokio::test]
    async fn a_switch_loads_no_key_a_published_rotation_replaced() {
        use crate::operations::own_key_switch::{mark_owed, switch_owed, switch_to_own_document};
        let (h, _) = H::hybrid().await;
        let id = h.operational();
        let replaced = leave_unpromoted(&h, &id).await;
        crate::operations::did_webvh::set_own_rotation_pending(&h.did, true);
        mark_owed(&h.did);
        let out = switch_to_own_document(
            &h.did,
            &crate::server::own_key_stores(&h.state),
            &h.state,
            "test",
        )
        .await;
        assert_ne!(
            held_key(&h, &id).await.as_deref(),
            Some(replaced.get_public_bytes()),
            "the replaced key is held: {out:?}"
        );
        assert!(out.is_err() && switch_owed(&h.did), "{out:?}");

        // The retry promotes the successor's record, then holds it.
        crate::server::retry_own_key_switch(&h.state, &h.did)
            .await
            .expect("the retry completes the rotation");
        assert_eq!(held_key(&h, &id).await, Some(h.public_key(&id)));
        assert!(!switch_owed(&h.did));
        assert!(!crate::operations::did_webvh::own_rotation_pending(&h.did));
    }

    /// While the host does not serve the rotation yet — its publish in flight,
    /// or failed and pending — an owed switch loads the key the host serves,
    /// though the stored document already lists its successor.
    #[tokio::test]
    async fn a_switch_loads_the_key_an_unconfirmed_rotation_replaces() {
        use crate::operations::did_webvh::set_own_rotation_pending;
        use crate::operations::own_key_switch::{mark_owed, switch_owed};
        let (h, _) = H::hybrid().await;
        let ks = &h.state.webvh_ks;
        let id = h.operational();
        let replaced = leave_unpromoted(&h, &id).await;
        let mut did = crate::webvh_store::get_did(ks, &h.did)
            .await
            .unwrap()
            .unwrap();
        did.server_id = "host".into();
        crate::webvh_store::store_did(ks, &did).await.unwrap();
        crate::webvh_store::set_published_version(ks, &h.did, "0-earlier")
            .await
            .unwrap();
        for pending in [false, true] {
            set_own_rotation_pending(&h.did, pending);
            mark_owed(&h.did);
            crate::server::retry_own_key_switch(&h.state, &h.did)
                .await
                .unwrap_or_else(|e| panic!("pending {pending}: {e}"));
            assert_eq!(
                held_key(&h, &id).await.as_deref(),
                Some(replaced.get_public_bytes())
            );
            assert!(!switch_owed(&h.did));
        }
        set_own_rotation_pending(&h.did, false);
    }

    /// A completion that promoted one record and failed on the next leaves
    /// the first key's successor recorded and not held. The completion that
    /// finishes the rotation holds both.
    #[tokio::test]
    async fn a_rotation_completed_in_two_attempts_holds_every_successor() {
        let (h, _) = H::hybrid().await;
        let mut ids = [h.operational(), h.messaging()];
        ids.sort();
        for id in &ids {
            leave_unpromoted(&h, id).await;
        }
        crate::operations::did_webvh::set_own_rotation_pending(&h.did, true);
        crate::operations::key_custody::test_hooks::fail("promote-staged", &ids[1]);
        assert!(
            crate::server::complete_pending_own_rotation(&h.state)
                .await
                .is_some(),
            "the second record is not promoted"
        );
        assert!(
            crate::server::complete_pending_own_rotation(&h.state)
                .await
                .is_none()
        );
        for id in &ids {
            assert_eq!(held_key(&h, id).await, Some(h.public_key(id)), "{id}");
        }
        assert!(!crate::operations::did_webvh::own_rotation_pending(&h.did));
    }

    /// A change to the own document committed by a path other than the apply
    /// — the reconciler completing a stalled posture change, a restart between
    /// publish and install — leaves the ML-DSA key the replies require not
    /// held: successes are withheld, and the periodic own-key pass loads it.
    #[tokio::test]
    async fn the_periodic_pass_holds_a_named_ml_dsa_key_that_is_not() {
        use affinidi_tdk::secrets_resolver::SecretsResolver as _;
        let (h, ml_dsa) = H::raised_in_place().await;
        for resolver in crate::operations::own_identity::OwnSecretHolders::holders(&h.state) {
            for id in crate::operations::own_identity::self_secret_ids(
                &h.did,
                ml_dsa.split('#').nth(1).unwrap(),
            ) {
                resolver.remove_secret(&id).await;
            }
        }
        assert!(h.held(&ml_dsa).await.is_none(), "not held");
        let out = signed_now(&h.state).await;
        assert_eq!(out.status, axum::http::StatusCode::INTERNAL_SERVER_ERROR);

        let stores = crate::server::own_key_stores(&h.state);
        crate::operations::own_key_switch::switch_if_listed_ids_changed(
            &h.did, &stores, &h.state, "test",
        )
        .await
        .expect("the pass runs");
        assert!(h.held(&ml_dsa).await.is_some(), "held again");
        let b: Value = serde_json::from_slice(&signed_now(&h.state).await.body).unwrap();
        assert_dual_signed(&b, &h.operational(), &ml_dsa);
    }
}
