//! Provisioning from a key-role template (services at level 2, slice 2):
//! a level-2 integration DID minted through the key-role creation, sealed as
//! `TemplateBootstrapKeyRoles` with its `operational` and `messaging` keys
//! only (VTI-VTA-033); its `attestation` and `update` keys stay in the VTA
//! (VTI-KEY-110, VTI-KEY-111, VTI-KEY-113, VTI-KEY-115). Level-1 templates
//! are untouched.

use std::collections::BTreeMap;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use vta_sdk::keys::KeyRecord;
use vta_sdk::provision_integration::http::{
    AdminScope, ProvisionIntegrationResponse, ProvisionSummary,
};
use vta_sdk::provision_integration::{
    BootstrapAsk, BootstrapRequest, DidTemplateRef, TemplateBootstrapAsk,
};
use vta_sdk::sealed_transfer::SealedPayloadV1;

use super::sealed_transfer_open::open_raw_for_test;
use super::*;
use crate::test_support::{
    bootstrap_test_vta, open_test_store, signed_request_with_vars, super_admin_claims,
};

const SEED: [u8; 32] = [7u8; 32];

fn vtc_vars() -> BTreeMap<String, Value> {
    BTreeMap::from([("URL".to_string(), json!("https://vtc.test"))])
}

fn params(request: VerifiedBootstrapRequest, context: &str) -> ProvisionIntegrationParams {
    ProvisionIntegrationParams {
        origin_id: None,
        origin_task: None,
        request,
        context: context.into(),
        admin_scope: AdminScope::Context,
        assertion_mode: AssertionMode::PinnedOnly,
        vc_validity: None,
    }
}

/// A signed request for `suite`, kept unverified too: the SDK's opener takes
/// the request as the holder sent it.
async fn request_for_suite(
    suite: vta_sdk::sealed_transfer::RequestedSuite,
    template: &str,
    context: &str,
    vars: BTreeMap<String, Value>,
) -> (BootstrapRequest, VerifiedBootstrapRequest) {
    let pub_bytes = SigningKey::from_bytes(&SEED).verifying_key().to_bytes();
    let client_did = affinidi_crypto::did_key::ed25519_pub_to_did_key(&pub_bytes);
    let ask = BootstrapAsk::TemplateBootstrap(TemplateBootstrapAsk {
        context_hint: Some(context.into()),
        template: DidTemplateRef {
            name: template.into(),
            vars,
        },
        admin_template: None,
        note: None,
    });
    let req = BootstrapRequest::sign_for_suite(
        suite,
        &SEED,
        &client_did,
        [0u8; 16],
        Duration::from_secs(600),
        None,
        ask,
    )
    .await
    .expect("sign bootstrap request");
    let verified = req.clone().verify().expect("verify bootstrap request");
    (req, verified)
}

fn response_of(output: ProvisionIntegrationOutput) -> ProvisionIntegrationResponse {
    let s = output.summary;
    ProvisionIntegrationResponse {
        bundle: output.armored,
        digest_multibase: Some(output.digest_multibase),
        summary: ProvisionSummary {
            client_did: s.client_did,
            admin_did: s.admin_did,
            admin_rolled_over: s.admin_rolled_over,
            integration_did: s.integration_did,
            template_name: s.template_name,
            template_kind: s.template_kind,
            admin_template_name: s.admin_template_name,
            bundle_id_hex: s.bundle_id_hex,
            secret_count: s.secret_count,
            output_count: s.output_count,
            webvh_server_id: s.webvh_server_id,
            context_created: false,
            context: Some(s.context),
            admin_scope: Some(s.admin_scope),
        },
    }
}

/// The public keys of the verification methods `relationship` lists.
fn keys_under(document: &Value, relationship: &str) -> Vec<String> {
    let methods = document["verificationMethod"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    document[relationship]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r.as_str())
        .filter_map(|id| {
            methods
                .iter()
                .find(|m| m["id"] == id)
                .and_then(|m| m["publicKeyMultibase"].as_str())
                .map(str::to_string)
        })
        .collect()
}

/// The verification-method ids `relationship` lists.
fn ids_under(document: &Value, relationship: &str) -> Vec<String> {
    document[relationship]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r.as_str().map(str::to_string))
        .collect()
}

/// VTI-VTA-033, VTI-KEY-110, VTI-KEY-113: the built-in `vtc-key-roles`
/// provisions a level-2 `did:webvh` whose bundle carries its operational and
/// messaging keys by role, and neither an attestation key nor the update key
/// (nor its committed successor) — those stay in the VTA, never exportable.
/// D5: no step-up is asked for; the identity is created in the one call.
#[tokio::test]
async fn vti_vta_033_a_key_role_template_seals_only_operational_and_messaging_keys() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    crate::contexts::create_context(&ts.contexts_ks, "community", "Community")
        .await
        .expect("create context");
    let request = signed_request_with_vars("vtc-key-roles", "community", vtc_vars()).await;
    let output = provision_integration(&deps, &super_admin_claims(), params(request, "community"))
        .await
        .expect("provision a key-role integration");

    let integration_did = output
        .summary
        .integration_did
        .clone()
        .expect("integration DID");
    assert!(
        integration_did.starts_with("did:webvh:"),
        "{integration_did}"
    );
    assert_eq!(output.summary.secret_count, 1);
    assert_eq!(output.summary.output_count, 1, "the did.jsonl");

    let SealedPayloadV1::TemplateBootstrapKeyRoles(p) =
        open_raw_for_test(&output.armored, &output.digest, &SEED)
    else {
        panic!("a key-role template must seal TemplateBootstrapKeyRoles");
    };
    assert!(p.secrets.is_empty(), "no admin rollover was asked for");
    assert_eq!(p.integration.did, integration_did);
    assert_eq!(p.integration.assurance_level, 2);
    p.integration.check_deliverable().expect("deliverable");

    let document = &p.config.did_document;
    assert_eq!(document["keyAssurance"]["level"], 2, "{document}");
    assert!(document.get("keyRoles").is_some(), "{document}");

    // Exactly one operational (Ed25519) and one messaging (X25519) key, each
    // under the id the document publishes it as, in its one relationship.
    let roles: Vec<(&str, &vta_sdk::keys::KeyType)> = p
        .integration
        .keys
        .iter()
        .map(|k| (k.role.as_str(), &k.key_type))
        .collect();
    assert_eq!(
        roles,
        vec![
            ("operational", &vta_sdk::keys::KeyType::Ed25519),
            ("messaging", &vta_sdk::keys::KeyType::X25519),
        ]
    );
    let operational = &p.integration.keys[0];
    let messaging = &p.integration.keys[1];
    assert_eq!(
        ids_under(document, "authentication"),
        vec![operational.key_id.clone()]
    );
    assert_eq!(
        ids_under(document, "keyAgreement"),
        vec![messaging.key_id.clone()]
    );

    // Never an attestation key: none of the bundle's keys is one the document
    // lists under assertionMethod, and the VTA keeps each of those, marked
    // never exportable.
    let carried: Vec<&str> = p
        .integration
        .keys
        .iter()
        .map(|k| k.public_key_multibase.as_str())
        .collect();
    let attestation = keys_under(document, "assertionMethod");
    assert_eq!(attestation.len(), 2, "Ed25519 + ML-DSA-44: {document}");
    for key in &attestation {
        assert!(
            !carried.contains(&key.as_str()),
            "attestation key {key} in the bundle"
        );
    }
    for id in ids_under(document, "assertionMethod") {
        let record: KeyRecord = ts
            .keys_ks
            .get(::vta_keys::store_key(&id))
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("the VTA holds attestation key {id}"));
        assert_eq!(record.exportable, Some(false), "{id}");
    }

    // Never the update key, nor its committed successor: the log's
    // `updateKeys` names a key the bundle does not carry.
    let TemplateOutput::WebvhLog { log, did } = &p.config.outputs[0] else {
        panic!("a key-role integration ships its did.jsonl");
    };
    assert_eq!(did, &integration_did);
    let entry: Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
    let update_keys: Vec<&str> = entry["parameters"]["updateKeys"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(update_keys.len(), 1);
    assert!(
        !carried.contains(&update_keys[0]),
        "the update key is in the bundle"
    );
    assert!(
        entry["parameters"]["nextKeyHashes"]
            .as_array()
            .is_some_and(|h| h.len() == 1),
        "pre-rotation is on (VTI-KEY-116): {entry}"
    );

    // Created, not held for a step-up (D5): the context now names the DID.
    let ctx = crate::contexts::get_context(&ts.contexts_ks, "community")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ctx.did.as_deref(), Some(integration_did.as_str()));
}

/// The bundle seals at the version the request names (VTI-VTA-030), and a
/// VTC's opener (`response_to_result_v2`, which every provisioning runner the
/// VTC's setup uses comes through) accepts the key-role bundle: the full set
/// by role, ML-KEM-1024 `messaging` key included, and the pair a consumer that
/// predates key roles reads.
#[tokio::test]
async fn a_level_2_bundle_seals_v3_and_opens_through_the_vtc_opener() {
    use vta_sdk::provision_client::response_to_result_v2;
    use vta_sdk::sealed_transfer::RequestedSuite;

    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    crate::contexts::create_context(&ts.contexts_ks, "community", "Community")
        .await
        .expect("create context");
    // `vtc-key-roles` with an ML-KEM-1024 key beside the X25519 messaging key
    // (VTI-KEY-223).
    let mut template =
        serde_json::to_value(vta_sdk::did_templates::load_embedded("vtc-key-roles").unwrap())
            .unwrap();
    template["name"] = json!("vtc-key-roles-pq");
    template["keyRoles"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|r| r["role"] == "messaging")
        .unwrap()["algorithms"]
        .as_array_mut()
        .unwrap()
        .push(json!("mlkem1024"));
    vta_support::did_templates::store_global_template(
        &ts.did_templates_ks,
        &vta_sdk::did_templates::DidTemplateRecord {
            template: serde_json::from_value(template).unwrap(),
            scope: vta_sdk::did_templates::Scope::Global,
            created_at: 0,
            updated_at: 0,
            created_by: "test".into(),
        },
    )
    .await
    .expect("store template");

    let (vp, request) = request_for_suite(
        RequestedSuite::V3,
        "vtc-key-roles-pq",
        "community",
        vtc_vars(),
    )
    .await;
    let output = provision_integration(&deps, &super_admin_claims(), params(request, "community"))
        .await
        .expect("provision");
    let integration_did = output.summary.integration_did.clone().unwrap();

    // A v3 bundle: the v1 opener cannot open it.
    let bundles = vta_sdk::sealed_transfer::armor::decode(&output.armored).unwrap();
    let x = vta_sdk::sealed_transfer::ed25519_seed_to_x25519_secret(&SEED);
    assert!(
        vta_sdk::sealed_transfer::open_bundle(&x, &bundles[0], Some(&output.digest)).is_err(),
        "the request asked for v3"
    );

    let result = response_to_result_v2(&SEED, &vp, response_of(output)).expect("open");
    let role_keys = result.integration_role_keys().expect("role keys");
    assert_eq!(role_keys.did, integration_did);
    let messaging: Vec<&vta_sdk::keys::KeyType> = role_keys
        .keys_of("messaging")
        .map(|k| &k.key_type)
        .collect();
    assert_eq!(
        messaging,
        vec![
            &vta_sdk::keys::KeyType::X25519,
            &vta_sdk::keys::KeyType::MlKem1024
        ]
    );
    assert_eq!(role_keys.keys_of("operational").count(), 1);
    assert!(
        role_keys
            .keys
            .iter()
            .all(|k| k.role != "attestation" && k.role != "update")
    );

    // The pair a pre-key-role consumer reads: operational and messaging.
    let pair = result.integration_key().expect("pair");
    assert_eq!(pair.signing_key.slot, "operational");
    assert_eq!(pair.ka_key.slot, "messaging");
    assert!(pair.additional_signing_keys.is_empty());

    // The working secrets: every carried key, led by the authentication key.
    let secrets = result.integration_secrets_bundle().expect("secrets");
    assert_eq!(secrets.secrets.len(), 3);
    assert_eq!(secrets.secrets[0].key_id, pair.signing_key.key_id);
    assert!(result.webvh_log().is_some());
}

/// A key-role integration is a did:webvh; asking for the did:scid form is
/// refused before anything is minted.
#[tokio::test]
async fn a_key_role_template_refuses_the_scid_presentation_before_the_mint() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    crate::contexts::create_context(&ts.contexts_ks, "community", "Community")
        .await
        .expect("create context");
    let mut vars = vtc_vars();
    vars.insert("DID_METHOD".into(), json!("scid"));
    let request = signed_request_with_vars("vtc-key-roles", "community", vars).await;
    let err = provision_integration(&deps, &super_admin_claims(), params(request, "community"))
        .await
        .err()
        .expect("refused");
    assert!(
        matches!(err, AppError::Validation(ref m) if m.contains("DID_METHOD=scid")),
        "{err:?}"
    );
    let ctx = crate::contexts::get_context(&ts.contexts_ks, "community")
        .await
        .unwrap()
        .unwrap();
    assert!(ctx.did.is_none(), "nothing was minted");
}

/// Level 1 unchanged: a level-1 template takes its path exactly as before —
/// no preview plan, no key roles in its document, the V1 pair sealed.
#[tokio::test]
async fn a_level_1_template_is_untouched_by_the_key_role_path() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    crate::contexts::create_context(&ts.contexts_ks, "classic", "Classic")
        .await
        .expect("create context");
    let vars = BTreeMap::from([
        ("URL".to_string(), json!("https://mediator.test")),
        ("WS_URL".to_string(), json!("wss://mediator.test/ws")),
        ("ROUTING_KEYS".to_string(), json!([])),
    ]);
    let request = signed_request_with_vars("didcomm-mediator", "classic", vars).await;
    let output = provision_integration(&deps, &super_admin_claims(), params(request, "classic"))
        .await
        .expect("provision");
    let SealedPayloadV1::TemplateBootstrap(p) =
        open_raw_for_test(&output.armored, &output.digest, &SEED)
    else {
        panic!("a level-1 template must keep sealing TemplateBootstrap");
    };
    let document = &p.config.did_document;
    assert!(document.get("keyRoles").is_none(), "{document}");
    assert!(document.get("keyAssurance").is_none(), "{document}");
    let material = p.secrets.values().next().unwrap();
    assert!(material.signing_key.key_id.ends_with("#key-0"));
    assert!(material.ka_key.key_id.ends_with("#key-1"));
    assert!(
        ts.dids_plans_ks.prefix_keys("").await.unwrap().is_empty(),
        "a level-1 provisioning holds no preview plan"
    );
}

/// The authority is today's: a context admin provisions into its own
/// context (decision D5 asks no step-up and no super-admin at level 2; the
/// VTA's own identity stays super-admin through `sign-attestation`, a separate
/// rule), and is refused another context before anything is minted.
#[tokio::test]
async fn a_context_admin_provisions_a_level_2_integration_in_its_own_context_only() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    for id in ["community", "elsewhere"] {
        crate::contexts::create_context(&ts.contexts_ks, id, id)
            .await
            .expect("create context");
    }
    let admin = crate::test_support::admin_claims_for_context("community");

    let request = signed_request_with_vars("vtc-key-roles", "community", vtc_vars()).await;
    let output = provision_integration(&deps, &admin, params(request, "community"))
        .await
        .expect("a context admin provisions in its context");
    assert!(matches!(
        open_raw_for_test(&output.armored, &output.digest, &SEED),
        SealedPayloadV1::TemplateBootstrapKeyRoles(_)
    ));

    let request = signed_request_with_vars("vtc-key-roles", "elsewhere", vtc_vars()).await;
    let err = provision_integration(&deps, &admin, params(request, "elsewhere"))
        .await
        .err()
        .expect("refused outside its context");
    assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");
    let ctx = crate::contexts::get_context(&ts.contexts_ks, "elsewhere")
        .await
        .unwrap()
        .unwrap();
    assert!(ctx.did.is_none(), "nothing was minted");
}

/// The template's own variable rules still apply: a variable it does not
/// declare is refused, and nothing is minted.
#[tokio::test]
async fn a_key_role_template_refuses_an_undeclared_variable() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    crate::contexts::create_context(&ts.contexts_ks, "community", "Community")
        .await
        .expect("create context");
    let mut vars = vtc_vars();
    vars.insert("NOT_DECLARED".into(), json!("x"));
    let request = signed_request_with_vars("vtc-key-roles", "community", vars).await;
    let err = provision_integration(&deps, &super_admin_claims(), params(request, "community"))
        .await
        .err()
        .expect("refused");
    assert!(format!("{err:?}").contains("NOT_DECLARED"), "{err:?}");
    let ctx = crate::contexts::get_context(&ts.contexts_ks, "community")
        .await
        .unwrap()
        .unwrap();
    assert!(ctx.did.is_none(), "nothing was minted");
    assert!(
        ts.dids_plans_ks.prefix_keys("").await.unwrap().is_empty(),
        "no plan is left behind"
    );
}
