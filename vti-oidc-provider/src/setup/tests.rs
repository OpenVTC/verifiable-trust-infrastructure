use serde_json::{Value, json};
use vta_sdk::did_templates::{DidTemplate, TemplateVars, didcomm_service, tsp_service};

use super::*;

fn setup_toml(extra: &str) -> String {
    format!(
        r#"
config_path = "/etc/vti-oidc-provider/provider.toml"
vta_did = "did:webvh:QmVTA:vta.operator.example"
setup_key_file = "/secrets/oidc-setup-key.json"
public_url = "https://signin.example.org"
service_name = "Example sign-in"
{extra}
[secrets]
keyring_service = "vti-oidc-provider"
"#
    )
}

#[test]
fn a_setup_file_parses_with_defaults() {
    let inputs = SetupInputs::from_toml_str(&setup_toml("")).expect("parses");
    assert_eq!(inputs.context, DEFAULT_CONTEXT);
    assert_eq!(inputs.template, TEMPLATE_NAME);
    assert_eq!(inputs.listen, "0.0.0.0:8443");
    assert_eq!(
        inputs.data_dir(),
        PathBuf::from("/etc/vti-oidc-provider/data")
    );
    assert_eq!(
        inputs.allow_file(),
        PathBuf::from("/etc/vti-oidc-provider/allow.toml")
    );
}

#[test]
fn a_setup_file_refuses_what_provider_toml_would() {
    for (extra, needle) in [
        ("colour = \"blue\"\n", "colour"),
        ("did_method = \"peer\"\n", "did_method"),
        ("webvh_domain = \"d.example\"\n", "need webvh_server"),
        ("listen = \"nowhere\"\n", "listen"),
    ] {
        let err = SetupInputs::from_toml_str(&setup_toml(extra))
            .unwrap_err()
            .to_string();
        assert!(err.contains(needle), "{extra}: {err}");
    }
    let http = setup_toml("").replace("https://signin", "http://signin");
    assert!(
        SetupInputs::from_toml_str(&http)
            .unwrap_err()
            .to_string()
            .contains("public_url")
    );
    let port = setup_toml("").replace("signin.example.org", "signin.example.org:8443");
    assert!(SetupInputs::from_toml_str(&port).is_err());
    let seed = setup_toml("").replace(
        "keyring_service = \"vti-oidc-provider\"",
        "backend = \"config_seed\"",
    );
    assert!(
        SetupInputs::from_toml_str(&seed)
            .unwrap_err()
            .to_string()
            .contains("provider.toml")
    );
}

/// The ask is the `oidc-provider` template with `URL` as the public URL, the log
/// target passed through, and no admin hand-off.
#[test]
fn the_ask_is_the_oidc_provider_template_with_no_admin_hand_off() {
    let extra = "webvh_server = \"prod\"\nwebvh_path = \"signin\"\n";
    let inputs = SetupInputs::from_toml_str(&setup_toml(extra)).unwrap();
    let ask = provider_ask(&inputs).expect("an ask");
    assert_eq!(ask.integration_template.as_deref(), Some("oidc-provider"));
    assert_eq!(ask.context, "oidc-provider");
    assert_eq!(
        ask.integration_template_vars["URL"],
        Value::String("https://signin.example.org".into())
    );
    assert_eq!(
        ask.integration_template_vars["WEBVH_SERVER"],
        Value::String("prod".into())
    );
    assert!(!ask.integration_template_vars.contains_key("WEBVH_DOMAIN"));
    assert!(
        ask.admin_template.is_none(),
        "the provider takes no VTA admin credential"
    );
    // No mediator configured: no messaging service is asked for.
    assert!(!ask.integration_template_vars.contains_key("SERVICE_TSP"));
    assert!(
        !ask.integration_template_vars
            .contains_key("SERVICE_DIDCOMM")
    );
}

const MEDIATOR: &str = "did:webvh:QmMediator:mediator.example.org";

/// With a mediator, the ask carries the TSP and DIDComm entries `vta-sdk`
/// builds, both naming that one mediator.
#[test]
fn a_configured_mediator_fills_both_messaging_service_slots() {
    let extra = format!("mediator_did = \"{MEDIATOR}\"\n");
    let inputs = SetupInputs::from_toml_str(&setup_toml(&extra)).unwrap();
    let ask = provider_ask(&inputs).expect("an ask");
    assert_eq!(
        ask.integration_template_vars["SERVICE_TSP"],
        tsp_service(MEDIATOR).unwrap()
    );
    assert_eq!(
        ask.integration_template_vars["SERVICE_DIDCOMM"],
        didcomm_service(MEDIATOR).unwrap()
    );
}

#[test]
fn a_mediator_that_is_not_a_did_is_refused() {
    let err = SetupInputs::from_toml_str(&setup_toml("mediator_did = \"https://m.example\"\n"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("mediator_did"), "{err}");
}

#[test]
fn the_grant_names_the_provider_context() {
    let hint = ProviderMessages.pnm_admin_command_hint("oidc-provider", "did:key:z6MkExample");
    assert!(
        hint.contains("pnm contexts create --id oidc-provider"),
        "{hint}"
    );
    assert!(hint.contains("--admin-did did:key:z6MkExample"), "{hint}");
}

#[tokio::test]
async fn phase1_writes_a_loadable_setup_key() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("oidc-setup-key.json");
    run_phase1(&out, DEFAULT_CONTEXT).await.expect("phase 1");
    let key = EphemeralSetupKey::load_from(&out).expect("loadable");
    assert!(key.did.starts_with("did:key:z6Mk"), "{}", key.did);
}

#[test]
fn the_configuration_setup_writes_is_valid_and_names_the_did() {
    let inputs =
        SetupInputs::from_toml_str(&setup_toml("resolver_url = \"http://resolver:8080\"\n"))
            .unwrap();
    let did = "did:webvh:QmSCID:signin.example.org";
    let config = config_for(&inputs, did);
    assert!(config.validate().is_empty(), "{:?}", config.validate());
    let again =
        ProviderConfig::from_toml_str(&config.to_toml_string().unwrap()).expect("re-parses");
    assert_eq!(again.identity.service_did, did);
    assert!(again.clients.is_empty());
    assert_eq!(
        again.admission.allow_file.as_deref(),
        Some(Path::new("/etc/vti-oidc-provider/allow.toml"))
    );
}

#[test]
fn the_allow_stub_admits_nobody_and_is_never_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sub/allow.toml");
    assert!(write_allow_stub(&path).unwrap());
    let list = crate::admission::AllowList::new(Some(path.clone()));
    assert!(list.load_error().is_none());
    assert!(list.is_empty(), "the stub names nobody");

    std::fs::write(&path, "[[allow]]\ndid = \"did:webvh:QmA:x.example:a\"\n").unwrap();
    assert!(
        !write_allow_stub(&path).unwrap(),
        "an existing file is kept"
    );
    assert!(std::fs::read_to_string(&path).unwrap().contains("QmA"));
}

// The template, rendered with `vta-sdk`'s own renderer.

const SIGNING_MB: &str = "z6MkSigningKey";
const KA_MB: &str = "z6LSKaKey";
const ES256_MB: &str = "zDnaeIdTokenEs256Key";
const EDDSA_MB: &str = "z6MkIdTokenEdDsaKey";
const DID: &str = "did:webvh:QmSCID:signin.example.org";

fn template() -> DidTemplate {
    DidTemplate::from_json(serde_json::from_str(TEMPLATE_JSON).expect("JSON"))
        .expect("a valid template")
}

fn render(url: &str) -> Value {
    render_with(url, None)
}

/// Render as the VTA does for `provider_ask`: the messaging entries are the
/// ask's `SERVICE_TSP` and `SERVICE_DIDCOMM`, set only with a mediator.
fn render_with(url: &str, mediator: Option<&str>) -> Value {
    let mut vars = TemplateVars::new();
    if let Some(mediator) = mediator {
        vars.insert("SERVICE_TSP", tsp_service(mediator).unwrap())
            .insert("SERVICE_DIDCOMM", didcomm_service(mediator).unwrap());
    }
    vars.insert_string("DID", DID)
        .insert_string("URL", url)
        .insert_string("SIGNING_KEY_MB", SIGNING_MB)
        .insert_string("KA_KEY_MB", KA_MB)
        .insert_string("ID_TOKEN_ES256_KEY_MB", ES256_MB)
        .insert_string("ID_TOKEN_EDDSA_KEY_MB", EDDSA_MB);
    template().render(&vars).expect("renders")
}

/// The VTA's `vta/did-templates/create` schema (`DidTemplate`): a `description` of
/// at most 1024 characters, a `name` of at most 64 matching `^[a-z0-9-]+$`, at
/// most 64 `requiredVars`, 32 `methods`, 16 algorithms per key slot. `pnm
/// did-templates create` refuses a template outside them (the lab's finding F1).
#[test]
fn the_template_is_within_the_vta_schema_limits() {
    let raw: Value = serde_json::from_str(TEMPLATE_JSON).expect("JSON");
    let description = raw["description"].as_str().expect("a description");
    let len = description.chars().count();
    assert!(
        len <= 1024,
        "description is {len} characters; the VTA allows 1024"
    );
    let name = raw["name"].as_str().expect("a name");
    assert!(name.len() <= 64);
    assert!(
        !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
        "name {name:?} must match ^[a-z0-9-]+$"
    );
    assert!(raw["requiredVars"].as_array().is_none_or(|a| a.len() <= 64));
    assert!(raw["methods"].as_array().is_none_or(|a| a.len() <= 32));
    for (slot, key) in raw["keys"].as_object().expect("keys") {
        let n = key["algorithms"].as_array().map_or(0, Vec::len);
        assert!(n <= 16, "slot {slot} lists {n} algorithms");
    }
}

#[test]
fn the_template_renders_trust_task_https_at_v1_and_sign_in_portal() {
    let doc = render("https://signin.example.org");
    let services = doc["service"].as_array().expect("services");
    assert_eq!(
        services.len(),
        2,
        "no messaging service and no VTARest: {services:?}"
    );
    let by_type = |t: &str| {
        services
            .iter()
            .find(|s| s["type"] == t)
            .unwrap_or_else(|| panic!("{t}"))
    };
    assert_eq!(
        by_type("TrustTaskHTTPS")["serviceEndpoint"],
        "https://signin.example.org/v1"
    );
    assert_eq!(
        by_type("SignInPortal")["serviceEndpoint"],
        "https://signin.example.org/signin"
    );
    // The SignInPortal origin is the origin of the Trust-Task base (VTI-LNK-102).
    let origin = |s: &Value| {
        let u = url::Url::parse(s["serviceEndpoint"].as_str().unwrap()).unwrap();
        u.origin().ascii_serialization()
    };
    assert_eq!(
        origin(by_type("TrustTaskHTTPS")),
        origin(by_type("SignInPortal"))
    );
    // The service ids are fragments of the DID.
    assert_eq!(
        by_type("SignInPortal")["id"],
        format!("{DID}#sign-in-portal")
    );
}

/// The template advertises the transports the provider speaks, so a client
/// choosing "the best transport both documents advertise" can pick one; with no
/// mediator configured the slots are pruned and only the HTTPS services remain.
#[test]
fn the_template_lists_tsp_and_didcomm_when_configured_and_omits_them_when_not() {
    let with = render_with("https://signin.example.org", Some(MEDIATOR));
    let services = with["service"].as_array().expect("services");
    let of_type = |t: &str| services.iter().filter(|s| s["type"] == t).count();
    assert_eq!(of_type("TSPTransport"), 1, "{services:?}");
    assert_eq!(of_type("DIDCommMessaging"), 1, "{services:?}");
    assert_eq!(of_type("TrustTaskHTTPS"), 1);
    assert_eq!(of_type("SignInPortal"), 1);
    for s in services
        .iter()
        .filter(|s| s["type"] == "TSPTransport" || s["type"] == "DIDCommMessaging")
    {
        let text = s["serviceEndpoint"].to_string();
        assert!(text.contains(MEDIATOR), "{s}");
        // The entry carries the literal `{DID}` sentinel: the log builder
        // (`didwebvh-rs`) resolves it to the minted DID, not the renderer.
        assert!(
            s["id"].as_str().unwrap().starts_with("{DID}#"),
            "the id is a fragment of the DID: {s}"
        );
    }
    let without = render_with("https://signin.example.org", None);
    let services = without["service"].as_array().expect("services");
    assert!(
        services
            .iter()
            .all(|s| s["type"] != "TSPTransport" && s["type"] != "DIDCommMessaging"),
        "{services:?}"
    );
}

#[test]
fn the_template_declares_the_messaging_slots_with_null_defaults() {
    let raw: Value = serde_json::from_str(TEMPLATE_JSON).expect("JSON");
    for var in ["SERVICE_TSP", "SERVICE_DIDCOMM"] {
        assert_eq!(raw["optionalVars"][var], Value::Null, "{var}");
        assert!(raw["optionalVars"].as_object().unwrap().contains_key(var));
    }
    let description = raw["description"].as_str().unwrap();
    assert!(
        !description.contains("No messaging service"),
        "the description must not deny the messaging services: {description}"
    );
}

#[test]
fn the_template_publishes_both_id_token_keys_as_multibase_in_no_verification_relationship() {
    let doc = render("https://signin.example.org");
    let methods = doc["verificationMethod"].as_array().unwrap();
    for (fragment, mb) in [("id-token-es256", ES256_MB), ("id-token-eddsa", EDDSA_MB)] {
        let id = format!("{DID}#{fragment}");
        let vm = methods
            .iter()
            .find(|m| m["id"] == id.as_str())
            .unwrap_or_else(|| panic!("{id}"));
        assert_eq!(vm["publicKeyMultibase"], mb);
        assert!(vm.get("publicKeyJwk").is_none());
        for relationship in [
            "authentication",
            "assertionMethod",
            "keyAgreement",
            "capabilityInvocation",
            "capabilityDelegation",
        ] {
            let listed = doc
                .get(relationship)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            assert!(
                !listed.iter().any(|r| r == &json!(id)),
                "{id} must not be in {relationship}: a VTI verifier would accept it"
            );
        }
    }
    // The service identity key is the one that authenticates and asserts.
    assert_eq!(doc["authentication"], json!([format!("{DID}#key-0")]));
    assert_eq!(doc["assertionMethod"], json!([format!("{DID}#key-0")]));
}

#[test]
fn the_template_publishes_a_key_agreement_key() {
    let doc = render("https://signin.example.org");
    assert_eq!(doc["keyAgreement"], json!([format!("{DID}#key-1")]));
    let ka = doc["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == format!("{DID}#key-1").as_str())
        .expect("the key-agreement method");
    assert_eq!(ka["publicKeyMultibase"], KA_MB);
}

#[test]
fn the_template_declares_the_four_slots_with_the_right_algorithms() {
    let slots = template().key_slots();
    let algs = |s: &str| slots[s].algorithms.clone();
    assert_eq!(slots.len(), 4);
    assert_eq!(algs("signing"), ["ed25519"]);
    assert_eq!(algs("ka"), ["x25519"]);
    assert_eq!(algs("id-token-es256"), ["p256"]);
    assert_eq!(algs("id-token-eddsa"), ["ed25519"]);
    assert_eq!(template().name, TEMPLATE_NAME);
}

#[test]
fn the_key_ids_the_keyring_looks_for_are_the_ones_the_template_publishes() {
    let doc = render("https://signin.example.org");
    let ids: Vec<&str> = doc["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    for fragment in [crate::keys::ID_TOKEN_ES256, crate::keys::ID_TOKEN_EDDSA] {
        assert!(
            ids.contains(&format!("{DID}#{fragment}").as_str()),
            "{fragment}: {ids:?}"
        );
    }
}
