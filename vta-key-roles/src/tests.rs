use super::*;
use serde_json::json;

/// The vendored profile schema is the published one, byte for byte
/// (dtgwg-trust-tasks-tf `specs/vta/dids/_shared/0.1/method-profiles/
/// webvh-parameters.schema.json`, as of cadda5e70). A change arrives as a new
/// copy from the specification and a new digest here — never as an edit.
#[test]
fn the_vendored_webvh_parameters_schema_is_the_published_one() {
    use sha2::{Digest, Sha256};
    assert_eq!(
        hex::encode(Sha256::digest(WEBVH_PARAMETERS_SCHEMA.as_bytes())),
        "b94a82d75c28b29b003a787f1290b85035e495b826349473f67916cbec29ad9f"
    );
}

/// VTI-KEY-173: `did:webvh` and its `did:scid:vh:1` form meet VTI-KEY-170.
#[test]
fn vti_key_173_webvh_and_scid_vh_are_eligible() {
    for method in ["webvh", "scid:vh"] {
        let p = require_eligible(method).expect("eligible");
        assert_eq!(p.eligibility(), Eligibility::Eligible);
        assert!(p.names().contains(&method));
    }
}

/// VTI-KEY-171: `did:key`, `did:jwk`, `did:peer` and `did:web` do not meet
/// VTI-KEY-170, and each refusal says which criteria (CONVENTIONS §3.2's
/// table).
#[test]
fn vti_key_171_ineligible_methods_are_refused_with_the_missing_criteria() {
    for (method, missing) in [
        ("key", &[1u8, 2, 3, 4, 5, 6][..]),
        ("jwk", &[1, 2, 3, 4, 5, 6]),
        ("peer:0", &[1, 2, 3, 4, 5, 6]),
        ("peer:2", &[1, 2, 3, 5]),
        ("peer:4", &[1, 2, 3, 5]),
        ("peer", &[1, 2, 3, 5]),
        ("web", &[1, 2, 5]),
    ] {
        let refusal = require_eligible(method).expect_err(method);
        assert_eq!(refusal.code(), METHOD_NOT_ELIGIBLE, "{method}");
        assert_eq!(
            refusal.details(),
            Some(json!({ "missing": missing })),
            "{method}"
        );
    }
}

/// VTI-KEY-171 and VTI-KEY-173: `did:webs` is eligible only with the key-role
/// designation extension, and this VTA does not create key-role identities
/// under it yet — so it is refused, naming the criteria the method misses
/// without the extension (4 and 6, the method-profiles README).
#[test]
fn vti_key_173_webs_is_refused_until_its_creation_lands() {
    let refusal = require_eligible("webs").expect_err("refused");
    assert_eq!(refusal.code(), METHOD_NOT_ELIGIBLE);
    assert_eq!(refusal.details(), Some(json!({ "missing": [4, 6] })));
}

/// VTI-KEY-171: a method this VTA holds no profile for is refused too — never
/// a fall-through to some default.
#[test]
fn vti_key_171_a_method_with_no_profile_is_refused() {
    for method in ["ethr", "ion", "webvh:x", "", "WEBVH"] {
        assert!(profile_for(method).is_none(), "{method}");
        let refusal = require_eligible(method).expect_err(method);
        assert_eq!(refusal.code(), METHOD_NOT_ELIGIBLE, "{method}");
        assert_eq!(refusal.details(), None, "{method}");
    }
}

/// VTI-KEY-172 / CONVENTIONS §3.3: `methodParameters` is validated against the
/// profile's schema; what it defines passes.
#[test]
fn vti_key_172_webvh_create_parameters_the_profile_defines_pass() {
    let p = require_eligible("webvh").unwrap();
    p.validate_create_parameters(None).expect("absent");
    p.validate_create_parameters(Some(&json!({})))
        .expect("empty");
    p.validate_create_parameters(Some(&json!({
        "serverId": "prod",
        "portable": true,
        "presentAs": "scid:vh",
        "scidAlsoKnownAs": true,
        "witnesses": { "threshold": 1, "witnesses": ["did:key:z6MkWitness"] },
        "watchers": ["https://watch.example.com"],
        "ttlSeconds": 3600
    })))
    .expect("every member the profile defines");
}

/// CONVENTIONS §3.3: a member the profile does not define is
/// `methodParameterUnsupported`.
#[test]
fn vti_key_172_an_undefined_member_is_method_parameter_unsupported() {
    let p = require_eligible("webvh").unwrap();
    let refusal = p
        .validate_create_parameters(Some(&json!({ "updateKeys": ["z6Mk"] })))
        .expect_err("undefined member");
    assert_eq!(refusal.code(), METHOD_PARAMETER_UNSUPPORTED);
    assert!(refusal.to_string().contains("updateKeys"), "{refusal}");
}

/// What is fixed at creation is not in `UpdateParameters`, so an update naming
/// it is refused the same way.
#[test]
fn vti_key_172_a_creation_only_parameter_is_refused_on_update() {
    let p = require_eligible("scid:vh").unwrap();
    p.validate_update_parameters(Some(&json!({ "ttlSeconds": 60, "watchers": [] })))
        .expect("updatable");
    for fixed in [
        json!({ "portable": false }),
        json!({ "presentAs": "webvh" }),
    ] {
        let refusal = p
            .validate_update_parameters(Some(&fixed))
            .expect_err("fixed at creation");
        assert_eq!(refusal.code(), METHOD_PARAMETER_UNSUPPORTED);
    }
}

/// A member of the right name but the wrong shape is refused as well: the
/// schema, not only its member list, is what is checked.
#[test]
fn vti_key_172_a_malformed_member_is_refused() {
    let p = require_eligible("webvh").unwrap();
    for bad in [
        json!({ "witnesses": { "threshold": 0, "witnesses": ["did:key:z6Mk"] } }),
        json!({ "witnesses": { "threshold": 1, "witnesses": ["did:web:example.com"] } }),
        json!({ "presentAs": "web" }),
        json!("not an object"),
    ] {
        let refusal = p
            .validate_create_parameters(Some(&bad))
            .expect_err("malformed");
        assert_eq!(refusal.code(), METHOD_PARAMETER_UNSUPPORTED, "{bad}");
    }
}

/// A profile with no parameters schema refuses every member.
#[test]
fn a_profile_without_parameters_refuses_any_member() {
    let p = profile_for("webs").unwrap();
    p.validate_create_parameters(None).expect("none given");
    let refusal = p
        .validate_create_parameters(Some(&json!({ "witnesses": [] })))
        .expect_err("no schema");
    assert_eq!(refusal.code(), METHOD_PARAMETER_UNSUPPORTED);
}

/// The codes this crate answers with are the ones the pinned specification
/// declares, on the tasks that reach the gate.
#[test]
#[allow(deprecated)] // the superseded versions are still pinned
fn the_refusal_codes_are_declared_by_the_pinned_tasks() {
    use trust_tasks_rs::Payload;
    for uri in [
        <vti_specs::vta::dids::create::v1_2::Payload as Payload>::TYPE_URI,
        <vti_specs::vta::dids::create::v1_3::Payload as Payload>::TYPE_URI,
        <vti_specs::vta::dids::create::v1_4::Payload as Payload>::TYPE_URI,
        <vti_specs::vta::dids::update::v1_1::Payload as Payload>::TYPE_URI,
        <vti_specs::vta::dids::update::v1_2::Payload as Payload>::TYPE_URI,
    ] {
        let declared = vti_specs::schema_index::error_codes_for(uri).expect(uri);
        assert!(
            declared
                .iter()
                .any(|d| d.code == METHOD_PARAMETER_UNSUPPORTED),
            "{uri}"
        );
    }
    for create in [
        <vti_specs::vta::dids::create::v1_2::Payload as Payload>::TYPE_URI,
        <vti_specs::vta::dids::create::v1_3::Payload as Payload>::TYPE_URI,
        <vti_specs::vta::dids::create::v1_4::Payload as Payload>::TYPE_URI,
    ] {
        let create = vti_specs::schema_index::error_codes_for(create).unwrap();
        assert!(create.iter().any(|d| d.code == METHOD_NOT_ELIGIBLE));
    }
}
