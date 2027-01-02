//! What somebody else sends is held to a length before it is decoded: base58 takes time in the
//! square of the length of the text. One test for each text that reaches the community, a member's
//! agent or an applicant's.

use serde_json::json;
use vti_vetting_pcs::{
    ProtoError,
    community::CommunityParams,
    events::ClassKeys,
    issuer::request_from_value,
    scheme::{self, Hvk, MAX_LIST_LEN, MAX_VALUE_LEN},
    wire::SubmissionWire,
};

const FIXTURE: &str = include_str!("fixtures/submission.json");

/// base58btc text of `len` characters.
fn of(len: usize) -> String {
    format!("z{}", "2".repeat(len - 1))
}

/// Refused for its length, so before it was decoded.
fn too_long<T>(outcome: Result<T, ProtoError>, what: &str) {
    let err = outcome.err().expect(what).to_string();
    assert!(err.contains("longer than any"), "{what}: {err}");
}

fn submission() -> SubmissionWire {
    let f: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
    SubmissionWire::from_extensions(&f["extensions"])
        .unwrap()
        .unwrap()
}

/// What an applicant submits to a community.
#[test]
fn an_applicants_submission() {
    submission().to_submission().expect("the fixture decodes");
    let mut long = submission();
    long.proof = of(MAX_LIST_LEN + 1);
    too_long(long.to_submission(), "proof");
    let mut long = submission();
    long.statements[0].token.serial = of(MAX_VALUE_LEN + 1);
    too_long(long.to_submission(), "serial");
    let mut long = submission();
    long.statements[1].token.shown = of(MAX_VALUE_LEN + 1);
    too_long(long.to_submission(), "shown");
}

/// An identifier, and a key, attestation, pre-credential or credential.
#[test]
fn one_value() {
    too_long(scheme::point_from_text(&of(MAX_VALUE_LEN + 1)), "point");
    too_long(scheme::dec::<Hvk>(&of(MAX_VALUE_LEN + 1)), "value");
}

/// The keys a community publishes, as its members' agents read them.
#[test]
fn published_keys() {
    let long = of(MAX_LIST_LEN + 1);
    let of_keys = |helper: &str, token: &str| {
        CommunityParams::published("did:example:c", helper, token, vec![], vec![], 1)
    };
    let f: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
    let helper = f["helperKey"].as_str().unwrap();
    too_long(of_keys(&long, helper), "helper keys");
    too_long(of_keys(helper, &long), "token keys");
}

/// The keys of the classes of an anonymous event.
#[test]
fn class_keys() {
    too_long(ClassKeys::from_text(&of(MAX_LIST_LEN + 1)), "class keys");
}

/// A member's request for a credential: a vetter's, or a voter's for a ticket.
#[test]
fn a_members_request() {
    let long = json!({ "proof": of(MAX_VALUE_LEN + 1) });
    too_long(request_from_value(&long), "request");
}
