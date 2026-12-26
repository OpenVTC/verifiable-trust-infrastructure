//! The proof-purpose classifier, pinned from outside the crate.
//!
//! These cases live here rather than beside `purpose_for_document_type`
//! because most of them are deliberately *wrong* Type URIs — lookalike
//! authorities, case tricks, nested slugs. The binding census in
//! `vtc-service/tests/trust_task_manifest.rs` reads every
//! `trusttasks.org/spec/` literal under `vta-sdk/src` as a URI the code binds,
//! and a fixture that exists to be refused is not a binding.
#![cfg(feature = "proof-verify")]

use vta_sdk::trust_task_proof::{ProofPurpose, purpose_for_document_type};

fn purpose_of(uri: &str) -> ProofPurpose {
    purpose_for_document_type(&uri.parse().expect("type URI"))
}

/// Case tricks and a stray fragment do not parse as a Type URI at all, so
/// the vault refuses them before choosing any purpose.
#[test]
fn a_type_that_is_not_a_type_uri_is_not_classified() {
    for uri in [
        "https://trusttasks.org/spec/Task-Consent/decision/0.1",
        "https://trusttasks.org/spec/task-consent/decision/0.2#Response",
        "https://trusttasks.org/spec/task-consent/decision/0.2#attestation",
        "http://trusttasks.org/spec/task-consent/decision/0.2",
    ] {
        assert!(uri.parse::<trust_tasks_rs::TypeUri>().is_err(), "{uri}");
    }
}

#[test]
fn approver_decisions_are_signed_for_assertion_method() {
    for uri in [
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.7#request",
        "https://trusttasks.org/spec/task-consent/decision/0.2",
        "https://trusttasks.org/spec/confirm/response/0.1",
        // The wallet sign-in grant is the approving DID's attestation
        // (VTI-KEY-106; sign-in trigger-link contract C5).
        "https://trusttasks.org/spec/auth/oob/grant/0.3",
    ] {
        assert_eq!(purpose_of(uri), ProofPurpose::AssertionMethod, "{uri}");
    }
}

#[test]
fn operational_documents_are_signed_for_authentication() {
    for uri in [
        "https://trusttasks.org/spec/acl/grant/0.1",
        "https://trusttasks.org/spec/auth/step-up/start/0.2",
        "https://trusttasks.org/spec/auth/step-up/approve-request/0.5",
        "https://trusttasks.org/spec/did-management/did/list/0.2",
        // The executor's reply to a decision is its own operational message.
        "https://trusttasks.org/spec/task-consent/decision/0.2#response",
        // A private registry reusing a slug does not inherit its meaning.
        "https://registry.example/spec/task-consent/decision/0.2",
        "https://trusttasks.org/prefix/spec/confirm/response/0.1",
        // Lookalike authorities are private registries, not the registry.
        "https://trusttasks.org.example/spec/task-consent/decision/0.2",
        "https://TrustTasks.org/spec/task-consent/decision/0.2",
        // Since trust-tasks-rs 0.35 a Type URI may name any scheme but
        // `http`, compared case-insensitively, so this parses. Its authority
        // is kept as written, so it is not the registry's and gets no
        // attestation purpose.
        "HTTPS://trusttasks.org/spec/task-consent/decision/0.2",
        "https://trusttasks.org:443/spec/task-consent/decision/0.2",
        "https://user@trusttasks.org/spec/task-consent/decision/0.2",
        // A slug that only ends in, or nests, an attestation slug.
        "https://trusttasks.org/spec/x/task-consent/decision/0.2",
        "https://trusttasks.org/spec/task-consent/decision-extra/0.1",
        // `identify` grants no authority on its own: operational.
        "https://trusttasks.org/spec/auth/oob/identify/0.1",
        // The service's reply to a grant is its own message.
        "https://trusttasks.org/spec/auth/oob/grant/0.3#response",
        // The other `auth/oob` documents are operational too.
        "https://trusttasks.org/spec/auth/oob/claim/0.2",
        "https://trusttasks.org/spec/auth/oob/respond/0.3",
    ] {
        assert_eq!(purpose_of(uri), ProofPurpose::Authentication, "{uri}");
    }
}

fn required(uri: &str) -> Result<ProofPurpose, vta_sdk::trust_task_proof::UnclassifiedVersion> {
    vta_sdk::trust_task_proof::required_proof_purpose(&uri.parse().expect("type URI"))
}

/// `vault/sign-trust-task/0.4` item 7's closed list, version by version:
/// grant 0.1–0.4, approve-response 0.1–0.7, decision 0.1–0.2 and
/// confirm/response 0.1 are signed for `assertionMethod`.
#[test]
fn the_assertion_method_versions_are_exactly_the_closed_list() {
    for (slug, last) in [
        ("auth/oob/grant", 4),
        ("auth/step-up/approve-response", 7),
        ("task-consent/decision", 2),
        ("confirm/response", 1),
    ] {
        for minor in 1..=last {
            let uri = format!("https://trusttasks.org/spec/{slug}/0.{minor}");
            assert_eq!(required(&uri), Ok(ProofPurpose::AssertionMethod), "{uri}");
            assert_eq!(purpose_of(&uri), ProofPurpose::AssertionMethod, "{uri}");
        }
    }
}

/// VTI-KEY-089: the versions an approver at key level 2 or 3 signs, for
/// `authentication` with its operational key.
#[test]
fn the_level_2_approval_versions_are_signed_for_authentication() {
    for uri in [
        "https://trusttasks.org/spec/auth/oob/grant/0.5",
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.8",
        "https://trusttasks.org/spec/task-consent/decision/0.3",
    ] {
        assert_eq!(required(uri), Ok(ProofPurpose::Authentication), "{uri}");
        assert_eq!(purpose_of(uri), ProofPurpose::Authentication, "{uri}");
    }
}

/// A version of an approval task this build does not know is not classified:
/// neither purpose is guessed. The infallible form answers `authentication`,
/// which never puts an attestation key on a Trust Task document.
#[test]
fn an_unknown_version_of_an_approval_task_is_refused() {
    for uri in [
        "https://trusttasks.org/spec/auth/oob/grant/0.6",
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.9",
        "https://trusttasks.org/spec/task-consent/decision/0.4",
        "https://trusttasks.org/spec/confirm/response/0.2",
        "https://trusttasks.org/spec/task-consent/decision/1.0",
        "https://trusttasks.org/spec/auth/oob/grant/0.0",
    ] {
        assert!(required(uri).is_err(), "{uri}");
        assert_eq!(purpose_of(uri), ProofPurpose::Authentication, "{uri}");
    }
    // Their responses, and other tasks of any version, stay operational.
    for uri in [
        "https://trusttasks.org/spec/task-consent/decision/0.4#response",
        "https://trusttasks.org/spec/auth/oob/respond/0.5",
        "https://trusttasks.org/spec/acl/grant/0.9",
    ] {
        assert_eq!(required(uri), Ok(ProofPurpose::Authentication), "{uri}");
    }
}
