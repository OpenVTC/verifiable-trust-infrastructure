//! Hidden vetting through the holder's VTA (`vta/pcs/<task>`, the VTA as PCS engine).
//!
//! A community that runs hidden vetting admits an applicant on a zero-knowledge proof, built
//! with a PCS key this device could not hold — there is no mobile PCS implementation. The VTA
//! holds the key and runs the scheme; the device builds each request, carries the messages
//! between the VTA, the community and the vetter, and never sees a key.
//!
//! One builder and one parser cover every task: [`build_pcs_task`] validates the payload
//! JSON against the task's generated type (so a request the schema refuses never leaves the
//! device), wraps it in a holder-signed document, and [`parse_pcs_response`] checks a response
//! against the task's generated response type and hands back its payload JSON.
//!
//! The applicant's round, as the native app drives it:
//!
//! 1. [`PcsTask::ApplicationsCreate`] — the PCS identifier for each `vetting/request`'s `ext`;
//! 2. [`PcsTask::VerifyAttestation`] — each `vetting/attestation` a vetter sends;
//! 3. [`PcsTask::Prove`] — after `vtc/vetting/pcs-challenge`, the join submission's
//!    `extensions.hiddenVetting`.
//!
//! The voter's round (community voting, VTI-VOT-020 – 053):
//!
//! 0. [`PcsTask::VoterRead`] — `vtc/elections/list` or `show`, signed as the member;
//! 1. [`PcsTask::VoterRegister`] — the blinded ticket request for `vtc/elections/tickets/issue`;
//! 2. [`PcsTask::VoterAccept`] — the community's answer, unblinded into the ticket;
//! 3. [`PcsTask::Vote`] — the signed `voting/ballot/cast` document, which the device sends to
//!    the ballot box itself, after a pause, and resends unchanged if the answer is lost;
//! 4. [`PcsTask::VoterReceipt`] — the ballot box's receipt, kept and checked.
//!
//! In a sealed or tallied-encrypted election, step 3 is [`PcsTask::VoteEncrypted`]: the signed
//! `voting/ballot/cast-encrypted` document, built under the election key the ballot box's
//! `voting/trustees/status` reports.
//!
//! An election registered under `voting/election/register/0.5` takes the variants that name a
//! version instead: [`PcsTask::VoterRead09`], [`PcsTask::VoterRegister06`], [`PcsTask::Vote06`] or
//! [`PcsTask::VoteEncrypted06`], and [`PcsTask::VoterReceipt02`]. It is one whose
//! `vtc/elections/show/0.9` answer has a `crowdFloor`. An answer without one is an earlier election's
//! only where its `manifestDigest` is that of the whole manifest; otherwise the app refuses it. The
//! app:
//!
//! - refuses an answer whose manifest names another election or another community than it asked for;
//! - never answers a refusal of these with an earlier variant, whose rules are weaker; only a read
//!   refused `unsupportedVersion` is read again with [`PcsTask::VoterRead`];
//! - takes no ticket on an answer that disagrees with itself: `disclosure.ballotSecrecy: false`, a
//!   `crowdFloor` of 2 and `smallGroup` go together or not at all, and any other floor is at least
//!   10;
//! - before a ticket for a small group vote (`smallGroup` in the manifest), shows first and by
//!   itself that the vote is not secret and others may work out how the voter voted, and sends
//!   `smallGroupConfirmed: true` only once the voter confirms it for that election — never by
//!   default and never remembered (VTI-VOT-067). It never says of another election that it is
//!   secret: the answer does not promise it;
//! - always names the answer's `manifestDigest` when it registers: the VTA refuses a digest named
//!   later than the first registration (`electionChanged`);
//! - shows `notIncluded` and `revealMismatch` plainly and unasked (VTI-VOT-053). Either may mean
//!   that the ballot box dropped a later vote and kept an earlier one.

use serde::Serialize;
use serde::de::DeserializeOwned;
use trust_tasks_rs::{Payload, TrustTask};
use vti_specs::vta::pcs;

use crate::error::FfiError;
use crate::keys::Signer;
use crate::proof::attach_did_signed_proof;
use crate::session::AuthEnvelope;

/// The `vta/pcs/<task>` task a document is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PcsTask {
    ApplicationsCreate,
    ApplicationsShow,
    ApplicationsDelete,
    VerifyAttestation,
    Prove,
    RootRequest,
    RootAccept,
    TokensRequest,
    TokensAccept,
    TokensAbandon,
    Attest,
    VetterShow,
    VoterRegister,
    VoterAccept,
    Vote,
    VoterReceipt,
    VoterRead,
    VoteEncrypted,
    VetterRecover,
    /// `vta/pcs/voter/read/0.9`, whose `show` is `vtc/elections/show/0.9`.
    VoterRead09,
    /// `vta/pcs/voter/register/0.6`, with `manifestDigest` and `smallGroupConfirmed`.
    VoterRegister06,
    /// `vta/pcs/vote/0.6`, whose receipt carries the board entry.
    Vote06,
    /// `vta/pcs/vote-encrypted/0.6`.
    VoteEncrypted06,
    /// `vta/pcs/voter/receipt/0.2`, with `entry`, `reveal` and `revealInclusion`.
    VoterReceipt02,
}

fn invalid<E: std::fmt::Display>(e: E) -> FfiError {
    FfiError::InvalidInput {
        reason: e.to_string(),
    }
}

fn decode<E: std::fmt::Display>(e: E) -> FfiError {
    FfiError::Decode {
        reason: format!("not a valid vta/pcs response: {e}"),
    }
}

fn signed<P: Payload + Serialize + DeserializeOwned>(
    env: &AuthEnvelope,
    payload_json: &str,
    signer: &dyn Signer,
) -> Result<String, FfiError> {
    let payload: P = serde_json::from_str(payload_json).map_err(invalid)?;
    let issued_at =
        affinidi_time::parse_rfc3339(&env.issued_at).map_err(|e| FfiError::InvalidInput {
            reason: format!("issued_at is not an RFC 3339 timestamp: {e}"),
        })?;
    let mut doc = TrustTask::for_payload(env.id.clone(), payload);
    doc.issuer = Some(env.holder_did.clone());
    doc.recipient = Some(env.vta_did.clone());
    doc.issued_at =
        Some(
            vta_sdk::tt_time::to_timestamp(issued_at).map_err(|e| FfiError::InvalidInput {
                reason: format!("issued_at cannot be written as RFC 3339: {e}"),
            })?,
        );
    attach_did_signed_proof(&mut doc, signer, &env.issued_at)?;
    serde_json::to_string(&doc).map_err(invalid)
}

fn response<R: Serialize + DeserializeOwned>(json: &str) -> Result<String, FfiError> {
    let doc: TrustTask<R> = serde_json::from_str(json).map_err(decode)?;
    serde_json::to_string(&doc.payload).map_err(decode)
}

/// Build a holder-signed `vta/pcs/<task>` request to the holder's VTA.
///
/// `payload_json` is the task's payload; it is checked against the task's generated type
/// before anything is signed, so an `InvalidInput` here names the schema violation.
#[uniffi::export]
pub fn build_pcs_task(
    env: AuthEnvelope,
    task: PcsTask,
    payload_json: String,
    signer: Box<dyn Signer>,
) -> Result<String, FfiError> {
    let s = &*signer;
    let p = payload_json.as_str();
    match task {
        PcsTask::ApplicationsCreate => {
            signed::<pcs::applications::create::v0_1::Payload>(&env, p, s)
        }
        PcsTask::ApplicationsShow => signed::<pcs::applications::show::v0_1::Payload>(&env, p, s),
        PcsTask::ApplicationsDelete => {
            signed::<pcs::applications::delete::v0_1::Payload>(&env, p, s)
        }
        PcsTask::VerifyAttestation => signed::<pcs::verify_attestation::v0_1::Payload>(&env, p, s),
        PcsTask::Prove => signed::<pcs::prove::v0_1::Payload>(&env, p, s),
        PcsTask::RootRequest => signed::<pcs::root_request::v0_1::Payload>(&env, p, s),
        PcsTask::RootAccept => signed::<pcs::root_accept::v0_1::Payload>(&env, p, s),
        PcsTask::TokensRequest => signed::<pcs::tokens::request::v0_1::Payload>(&env, p, s),
        PcsTask::TokensAccept => signed::<pcs::tokens::accept::v0_1::Payload>(&env, p, s),
        PcsTask::TokensAbandon => signed::<pcs::tokens::abandon::v0_1::Payload>(&env, p, s),
        PcsTask::Attest => signed::<pcs::attest::v0_1::Payload>(&env, p, s),
        PcsTask::VetterShow => signed::<pcs::vetter::show::v0_1::Payload>(&env, p, s),
        #[allow(deprecated)] // still served, and what a device sends until it moves
        PcsTask::VoterRegister => signed::<pcs::voter::register::v0_5::Payload>(&env, p, s),
        PcsTask::VoterAccept => signed::<pcs::voter::accept::v0_1::Payload>(&env, p, s),
        #[allow(deprecated)] // still served, and what a device sends until it moves
        PcsTask::Vote => signed::<pcs::vote::v0_4::Payload>(&env, p, s),
        #[allow(deprecated)] // still served, and what a device sends until it moves
        PcsTask::VoterReceipt => signed::<pcs::voter::receipt::v0_1::Payload>(&env, p, s),
        // 0.6 still: every VTA a device may talk to serves it, and the device reads no tombstone.
        #[allow(deprecated)]
        PcsTask::VoterRead => signed::<pcs::voter::read::v0_6::Payload>(&env, p, s),
        #[allow(deprecated)] // still served, and what a device sends until it moves
        PcsTask::VoteEncrypted => signed::<pcs::vote_encrypted::v0_5::Payload>(&env, p, s),
        PcsTask::VetterRecover => signed::<pcs::vetter::recover::v0_1::Payload>(&env, p, s),
        PcsTask::VoterRead09 => signed::<pcs::voter::read::v0_9::Payload>(&env, p, s),
        #[allow(deprecated)] // still served, and what a device sends until it moves
        PcsTask::VoterRegister06 => signed::<pcs::voter::register::v0_6::Payload>(&env, p, s),
        #[allow(deprecated)] // still served, and what a device sends until it moves
        PcsTask::Vote06 => signed::<pcs::vote::v0_6::Payload>(&env, p, s),
        #[allow(deprecated)] // still served, and what a device sends until it moves
        PcsTask::VoteEncrypted06 => signed::<pcs::vote_encrypted::v0_6::Payload>(&env, p, s),
        PcsTask::VoterReceipt02 => signed::<pcs::voter::receipt::v0_2::Payload>(&env, p, s),
    }
}

/// Check a `vta/pcs/<task>#response` against the task's generated response type and return its
/// payload as JSON. A `trust-task-error` answer is not a response and fails here with `Decode`;
/// the native layer reads its `payload.code` (`vta/pcs/prove:noUsableAttestation`, …) itself.
#[uniffi::export]
pub fn parse_pcs_response(task: PcsTask, json: String) -> Result<String, FfiError> {
    let j = json.as_str();
    match task {
        PcsTask::ApplicationsCreate => response::<pcs::applications::create::v0_1::Response>(j),
        PcsTask::ApplicationsShow => response::<pcs::applications::show::v0_1::Response>(j),
        PcsTask::ApplicationsDelete => response::<pcs::applications::delete::v0_1::Response>(j),
        PcsTask::VerifyAttestation => response::<pcs::verify_attestation::v0_1::Response>(j),
        PcsTask::Prove => response::<pcs::prove::v0_1::Response>(j),
        PcsTask::RootRequest => response::<pcs::root_request::v0_1::Response>(j),
        PcsTask::RootAccept => response::<pcs::root_accept::v0_1::Response>(j),
        PcsTask::TokensRequest => response::<pcs::tokens::request::v0_1::Response>(j),
        PcsTask::TokensAccept => response::<pcs::tokens::accept::v0_1::Response>(j),
        PcsTask::TokensAbandon => response::<pcs::tokens::abandon::v0_1::Response>(j),
        PcsTask::Attest => response::<pcs::attest::v0_1::Response>(j),
        PcsTask::VetterShow => response::<pcs::vetter::show::v0_1::Response>(j),
        #[allow(deprecated)] // still served, and what a device sends until it moves
        PcsTask::VoterRegister => response::<pcs::voter::register::v0_5::Response>(j),
        PcsTask::VoterAccept => response::<pcs::voter::accept::v0_1::Response>(j),
        #[allow(deprecated)] // still served, and what a device sends until it moves
        PcsTask::Vote => response::<pcs::vote::v0_4::Response>(j),
        #[allow(deprecated)] // still served, and what a device sends until it moves
        PcsTask::VoterReceipt => response::<pcs::voter::receipt::v0_1::Response>(j),
        #[allow(deprecated)]
        PcsTask::VoterRead => response::<pcs::voter::read::v0_6::Response>(j),
        #[allow(deprecated)] // still served, and what a device sends until it moves
        PcsTask::VoteEncrypted => response::<pcs::vote_encrypted::v0_5::Response>(j),
        PcsTask::VetterRecover => response::<pcs::vetter::recover::v0_1::Response>(j),
        PcsTask::VoterRead09 => response::<pcs::voter::read::v0_9::Response>(j),
        #[allow(deprecated)] // still served, and what a device sends until it moves
        PcsTask::VoterRegister06 => response::<pcs::voter::register::v0_6::Response>(j),
        #[allow(deprecated)] // still served, and what a device sends until it moves
        PcsTask::Vote06 => response::<pcs::vote::v0_6::Response>(j),
        #[allow(deprecated)] // still served, and what a device sends until it moves
        PcsTask::VoteEncrypted06 => response::<pcs::vote_encrypted::v0_6::Response>(j),
        PcsTask::VoterReceipt02 => response::<pcs::voter::receipt::v0_2::Response>(j),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A payload the schema refuses never becomes a signed document: the error is raised before
    /// the signer is asked for anything.
    #[test]
    fn a_payload_the_schema_refuses_is_not_signed() {
        struct Refuse;
        impl Signer for Refuse {
            fn did(&self) -> String {
                "did:key:z6MkHolder".into()
            }
            fn sign(&self, _payload: Vec<u8>) -> Result<Vec<u8>, FfiError> {
                panic!("the signer must not be reached");
            }
        }
        let env = AuthEnvelope {
            id: "urn:uuid:1".into(),
            holder_did: "did:key:z6MkHolder".into(),
            vta_did: "did:key:z6MkVta".into(),
            issued_at: "2026-10-12T09:00:00Z".into(),
        };
        let err = build_pcs_task(
            env,
            PcsTask::Prove,
            r#"{"applicationId":"app-1"}"#.into(),
            Box::new(Refuse),
        )
        .unwrap_err();
        assert!(matches!(err, FfiError::InvalidInput { .. }), "{err:?}");
    }

    #[test]
    fn a_response_payload_comes_back_as_json() {
        let doc = r#"{"id":"urn:uuid:2","type":"https://trusttasks.org/spec/vta/pcs/applications/delete/0.1#response","payload":{"applicationId":"app-1","deleted":true}}"#;
        let payload = parse_pcs_response(PcsTask::ApplicationsDelete, doc.into()).unwrap();
        let v: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(v["deleted"], serde_json::json!(true));
    }

    /// Each task for a 0.5 election names its own version, and the ones a device already sends
    /// keep theirs.
    #[test]
    fn the_versioned_tasks_do_not_change_the_ones_a_device_sends() {
        struct Fixed;
        impl Signer for Fixed {
            fn did(&self) -> String {
                "did:key:z6MkHolder".into()
            }
            fn sign(&self, _payload: Vec<u8>) -> Result<Vec<u8>, FfiError> {
                Ok(vec![0; 64])
            }
        }
        let sent = |task| {
            let env = AuthEnvelope {
                id: "urn:uuid:1".into(),
                holder_did: "did:key:z6MkHolder".into(),
                vta_did: "did:key:z6MkVta".into(),
                issued_at: "2026-10-12T09:00:00Z".into(),
            };
            let payload = r#"{"contextId":"c","community":"did:web:v.example",
                "member":"did:web:m.example","read":"show","payload":{"electionId":"agm"}}"#;
            let doc = build_pcs_task(env, task, payload.into(), Box::new(Fixed)).unwrap();
            let doc: serde_json::Value = serde_json::from_str(&doc).unwrap();
            doc["type"].as_str().unwrap().to_string()
        };
        assert!(sent(PcsTask::VoterRead).ends_with("vta/pcs/voter/read/0.6"));
        assert!(sent(PcsTask::VoterRead09).ends_with("vta/pcs/voter/read/0.9"));
    }
}
