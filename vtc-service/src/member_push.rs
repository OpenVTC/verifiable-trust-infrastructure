//! Pushing a Trust Task to a member, over whichever transport the member
//! speaks — TSP, then DIDComm, then REST — durably, with escalation.
//!
//! The engine is node-neutral and lives in [`vti_common::trust_task_push`],
//! which documents the selection, the evidence classes and the escalation
//! (VTI-TRN-030, -040, -041, -042). This module lends it what is the VTC's
//! own: the encrypted `member_pushes` keyspace, the outbox, the resolver and
//! the messaging handle.

use std::time::Duration;

use serde_json::Value;
use vta_sdk::protocol::matching::Protocol;
use vti_common::error::AppError;
use vti_common::trust_task_push::{self, PushContext, PushMessaging, PushReissuer};

#[cfg(feature = "tsp")]
pub use vti_common::trust_task_push::TspPushTransport;
pub use vti_common::trust_task_push::{
    ATTEMPT_WINDOW, REST_TRANSPORT_ID, RestPushTransport, TSP_TRANSPORT_ID,
};

use crate::server::AppState;

fn context(state: &AppState) -> PushContext<'_> {
    PushContext {
        records: &state.member_pushes_ks,
        outbox: &state.outbox_ks,
        resolver: state.did_resolver.as_ref(),
        messaging: state.didcomm.get().map(|m| PushMessaging {
            service: &m.service,
            atm: &m.atm,
            own_did: &m.vtc_did,
        }),
        tsp: cfg!(feature = "tsp"),
        learned_tsp: Some(&state.tsp_reach),
        reissuer: Some(state),
    }
}

/// The VTC signs a new attempt at a push as it signed the original. Its push
/// sites sign two ways — a request under the operational key with `proofPurpose:
/// authentication` (`sign_operational_doc`), and the granted notice with the
/// signer's default purpose (`sign_doc`) — so the original's own proof says
/// which.
#[async_trait::async_trait]
impl PushReissuer for AppState {
    async fn sign_new_attempt(&self, previous: &Value, next: &mut Value) -> Result<(), AppError> {
        let signer = self
            .credential_signer
            .as_ref()
            .ok_or_else(|| AppError::Internal("credential signer not configured".into()))?;
        if signed_for_authentication(previous) {
            signer.sign_operational_doc(next).await
        } else {
            crate::credentials::Issuer::of(self)
                .await?
                .resign_pushed(next)
                .await
        }
    }
}

/// Whether every proof on `document`, one or a proof set, is made for
/// `authentication`.
fn signed_for_authentication(document: &Value) -> bool {
    let proofs = match document.get("proof") {
        Some(Value::Array(set)) => set.as_slice(),
        Some(one) => std::slice::from_ref(one),
        None => &[],
    };
    !proofs.is_empty()
        && proofs
            .iter()
            .all(|p| p.get("proofPurpose").and_then(Value::as_str) == Some("authentication"))
}

/// Push a **signed** Trust Task document to `recipient`. `Ok` means the first
/// attempt is durably queued (VTI-TRN-030), not that it was delivered — see
/// [`trust_task_push::push_trust_task`].
pub async fn push_trust_task(
    state: &AppState,
    recipient: &str,
    document: Value,
    deliver_by: Duration,
) -> Result<String, AppError> {
    trust_task_push::push_trust_task(&context(state), recipient, document, deliver_by).await
}

/// How a push ended, once it has: `(delivered, via, evidence)`.
pub async fn outcome(
    state: &AppState,
    id: &str,
) -> Result<Option<(bool, Protocol, String)>, AppError> {
    trust_task_push::outcome(&state.member_pushes_ks, id).await
}

/// One pass over every push: settle, escalate, and expire.
pub async fn sweep(state: &AppState) -> Result<(), AppError> {
    trust_task_push::sweep(&context(state)).await
}

#[cfg(test)]
mod tests {
    use super::signed_for_authentication;
    use serde_json::{Value, json};

    /// The purpose of the original's proofs is read from one proof and from a
    /// proof set alike.
    #[test]
    fn the_purpose_of_a_push_is_read_from_every_proof() {
        let with = |proof: Value| json!({ "proof": proof });
        let auth = json!({ "proofPurpose": "authentication" });
        let assertion = json!({ "proofPurpose": "assertionMethod" });
        assert!(signed_for_authentication(&with(auth.clone())));
        assert!(signed_for_authentication(&with(json!([auth, auth]))));
        for other in [
            with(assertion.clone()),
            with(json!([assertion, assertion])),
            with(json!([auth, assertion])),
            with(json!([])),
            json!({}),
        ] {
            assert!(!signed_for_authentication(&other), "{other}");
        }
    }
}
