//! The `payments/*` tasks (feature `payments`): agent payments.
//!
//! Each handler reads the payload as its generated type, describes the caller
//! to `vta_payments::service::Payments` — its DID, the payment capabilities its
//! ACL entry holds, and the contexts it may act in — and answers with the
//! generated response or the refusal the family declares. Every rule about
//! money, ownership and audit is in `vta-payments`; nothing here decides.

use serde_json::Value;
use trust_tasks_rs::{RejectReason, TrustTask};
use vta_payments::service::{Caller, Capabilities, ServiceError};
use vti_common::acl::Capability;
use vti_common::auth::AuthClaims;
use vti_specs_payments::affinidi::payments as wire;

use super::helpers::{
    TRANSPORT_TRUST_TASK, TrustTaskOutcome, holds_capability, parse_payload,
    reject_declared_as_declared, reject_with, success_response,
};
use crate::server::AppState;

/// The Type URIs served: the SDK's constants, each held to its generated
/// type's `TYPE_URI` at compile time (`vta-sdk`'s `specs-payments`).
pub(super) mod uris {
    use vta_sdk::trust_tasks as t;
    pub(crate) const INSTRUMENTS_ENROL: &str = t::TASK_PAYMENTS_INSTRUMENTS_ENROL_0_1;
    pub(crate) const INSTRUMENTS_LIST: &str = t::TASK_PAYMENTS_INSTRUMENTS_LIST_0_1;
    pub(crate) const INSTRUMENTS_GET: &str = t::TASK_PAYMENTS_INSTRUMENTS_GET_0_1;
    pub(crate) const INSTRUMENTS_SUSPEND: &str = t::TASK_PAYMENTS_INSTRUMENTS_SUSPEND_0_1;
    pub(crate) const INSTRUMENTS_RESUME: &str = t::TASK_PAYMENTS_INSTRUMENTS_RESUME_0_1;
    pub(crate) const INSTRUMENTS_AUTHORIZE: &str = t::TASK_PAYMENTS_INSTRUMENTS_AUTHORIZE_0_1;
    pub(crate) const INSTRUMENTS_DELETE: &str = t::TASK_PAYMENTS_INSTRUMENTS_DELETE_0_1;
    pub(crate) const POLICY_SET: &str = t::TASK_PAYMENTS_POLICY_SET_0_1;
    pub(crate) const MANDATES_CREATE: &str = t::TASK_PAYMENTS_MANDATES_CREATE_0_1;
    pub(crate) const MANDATES_LIST: &str = t::TASK_PAYMENTS_MANDATES_LIST_0_1;
    pub(crate) const MANDATES_REVOKE: &str = t::TASK_PAYMENTS_MANDATES_REVOKE_0_1;
    pub(crate) const PAY: &str = t::TASK_PAYMENTS_PAY_0_1;
    pub(crate) const STATUS: &str = t::TASK_PAYMENTS_STATUS_0_1;
    pub(crate) const CANCEL: &str = t::TASK_PAYMENTS_CANCEL_0_1;
    pub(crate) const BUDGET_USAGE: &str = t::TASK_PAYMENTS_BUDGET_USAGE_0_1;
    pub(crate) const TRANSACTIONS_LIST: &str = t::TASK_PAYMENTS_TRANSACTIONS_LIST_0_1;
    pub(crate) const SCOPE_SET: &str = t::TASK_PAYMENTS_SCOPE_SET_0_1;
    pub(crate) const GOVERNANCE_SET: &str = t::TASK_PAYMENTS_GOVERNANCE_SET_0_1;
    pub(crate) const RECEIPTS_GET: &str = t::TASK_PAYMENTS_RECEIPTS_GET_0_1;
    pub(crate) const TRANSACTIONS_EXPORT: &str = t::TASK_PAYMENTS_TRANSACTIONS_EXPORT_0_1;
    pub(crate) const FREEZE: &str = t::TASK_PAYMENTS_FREEZE_0_1;
    pub(crate) const UNFREEZE: &str = t::TASK_PAYMENTS_UNFREEZE_0_1;
    /// Sent to an instrument's owner; never served.
    pub(crate) const INSTRUMENTS_FROZEN: &str = t::TASK_PAYMENTS_INSTRUMENTS_FROZEN_0_1;
    pub(crate) const TRANSACTIONS_ANNOTATE: &str = t::TASK_PAYMENTS_TRANSACTIONS_ANNOTATE_0_1;
    pub(crate) const TRANSACTIONS_FLAG: &str = t::TASK_PAYMENTS_TRANSACTIONS_FLAG_0_1;
    pub(crate) const RETENTION_SET: &str = t::TASK_PAYMENTS_RETENTION_SET_0_1;
    pub(crate) const RETENTION_GET: &str = t::TASK_PAYMENTS_RETENTION_GET_0_1;
    pub(crate) const PROVIDERS_STATUS: &str = t::TASK_PAYMENTS_PROVIDERS_STATUS_0_1;
    pub(crate) const CREDENTIALS_LIST: &str = t::TASK_PAYMENTS_CREDENTIALS_LIST_0_1;
    pub(crate) const CREDENTIALS_REVOKE: &str = t::TASK_PAYMENTS_CREDENTIALS_REVOKE_0_1;
}

/// The payment capabilities `auth` holds. Each is additive, so each is read
/// from the caller's stored ACL entry; a role confers none.
async fn capabilities(state: &AppState, auth: &AuthClaims) -> Capabilities {
    let holds = |cap| holds_capability(state, auth, cap);
    Capabilities {
        instrument_read: holds(Capability::PaymentInstrumentRead).await,
        instrument_manage: holds(Capability::PaymentInstrumentManage).await,
        policy_manage: holds(Capability::PaymentPolicyManage).await,
        pay: holds(Capability::PaymentPay).await,
        request: holds(Capability::PaymentRequest).await,
        history_read: holds(Capability::PaymentHistoryRead).await,
        history_export: holds(Capability::PaymentHistoryExport).await,
    }
}

/// The refusal for `error`: the framework's code, or the family's, which is
/// sent only where the task's specification declares it.
fn refuse(doc: &TrustTask<Value>, error: ServiceError) -> TrustTaskOutcome {
    let internal = |reason: String| reject_with(doc, RejectReason::InternalError { reason });
    match error {
        ServiceError::PermissionDenied => reject_with(
            doc,
            RejectReason::PermissionDenied {
                reason: "not permitted".to_owned(),
            },
        ),
        ServiceError::Malformed(reason) => reject_with(
            doc,
            RejectReason::MalformedRequest {
                reason: reason.to_owned(),
            },
        ),
        ServiceError::Declared(code) => {
            let type_uri = doc.type_uri.for_routing().to_string();
            let declared = vti_specs::schema_index::error_codes_for(&type_uri)
                .and_then(|codes| codes.iter().find(|declared| declared.code == code));
            match declared {
                Some(declared) => reject_declared_as_declared(doc, *declared, declared.code),
                None => internal(format!("{type_uri} declares no {code}")),
            }
        }
        ServiceError::AuditUnavailable => reject_with(
            doc,
            RejectReason::TaskFailed {
                reason: "the audit log could not be written, so nothing was done".to_owned(),
                details: None,
            },
        ),
        ServiceError::Internal(cause) => {
            tracing::error!(type_uri = %doc.type_uri, cause, "payments task failed");
            internal("internal error".to_owned())
        }
        // A community instrument's change that could not be put to its other
        // administrators (`held_or_refused` answers the ones that could).
        ServiceError::NeedsApprovals { still_needed, .. } => reject_with(
            doc,
            RejectReason::PermissionDenied {
                reason: format!(
                    "{still_needed} more administrator(s) of this instrument's context must \
                     approve this change, and they could not be asked"
                ),
            },
        ),
        _ => internal("internal error".to_owned()),
    }
}

/// A change to a community instrument that needs more of its administrators
/// is put to them and answered as held (`trust-task-next-step`, resubmit);
/// anything else is refused.
async fn held_or_refused(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    error: ServiceError,
) -> TrustTaskOutcome {
    let ServiceError::NeedsApprovals {
        instrument,
        still_needed,
    } = &error
    else {
        return refuse(doc, error);
    };
    if let Err(asking) =
        approval::ask_administrators(state, &auth.did, doc, instrument, *still_needed).await
    {
        tracing::warn!(error = %asking, "a change was not put to the instrument's administrators");
        return refuse(doc, error);
    }
    let bare = doc.type_uri.for_routing().to_string();
    let payload = serde_json::json!({
        "expects": [{
            "typeUri": format!("{bare}#request"),
            "reason": format!(
                "{still_needed} more administrator(s) of this instrument's context must approve. \
                 They have been asked; send the same request again once they have."
            ),
            "hint": { "retryAfter": 60 },
        }],
        "continuation": "resubmit",
        "inResponseTo": { "typeUri": doc.type_uri.to_string(), "id": doc.id },
    });
    match serde_json::from_value(payload) {
        Ok(next) => super::helpers::next_step_response(doc, &next),
        Err(_) => refuse(doc, error),
    }
}

macro_rules! handler {
    ($name:ident, $($module:ident)::+, $method:ident $(, $now:expr)?) => {
        #[doc = concat!("`payments/", stringify!($($module)/+), "/0.1`.")]
        pub(super) async fn $name(
            state: &AppState,
            auth: &AuthClaims,
            doc: TrustTask<Value>,
        ) -> TrustTaskOutcome {
            let payload: wire::$($module)::+::v0_1::Payload = match parse_payload(&doc) {
                Ok(payload) => payload,
                Err(refusal) => return refusal,
            };
            let acts_in = |context: &str| auth.has_context_access(context);
            // Approvals other administrators gave exactly this request,
            // counted only on a community instrument.
            let quorum = approval::Quorum::take(state, &auth.did, &doc).await;
            let caller = Caller {
                did: &auth.did,
                capabilities: capabilities(state, auth).await,
                acts_in: &acts_in,
                channel: TRANSPORT_TRUST_TASK,
                co_approvals: quorum.count,
            };
            match state.payments.service.$method(&caller, &payload $(, $now)?).await {
                Ok(response) => success_response(&doc, response),
                Err(error) => {
                    quorum.put_back(state).await;
                    held_or_refused(state, auth, &doc, error).await
                }
            }
        }
    };
}

handler!(
    handle_instruments_enrol,
    instruments::enrol,
    enrol,
    crate::clock::now()
);
handler!(handle_instruments_list, instruments::list, list_instruments);
handler!(handle_instruments_get, instruments::get, get_instrument);
handler!(handle_instruments_suspend, instruments::suspend, suspend);
handler!(handle_instruments_resume, instruments::resume, resume);
handler!(
    handle_instruments_authorize,
    instruments::authorize,
    authorize
);
handler!(handle_instruments_delete, instruments::delete, delete);
handler!(handle_policy_set, policy::set, set_policy);
handler!(
    handle_mandates_create,
    mandates::create,
    create_mandate,
    crate::clock::now()
);
handler!(handle_mandates_list, mandates::list, list_mandates);
handler!(handle_scope_set, scope::set, set_scope, crate::clock::now());
handler!(handle_governance_set, governance::set, set_governance);
handler!(handle_receipts_get, receipts::get, receipt);

/// `payments/freeze/0.1`. A freeze this request placed is told to the
/// instrument's owner (`approval::notify_frozen`), after the instrument is
/// stopped and whatever becomes of the notice.
pub(super) async fn handle_freeze(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: vti_specs::affinidi::payments::freeze::v0_1::Payload = match parse_payload(&doc) {
        Ok(payload) => payload,
        Err(refusal) => return refusal,
    };
    let acts_in = |context: &str| auth.has_context_access(context);
    let caller = Caller {
        did: &auth.did,
        capabilities: capabilities(state, auth).await,
        acts_in: &acts_in,
        channel: TRANSPORT_TRUST_TASK,
        co_approvals: 0,
    };
    let now = crate::clock::now();
    match state.payments.service.freeze(&caller, &payload, now).await {
        Ok(response) => {
            let answer = serde_json::to_value(&response).unwrap_or(Value::Null);
            if let Some(instrument) = answer["instrument"]["instrumentId"].as_str() {
                let revoked = answer["credentialsRevoked"].as_u64().unwrap_or(0);
                approval::notify_frozen(state, instrument, &auth.did, now, revoked).await;
            }
            success_response(&doc, response)
        }
        Err(error) => refuse(&doc, error),
    }
}

/// `payments/unfreeze/0.1`. Where the instrument's rules ask for a proof
/// that its owner is present, nothing is lifted here: the unfreeze is put to
/// the owner's device, and lifted on their proven approval
/// (`approval::unfreeze_decided`).
pub(super) async fn handle_unfreeze(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: vti_specs::affinidi::payments::unfreeze::v0_1::Payload = match parse_payload(&doc)
    {
        Ok(payload) => payload,
        Err(refusal) => return refusal,
    };
    let acts_in = |context: &str| auth.has_context_access(context);
    let quorum = approval::Quorum::take(state, &auth.did, &doc).await;
    let caller = Caller {
        did: &auth.did,
        capabilities: capabilities(state, auth).await,
        acts_in: &acts_in,
        channel: TRANSPORT_TRUST_TASK,
        co_approvals: quorum.count,
    };
    match state
        .payments
        .service
        .unfreeze(&caller, &payload, false)
        .await
    {
        Ok(response) => {
            let answer = serde_json::to_value(&response).unwrap_or(Value::Null);
            if answer["next"] == "ownerVerification"
                && let Some(instrument) = answer["instrument"]["instrumentId"].as_str()
            {
                // Not lifted yet: other administrators' approvals stay
                // unspent until the proof arrives.
                approval::ask_unfreeze(state, instrument, &auth.did, doc.thread_id.as_deref())
                    .await;
                quorum.put_back(state).await;
                return success_response(&doc, response);
            }
            success_response(&doc, response)
        }
        Err(error) => {
            quorum.put_back(state).await;
            held_or_refused(state, auth, &doc, error).await
        }
    }
}
handler!(
    handle_transactions_annotate,
    transactions::annotate,
    annotate
);
handler!(handle_transactions_flag, transactions::flag, flag);
handler!(handle_retention_set, retention::set, set_retention);
handler!(handle_retention_get, retention::get, get_retention);
handler!(handle_credentials_list, credentials::list, list_credentials);
handler!(
    handle_credentials_revoke,
    credentials::revoke,
    revoke_credential,
    crate::clock::now()
);
handler!(handle_providers_status, providers::status, provider_status);
handler!(
    handle_transactions_export,
    transactions::export,
    export_payments
);
handler!(handle_mandates_revoke, mandates::revoke, revoke_mandate);

/// `payments/pay/0.1`. A payment left waiting for its owner is put to them
/// (payments.md §8): a consent request to the owner's device, raised once.
pub(super) async fn handle_pay(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: vti_specs::affinidi::payments::pay::v0_1::Payload = match parse_payload(&doc) {
        Ok(payload) => payload,
        Err(refusal) => return refusal,
    };
    let acts_in = |context: &str| auth.has_context_access(context);
    let caller = Caller {
        did: &auth.did,
        capabilities: capabilities(state, auth).await,
        acts_in: &acts_in,
        channel: TRANSPORT_TRUST_TASK,
        co_approvals: 0,
    };
    let now = crate::clock::now();
    match state.payments.service.pay(&caller, &payload, now).await {
        Ok(response) => {
            let answer = serde_json::to_value(&response).unwrap_or(Value::Null);
            // Asked only when the payment can go on once approved: one that
            // waits on a stopped instrument answers `tryLater`.
            if answer["next"] == "awaitingApproval" {
                approval::ask_owner(state, &answer["payment"], doc.thread_id.as_deref()).await;
            }
            success_response(&doc, response)
        }
        Err(error) => refuse(&doc, error),
    }
}

/// The owner's approval of a waiting payment, through task consent.
pub(crate) mod approval;

handler!(handle_status, status, status);
handler!(handle_cancel, cancel, cancel, crate::clock::now());
handler!(
    handle_budget_usage,
    budget::usage,
    usage,
    crate::clock::now()
);
handler!(handle_transactions_list, transactions::list, list_payments);

#[cfg(test)]
#[path = "payments_tests.rs"]
mod tests;
