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

/// The Type URIs served, from the generated payload types.
pub(super) mod uris {
    use super::wire;
    use trust_tasks_rs::Payload;
    pub(crate) const INSTRUMENTS_ENROL: &str =
        <wire::instruments::enrol::v0_1::Payload as Payload>::TYPE_URI;
    pub(crate) const INSTRUMENTS_LIST: &str =
        <wire::instruments::list::v0_1::Payload as Payload>::TYPE_URI;
    pub(crate) const INSTRUMENTS_GET: &str =
        <wire::instruments::get::v0_1::Payload as Payload>::TYPE_URI;
    pub(crate) const INSTRUMENTS_SUSPEND: &str =
        <wire::instruments::suspend::v0_1::Payload as Payload>::TYPE_URI;
    pub(crate) const INSTRUMENTS_RESUME: &str =
        <wire::instruments::resume::v0_1::Payload as Payload>::TYPE_URI;
    pub(crate) const INSTRUMENTS_DELETE: &str =
        <wire::instruments::delete::v0_1::Payload as Payload>::TYPE_URI;
    pub(crate) const POLICY_SET: &str = <wire::policy::set::v0_1::Payload as Payload>::TYPE_URI;
    pub(crate) const MANDATES_CREATE: &str =
        <wire::mandates::create::v0_1::Payload as Payload>::TYPE_URI;
    pub(crate) const MANDATES_LIST: &str =
        <wire::mandates::list::v0_1::Payload as Payload>::TYPE_URI;
    pub(crate) const MANDATES_REVOKE: &str =
        <wire::mandates::revoke::v0_1::Payload as Payload>::TYPE_URI;
    pub(crate) const PAY: &str = <wire::pay::v0_1::Payload as Payload>::TYPE_URI;
    pub(crate) const STATUS: &str = <wire::status::v0_1::Payload as Payload>::TYPE_URI;
    pub(crate) const CANCEL: &str = <wire::cancel::v0_1::Payload as Payload>::TYPE_URI;
    pub(crate) const BUDGET_USAGE: &str = <wire::budget::usage::v0_1::Payload as Payload>::TYPE_URI;
    pub(crate) const TRANSACTIONS_LIST: &str =
        <wire::transactions::list::v0_1::Payload as Payload>::TYPE_URI;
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
        _ => internal("internal error".to_owned()),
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
            let caller = Caller {
                did: &auth.did,
                capabilities: capabilities(state, auth).await,
                acts_in: &acts_in,
                channel: TRANSPORT_TRUST_TASK,
            };
            match state.payments.service.$method(&caller, &payload $(, $now)?).await {
                Ok(response) => success_response(&doc, response),
                Err(error) => refuse(&doc, error),
            }
        }
    };
}

handler!(handle_instruments_enrol, instruments::enrol, enrol);
handler!(handle_instruments_list, instruments::list, list_instruments);
handler!(handle_instruments_get, instruments::get, get_instrument);
handler!(handle_instruments_suspend, instruments::suspend, suspend);
handler!(handle_instruments_resume, instruments::resume, resume);
handler!(handle_instruments_delete, instruments::delete, delete);
handler!(handle_policy_set, policy::set, set_policy);
handler!(
    handle_mandates_create,
    mandates::create,
    create_mandate,
    chrono::Utc::now()
);
handler!(handle_mandates_list, mandates::list, list_mandates);
handler!(handle_mandates_revoke, mandates::revoke, revoke_mandate);
handler!(handle_pay, pay, pay, chrono::Utc::now());
handler!(handle_status, status, status);
handler!(handle_cancel, cancel, cancel, chrono::Utc::now());
handler!(
    handle_budget_usage,
    budget::usage,
    usage,
    chrono::Utc::now()
);
handler!(handle_transactions_list, transactions::list, list_payments);

#[cfg(test)]
#[path = "payments_tests.rs"]
mod tests;
