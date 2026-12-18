//! Agent-payment Trust Task client methods (`payments/*/0.1`), behind the
//! `specs-payments` feature.
//!
//! Every method takes the task's generated payload type and returns its
//! generated response type (`vti_specs::affinidi::payments`), so a caller
//! cannot build a request the schema would refuse. No request has a member
//! for a card number and no response carries a payment credential.
//!
//! A refusal is a [`VtaError`] carrying the task's declared code
//! (`payments:instrumentNotFound`, …). `payments/pay` is carried forward by
//! sending the same payload again, with the same `reference`: never a new
//! reference for the same purchase.

use serde::Serialize;
use serde::de::DeserializeOwned;
use vti_specs::affinidi::payments as pay;

use super::VtaClient;
use crate::error::VtaError;
use crate::trust_tasks;

/// Round-trip timeout (seconds). Paying dials the seller and the provider.
const PAYMENTS_TT_TIMEOUT: u64 = 30;
const PAYMENTS_PAY_TIMEOUT: u64 = 90;

impl VtaClient {
    async fn payments_call<P: Serialize, R: DeserializeOwned>(
        &self,
        uri: &str,
        payload: &P,
        timeout: u64,
    ) -> Result<R, VtaError> {
        let payload = serde_json::to_value(payload)
            .map_err(|e| VtaError::Validation(format!("{uri} request: {e}")))?;
        let answer = self.dispatch_trust_task(uri, payload, timeout).await?;
        serde_json::from_value(answer).map_err(|e| {
            VtaError::Protocol(format!("{uri} response does not match its schema: {e}"))
        })
    }

    /// `payments/instruments/enrol/0.1`.
    pub async fn payments_instruments_enrol(
        &self,
        req: &pay::instruments::enrol::v0_1::Payload,
    ) -> Result<pay::instruments::enrol::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_INSTRUMENTS_ENROL_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/instruments/list/0.1`.
    pub async fn payments_instruments_list(
        &self,
        req: &pay::instruments::list::v0_1::Payload,
    ) -> Result<pay::instruments::list::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_INSTRUMENTS_LIST_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/instruments/get/0.1`.
    pub async fn payments_instruments_get(
        &self,
        req: &pay::instruments::get::v0_1::Payload,
    ) -> Result<pay::instruments::get::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_INSTRUMENTS_GET_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/instruments/suspend/0.1`.
    pub async fn payments_instruments_suspend(
        &self,
        req: &pay::instruments::suspend::v0_1::Payload,
    ) -> Result<pay::instruments::suspend::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_INSTRUMENTS_SUSPEND_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/instruments/authorize/0.1`: hands the VTA what a provider
    /// returned to the owner's device after an account link. The code is
    /// single use; send it at once and keep no copy.
    pub async fn payments_instruments_authorize(
        &self,
        req: &pay::instruments::authorize::v0_1::Payload,
    ) -> Result<pay::instruments::authorize::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_INSTRUMENTS_AUTHORIZE_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/instruments/resume/0.1`.
    pub async fn payments_instruments_resume(
        &self,
        req: &pay::instruments::resume::v0_1::Payload,
    ) -> Result<pay::instruments::resume::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_INSTRUMENTS_RESUME_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/instruments/delete/0.1`.
    pub async fn payments_instruments_delete(
        &self,
        req: &pay::instruments::delete::v0_1::Payload,
    ) -> Result<pay::instruments::delete::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_INSTRUMENTS_DELETE_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/policy/set/0.1`.
    pub async fn payments_policy_set(
        &self,
        req: &pay::policy::set::v0_1::Payload,
    ) -> Result<pay::policy::set::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_POLICY_SET_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/mandates/create/0.1`.
    pub async fn payments_mandates_create(
        &self,
        req: &pay::mandates::create::v0_1::Payload,
    ) -> Result<pay::mandates::create::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_MANDATES_CREATE_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/mandates/list/0.1`.
    pub async fn payments_mandates_list(
        &self,
        req: &pay::mandates::list::v0_1::Payload,
    ) -> Result<pay::mandates::list::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_MANDATES_LIST_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/mandates/revoke/0.1`.
    pub async fn payments_mandates_revoke(
        &self,
        req: &pay::mandates::revoke::v0_1::Payload,
    ) -> Result<pay::mandates::revoke::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_MANDATES_REVOKE_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/pay/0.1`.
    pub async fn payments_pay(
        &self,
        req: &pay::pay::v0_1::Payload,
    ) -> Result<pay::pay::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_PAY_0_1,
            req,
            PAYMENTS_PAY_TIMEOUT,
        )
        .await
    }

    /// `payments/status/0.1`.
    pub async fn payments_status(
        &self,
        req: &pay::status::v0_1::Payload,
    ) -> Result<pay::status::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_STATUS_0_1,
            req,
            PAYMENTS_PAY_TIMEOUT,
        )
        .await
    }

    /// `payments/cancel/0.1`.
    pub async fn payments_cancel(
        &self,
        req: &pay::cancel::v0_1::Payload,
    ) -> Result<pay::cancel::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_CANCEL_0_1,
            req,
            PAYMENTS_PAY_TIMEOUT,
        )
        .await
    }

    /// `payments/budget/usage/0.1`.
    pub async fn payments_budget_usage(
        &self,
        req: &pay::budget::usage::v0_1::Payload,
    ) -> Result<pay::budget::usage::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_BUDGET_USAGE_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/transactions/list/0.1`.
    pub async fn payments_transactions_list(
        &self,
        req: &pay::transactions::list::v0_1::Payload,
    ) -> Result<pay::transactions::list::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_TRANSACTIONS_LIST_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/scope/set/0.1`.
    pub async fn payments_scope_set(
        &self,
        req: &pay::scope::set::v0_1::Payload,
    ) -> Result<pay::scope::set::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_SCOPE_SET_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/governance/set/0.1`.
    pub async fn payments_governance_set(
        &self,
        req: &pay::governance::set::v0_1::Payload,
    ) -> Result<pay::governance::set::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_GOVERNANCE_SET_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/receipts/get/0.1`.
    pub async fn payments_receipts_get(
        &self,
        req: &pay::receipts::get::v0_1::Payload,
    ) -> Result<pay::receipts::get::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_RECEIPTS_GET_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/transactions/export/0.1`.
    pub async fn payments_transactions_export(
        &self,
        req: &pay::transactions::export::v0_1::Payload,
    ) -> Result<pay::transactions::export::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_TRANSACTIONS_EXPORT_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/freeze/0.1`.
    pub async fn payments_freeze(
        &self,
        req: &pay::freeze::v0_1::Payload,
    ) -> Result<pay::freeze::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_FREEZE_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/unfreeze/0.1`.
    pub async fn payments_unfreeze(
        &self,
        req: &pay::unfreeze::v0_1::Payload,
    ) -> Result<pay::unfreeze::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_UNFREEZE_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/transactions/annotate/0.1`.
    pub async fn payments_transactions_annotate(
        &self,
        req: &pay::transactions::annotate::v0_1::Payload,
    ) -> Result<pay::transactions::annotate::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_TRANSACTIONS_ANNOTATE_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/transactions/flag/0.1`.
    pub async fn payments_transactions_flag(
        &self,
        req: &pay::transactions::flag::v0_1::Payload,
    ) -> Result<pay::transactions::flag::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_TRANSACTIONS_FLAG_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/retention/set/0.1`.
    pub async fn payments_retention_set(
        &self,
        req: &pay::retention::set::v0_1::Payload,
    ) -> Result<pay::retention::set::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_RETENTION_SET_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/retention/get/0.1`.
    pub async fn payments_retention_get(
        &self,
        req: &pay::retention::get::v0_1::Payload,
    ) -> Result<pay::retention::get::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_RETENTION_GET_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/providers/status/0.1`.
    pub async fn payments_providers_status(
        &self,
        req: &pay::providers::status::v0_1::Payload,
    ) -> Result<pay::providers::status::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_PROVIDERS_STATUS_0_1,
            req,
            PAYMENTS_PAY_TIMEOUT,
        )
        .await
    }

    /// `payments/credentials/list/0.1`.
    pub async fn payments_credentials_list(
        &self,
        req: &pay::credentials::list::v0_1::Payload,
    ) -> Result<pay::credentials::list::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_CREDENTIALS_LIST_0_1,
            req,
            PAYMENTS_TT_TIMEOUT,
        )
        .await
    }

    /// `payments/credentials/revoke/0.1`.
    pub async fn payments_credentials_revoke(
        &self,
        req: &pay::credentials::revoke::v0_1::Payload,
    ) -> Result<pay::credentials::revoke::v0_1::Response, VtaError> {
        self.payments_call(
            trust_tasks::TASK_PAYMENTS_CREDENTIALS_REVOKE_0_1,
            req,
            PAYMENTS_PAY_TIMEOUT,
        )
        .await
    }
}
