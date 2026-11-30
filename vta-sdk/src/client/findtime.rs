//! Finding a time with contacts (`vta/findtime/*/0.1`, VTI-PEV-050 – 063).
//!
//! The principal's VTA holds a request to find a time under a host persona and asks the named
//! contacts, each told by a `findTime` notification sent as the host. On the other side, an
//! invitee's VTA lists the requests it holds, reads or answers one from its host **as the
//! invited identifier**, and — where the principal chose so for that host — answers each time
//! from the calendar itself, one word per time, until the principal answers themselves.
//!
//! Declared refusals (`hostUnknown`, `slotsInvalid`, `inviteeInvalid`, `alreadyClosed`,
//! `slotUnknown`, `syncOff`, `hostRefused`, …) arrive as [`VtaError::Rejected`] with their code.

use vti_specs::vta::findtime;

use super::VtaClient;
use crate::error::VtaError;
use crate::trust_tasks;

/// Round-trip timeout (seconds) for the host's own requests.
const FINDTIME_TT_TIMEOUT: u64 = 20;
/// Reading or answering a request reaches the host before the VTA answers.
const FINDTIME_HOST_TIMEOUT: u64 = 60;

impl VtaClient {
    async fn findtime_call<P: serde::Serialize, R: serde::de::DeserializeOwned>(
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

    /// `vta/findtime/create/0.1` — ask contacts when they are free (VTI-PEV-050, 051).
    pub async fn findtime_create(
        &self,
        req: &findtime::create::v0_1::Payload,
    ) -> Result<findtime::create::v0_1::Response, VtaError> {
        self.findtime_call(
            trust_tasks::TASK_VTA_FINDTIME_CREATE_0_1,
            req,
            FINDTIME_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/findtime/show/0.1` — one request, with the answers its voters setting lets the host
    /// see (VTI-PEV-055).
    pub async fn findtime_show(
        &self,
        req: &findtime::show::v0_1::Payload,
    ) -> Result<findtime::show::v0_1::Response, VtaError> {
        self.findtime_call(
            trust_tasks::TASK_VTA_FINDTIME_SHOW_0_1,
            req,
            FINDTIME_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/findtime/list/0.1` — the requests held in one context.
    pub async fn findtime_list(
        &self,
        req: &findtime::list::v0_1::Payload,
    ) -> Result<findtime::list::v0_1::Response, VtaError> {
        self.findtime_call(
            trust_tasks::TASK_VTA_FINDTIME_LIST_0_1,
            req,
            FINDTIME_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/findtime/close/0.1` — close a request, making a draft event of the time chosen where
    /// one is named (VTI-PEV-056).
    pub async fn findtime_close(
        &self,
        req: &findtime::close::v0_1::Payload,
    ) -> Result<findtime::close::v0_1::Response, VtaError> {
        self.findtime_call(
            trust_tasks::TASK_VTA_FINDTIME_CLOSE_0_1,
            req,
            FINDTIME_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/findtime/delete/0.1` — delete a request and its answers.
    pub async fn findtime_delete(
        &self,
        req: &findtime::delete::v0_1::Payload,
    ) -> Result<findtime::delete::v0_1::Response, VtaError> {
        self.findtime_call(
            trust_tasks::TASK_VTA_FINDTIME_DELETE_0_1,
            req,
            FINDTIME_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/findtime/invited/list/0.1` — the requests held for the principal; sends nothing to
    /// any host (VTI-PEV-063).
    pub async fn findtime_invited_list(
        &self,
        req: &findtime::invited::list::v0_1::Payload,
    ) -> Result<findtime::invited::list::v0_1::Response, VtaError> {
        self.findtime_call(
            trust_tasks::TASK_VTA_FINDTIME_INVITED_LIST_0_1,
            req,
            FINDTIME_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/findtime/invited/show/0.1` — read a held request from its host as the invited
    /// identifier (VTI-PEV-061, 063).
    pub async fn findtime_invited_show(
        &self,
        req: &findtime::invited::show::v0_1::Payload,
    ) -> Result<findtime::invited::show::v0_1::Response, VtaError> {
        self.findtime_call(
            trust_tasks::TASK_VTA_FINDTIME_INVITED_SHOW_0_1,
            req,
            FINDTIME_HOST_TIMEOUT,
        )
        .await
    }

    /// `vta/findtime/invited/answer/0.1` — answer a held request as the invited identifier,
    /// stated as the principal's; the agent answers it no more (VTI-PEV-062, 063).
    pub async fn findtime_invited_answer(
        &self,
        req: &findtime::invited::answer::v0_1::Payload,
    ) -> Result<findtime::invited::answer::v0_1::Response, VtaError> {
        self.findtime_call(
            trust_tasks::TASK_VTA_FINDTIME_INVITED_ANSWER_0_1,
            req,
            FINDTIME_HOST_TIMEOUT,
        )
        .await
    }

    /// `vta/findtime/settings/set/0.1` — let the VTA answer one host's requests from the
    /// calendar, or stop it (VTI-PEV-060).
    pub async fn findtime_settings_set(
        &self,
        req: &findtime::settings::set::v0_1::Payload,
    ) -> Result<findtime::settings::set::v0_1::Response, VtaError> {
        self.findtime_call(
            trust_tasks::TASK_VTA_FINDTIME_SETTINGS_SET_0_1,
            req,
            FINDTIME_HOST_TIMEOUT,
        )
        .await
    }

    /// `vta/findtime/settings/show/0.1` — the hosts the VTA answers for, in one context.
    pub async fn findtime_settings_show(
        &self,
        req: &findtime::settings::show::v0_1::Payload,
    ) -> Result<findtime::settings::show::v0_1::Response, VtaError> {
        self.findtime_call(
            trust_tasks::TASK_VTA_FINDTIME_SETTINGS_SHOW_0_1,
            req,
            FINDTIME_TT_TIMEOUT,
        )
        .await
    }
}
