//! Community elections: `vtc/elections/create/0.5`, `list/0.6`, `show/0.7`,
//! `{close,cancel,certify}/0.1`, `vtc/elections/tickets/issue/0.3` and
//! `vtc/elections/ballot-boxes/list/0.1` (VTI-VOT-001 – 100).
//!
//! A presentation — what a `show` of an election put to a member party's members, or a ticket
//! under a credential roll, carries (VTI-VOT-015, VTI-VOT-025) — is bound to the request
//! document's `id` and made by the member's agent, so a request carrying one is built and
//! signed by the member's VTA (`vta/pcs/voter/{read,register}`) and sent with
//! [`VtcClient::send_signed_document`], never by these methods.
//!
//! Signed Trust Tasks sent the way every `acl/*` call goes ([`crate::acl`]): over the client's
//! DIDComm or TSP session when it holds one, otherwise signed with a [`HolderKey`] and posted to
//! `POST {base}/trust-tasks`. A binding creation is parked for another holder of
//! `vtc.elections.manage`: that answer is [`VtcError::Parked`], not a refusal.
//!
//! Requests are validated against the published schema before they are sent, and replies are
//! decoded into the generated `Response` types.

use serde_json::{Value, json};
use trust_tasks_rs::validate::ValidatedPayload;

use crate::{HolderKey, VtcClient, VtcError};

/// The generated wire types, re-exported so a caller names the reply types without depending
/// on `trust-tasks-rs` itself.
pub use vti_specs::vtc::elections::{
    ballot_boxes::list::v0_1 as ballot_boxes_list, cancel::v0_1 as cancel,
    certify::v0_1 as certify, close::v0_1 as close, create::v0_5 as create, list::v0_6 as list,
    show::v0_7 as show, tickets::issue::v0_3 as tickets_issue,
    tombstones::show::v0_1 as tombstone_show,
};

/// The Type URI of each task, read off the generated payloads.
pub mod task {
    use trust_tasks_rs::Payload;

    pub const CREATE: &str = <super::create::Payload as Payload>::TYPE_URI;
    pub const LIST: &str = <super::list::Payload as Payload>::TYPE_URI;
    #[allow(deprecated)] // superseded by 0.8, which a community from before it does not serve
    pub const SHOW: &str = <super::show::Payload as Payload>::TYPE_URI;
    pub const CLOSE: &str = <super::close::Payload as Payload>::TYPE_URI;
    pub const CANCEL: &str = <super::cancel::Payload as Payload>::TYPE_URI;
    pub const CERTIFY: &str = <super::certify::Payload as Payload>::TYPE_URI;
    pub const TICKETS_ISSUE: &str = <super::tickets_issue::Payload as Payload>::TYPE_URI;
    pub const BALLOT_BOXES_LIST: &str = <super::ballot_boxes_list::Payload as Payload>::TYPE_URI;
    pub const TOMBSTONE_SHOW: &str = <super::tombstone_show::Payload as Payload>::TYPE_URI;
}

impl VtcClient {
    /// `vtc/elections/create/0.5` — create an election from `manifest`, sent as given (its
    /// digest is taken over these bytes).
    ///
    /// # Errors
    /// [`VtcError::InvalidPayload`] for a manifest out of schema, caught before anything is sent;
    /// [`VtcError::Parked`] for a binding election waiting on another administrator's consent;
    /// the VTC's refusal otherwise.
    pub async fn elections_create(
        &self,
        manifest: Value,
        key: &HolderKey,
    ) -> Result<create::Response, VtcError> {
        let payload = checked::<create::Payload>(json!({ "manifest": manifest }))?;
        self.acl_task(task::CREATE, payload, key, create::ERROR_CODES)
            .await
    }

    /// `vtc/elections/list/0.6` — the elections the caller may see, optionally only those in
    /// `state`. To a caller holding `vtc.elections.manage`, each names why its ballot box needs
    /// an administrator, while it does (`ballotBoxAttention`).
    ///
    /// # Errors
    /// [`VtcError::InvalidPayload`] for an unknown state; the VTC's refusal otherwise.
    pub async fn elections_list(
        &self,
        state: Option<&str>,
        cursor: Option<&str>,
        limit: Option<u32>,
        key: &HolderKey,
    ) -> Result<list::Response, VtcError> {
        let mut body = json!({});
        if let Some(s) = state {
            body["state"] = json!(s);
        }
        if let Some(c) = cursor {
            body["cursor"] = json!(c);
        }
        if let Some(l) = limit {
            body["limit"] = json!(l);
        }
        let payload = checked::<list::Payload>(body)?;
        self.acl_task(task::LIST, payload, key, &[]).await
    }

    /// `vtc/elections/show/0.7` — one election, with its parameters and disclosure, read without
    /// a presentation. To a caller holding `vtc.elections.manage`, also whether its ballot box is
    /// answering for it (`ballotBox`, VTI-VOT-051).
    ///
    /// # Errors
    /// `electionUnknown` for an election the caller may not see; `indeterminate` (retryable)
    /// when a check the community makes could not be completed; the VTC's refusal otherwise.
    #[allow(deprecated)] // superseded by 0.8, which a community from before it does not serve
    pub async fn elections_show(
        &self,
        election_id: &str,
        key: &HolderKey,
    ) -> Result<show::Response, VtcError> {
        let payload = checked::<show::Payload>(json!({ "electionId": election_id }))?;
        self.acl_task(task::SHOW, payload, key, show::ERROR_CODES)
            .await
    }

    /// [`Self::elections_show`], with the answer as received: the manifest keeps the JSON its
    /// digest is taken over, for [`crate::election_disclosure::holds_together`].
    ///
    /// # Errors
    /// As [`Self::elections_show`].
    #[allow(deprecated)] // superseded by 0.8, which a community from before it does not serve
    pub async fn elections_show_json(
        &self,
        election_id: &str,
        key: &HolderKey,
    ) -> Result<Value, VtcError> {
        let payload = checked::<show::Payload>(json!({ "electionId": election_id }))?;
        self.acl_task(task::SHOW, payload, key, show::ERROR_CODES)
            .await
    }

    /// `vtc/elections/tombstones/show/0.1` — what the community keeps of an election on a deleted
    /// board (VTI-BRD-009): identifier, manifest digest, ballot box and the board heads it kept,
    /// each in the ballot box's signed document, to check a receipt against.
    ///
    /// # Errors
    /// [`VtcError::InvalidPayload`] out of schema; the VTC's refusal otherwise
    /// (`electionUnknown` for no tombstone, or one the caller may not read).
    pub async fn elections_tombstone(
        &self,
        election_id: &str,
        key: &HolderKey,
    ) -> Result<tombstone_show::Response, VtcError> {
        let payload = checked::<tombstone_show::Payload>(json!({ "electionId": election_id }))?;
        self.acl_task(
            task::TOMBSTONE_SHOW,
            payload,
            key,
            tombstone_show::ERROR_CODES,
        )
        .await
    }

    /// `vtc/elections/close/0.1` — close an election early, where its manifest allows it.
    ///
    /// # Errors
    /// The VTC's refusal.
    pub async fn elections_close(
        &self,
        election_id: &str,
        reason: Option<&str>,
        key: &HolderKey,
    ) -> Result<close::Response, VtcError> {
        let mut body = json!({ "electionId": election_id });
        if let Some(r) = reason {
            body["reason"] = json!(r);
        }
        let payload = checked::<close::Payload>(body)?;
        self.acl_task(task::CLOSE, payload, key, close::ERROR_CODES)
            .await
    }

    /// `vtc/elections/cancel/0.1` — cancel an election.
    ///
    /// # Errors
    /// The VTC's refusal.
    pub async fn elections_cancel(
        &self,
        election_id: &str,
        reason: &str,
        key: &HolderKey,
    ) -> Result<cancel::Response, VtcError> {
        let payload =
            checked::<cancel::Payload>(json!({ "electionId": election_id, "reason": reason }))?;
        self.acl_task(task::CANCEL, payload, key, cancel::ERROR_CODES)
            .await
    }

    /// `vtc/elections/certify/0.1` — certify a tallied election's result, with any auditors'
    /// attestations, kept exactly as given.
    ///
    /// # Errors
    /// The VTC's refusal, naming the first fault its verification of the board found.
    pub async fn elections_certify(
        &self,
        election_id: &str,
        attestations: Vec<Value>,
        key: &HolderKey,
    ) -> Result<certify::Response, VtcError> {
        let payload = checked::<certify::Payload>(
            json!({ "electionId": election_id, "auditAttestations": attestations }),
        )?;
        self.acl_task(task::CERTIFY, payload, key, certify::ERROR_CODES)
            .await
    }

    /// `vtc/elections/ballot-boxes/list/0.1` — the voting services this community trusts
    /// (VTI-VOT-082): exactly the list `create` checks a manifest's `ballotBox` against, each
    /// with what members are told about it.
    ///
    /// # Errors
    /// `permissionDenied` without `vtc.elections.manage`; the VTC's refusal otherwise.
    pub async fn elections_ballot_boxes(
        &self,
        key: &HolderKey,
    ) -> Result<ballot_boxes_list::Response, VtcError> {
        let payload = checked::<ballot_boxes_list::Payload>(json!({}))?;
        self.acl_task(task::BALLOT_BOXES_LIST, payload, key, &[])
            .await
    }

    /// `vtc/elections/tickets/issue/0.3` — ask for a ticket: `request` is the blinded request a
    /// member's VTA built (`vta/pcs/voter/register`), carried as it came. Carries no
    /// presentation, so under a credential roll the VTA's `ticketDocument` is sent instead.
    ///
    /// # Errors
    /// The VTC's refusal.
    pub async fn elections_ticket(
        &self,
        election_id: &str,
        manifest_digest: &str,
        request: Value,
        key: &HolderKey,
    ) -> Result<tickets_issue::Response, VtcError> {
        let payload = checked::<tickets_issue::Payload>(json!({
            "electionId": election_id,
            "manifestDigest": manifest_digest,
            "request": request,
        }))?;
        self.acl_task(
            task::TICKETS_ISSUE,
            payload,
            key,
            tickets_issue::ERROR_CODES,
        )
        .await
    }
}

impl VtcClient {
    /// Send a request document someone else signed — a member's VTA, through
    /// `vta/pcs/voter/{read,register}` — to the community unchanged, over its HTTPS Trust Task
    /// door, and return the answer's payload. A persona-signed document never rides this
    /// client's own session: it would arrive attributed to the session's DID.
    ///
    /// # Errors
    /// [`VtcError::Http`] for a refusal, carrying the `trust-task-error` document as its body.
    pub async fn send_signed_document(&self, document: &Value) -> Result<Value, VtcError> {
        let request_id = crate::reply::request_id(document)?;
        let resp = self
            .http
            .post(format!("{}/trust-tasks", self.base_url))
            .header("content-type", "application/json")
            .body(serde_json::to_string(document).map_err(|e| VtcError::Url(e.to_string()))?)
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        let reply = self
            .verify_https_reply(&request_id, status.as_u16(), &text)
            .await?
            .into_verified()?;
        if !reply.is_success() {
            return Err(reply.into_refusal());
        }
        Ok(reply.trust_task()?.payload)
    }
}

/// `payload`, once it validates against `P`'s published schema.
fn checked<P: ValidatedPayload>(payload: Value) -> Result<Value, VtcError> {
    P::validate_value(&payload).map_err(|e| VtcError::InvalidPayload(e.to_string()))?;
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(deprecated)] // show/0.7 is what this client sends
    fn requests_out_of_schema_are_refused_before_sending() {
        assert!(checked::<list::Payload>(json!({ "state": "voting" })).is_ok());
        assert!(checked::<list::Payload>(json!({ "state": "nonsense" })).is_err());
        assert!(checked::<show::Payload>(json!({ "electionId": "agm-2027" })).is_ok());
        assert!(checked::<show::Payload>(json!({ "electionId": "has space" })).is_err());
        assert!(checked::<cancel::Payload>(json!({ "electionId": "agm" })).is_err());
        assert!(checked::<create::Payload>(json!({ "manifest": {} })).is_err());
    }
}
