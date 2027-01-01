//! Hidden-vetting PCS engine client methods (`vta/pcs/*/0.1`) — the VTA holds its principal's
//! PCS keys and runs every member-side hidden-vetting operation; the caller carries messages
//! between the VTA, the community and the other party, and never holds a key.
//!
//! This is how a client with no PCS implementation (a mobile wallet) takes part in hidden
//! vetting. The applicant's round:
//!
//! 1. [`VtaClient::pcs_applications_create`] — the application's PCS identifier, which goes in
//!    each `vetting/request`'s `ext` under the community's hidden-vetting namespace;
//! 2. [`VtaClient::pcs_verify_attestation`] — each `vetting/attestation` a vetter sends;
//! 3. [`VtaClient::pcs_prove`] — after `vtc/vetting/pcs-challenge`, the proof that goes in the
//!    join submission's `extensions.hiddenVetting`.
//!
//! A vetter's: [`VtaClient::pcs_root_request`] / [`VtaClient::pcs_root_accept`] around
//! `vtc/vetting/vetters/pcs-root`, [`VtaClient::pcs_tokens_request`] /
//! [`VtaClient::pcs_tokens_accept`] (or [`VtaClient::pcs_tokens_abandon`]) around each tick of
//! `vtc/vetting/vetters/pcs-tokens`, and [`VtaClient::pcs_attest`] after a session. When the
//! community refuses a root request with `identifierRebound`, [`VtaClient::pcs_vetter_recover`]
//! restores the key it bound.
//!
//! Every method takes the task's generated payload type and returns its generated response
//! type (`vti_specs::vta::pcs`), so a caller cannot build a request the schema would
//! refuse.

use serde::Serialize;
use serde::de::DeserializeOwned;
use vti_specs::vta::pcs;

use super::VtaClient;
use crate::error::VtaError;
use crate::trust_tasks;

/// Round-trip timeout (seconds). Proving and attesting are pairing-heavy, so they get more.
const PCS_TT_TIMEOUT: u64 = 30;
const PCS_PROOF_TIMEOUT: u64 = 90;

impl VtaClient {
    async fn pcs_call<P: Serialize, R: DeserializeOwned>(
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

    /// `vta/pcs/applications/create/0.1` — start a hidden-vetting application.
    pub async fn pcs_applications_create(
        &self,
        req: &pcs::applications::create::v0_1::Payload,
    ) -> Result<pcs::applications::create::v0_1::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_APPLICATIONS_CREATE_0_1,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/applications/show/0.1`.
    pub async fn pcs_applications_show(
        &self,
        req: &pcs::applications::show::v0_1::Payload,
    ) -> Result<pcs::applications::show::v0_1::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_APPLICATIONS_SHOW_0_1,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/applications/delete/0.1` — destroys the application's key and attestations.
    pub async fn pcs_applications_delete(
        &self,
        req: &pcs::applications::delete::v0_1::Payload,
    ) -> Result<pcs::applications::delete::v0_1::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_APPLICATIONS_DELETE_0_1,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/verify-attestation/0.1` — take in an attestation a vetter sent.
    pub async fn pcs_verify_attestation(
        &self,
        req: &pcs::verify_attestation::v0_1::Payload,
    ) -> Result<pcs::verify_attestation::v0_1::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_VERIFY_ATTESTATION_0_1,
            req,
            PCS_PROOF_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/prove/0.1` — the proof a hidden-vetting join submission carries.
    pub async fn pcs_prove(
        &self,
        req: &pcs::prove::v0_1::Payload,
    ) -> Result<pcs::prove::v0_1::Response, VtaError> {
        self.pcs_call(trust_tasks::TASK_VTA_PCS_PROVE_0_1, req, PCS_PROOF_TIMEOUT)
            .await
    }

    /// `vta/pcs/root-request/0.1` — a vetter's blinded enrolment request.
    pub async fn pcs_root_request(
        &self,
        req: &pcs::root_request::v0_1::Payload,
    ) -> Result<pcs::root_request::v0_1::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_ROOT_REQUEST_0_1,
            req,
            PCS_PROOF_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/root-accept/0.1` — unblind the community's answer into a class credential.
    pub async fn pcs_root_accept(
        &self,
        req: &pcs::root_accept::v0_1::Payload,
    ) -> Result<pcs::root_accept::v0_1::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_ROOT_ACCEPT_0_1,
            req,
            PCS_PROOF_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/tokens/request/0.1` — one draw of the token drip.
    pub async fn pcs_tokens_request(
        &self,
        req: &pcs::tokens::request::v0_1::Payload,
    ) -> Result<pcs::tokens::request::v0_1::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_TOKENS_REQUEST_0_1,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/tokens/accept/0.1` — take the community's answer to a draw into the wallet.
    pub async fn pcs_tokens_accept(
        &self,
        req: &pcs::tokens::accept::v0_1::Payload,
    ) -> Result<pcs::tokens::accept::v0_1::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_TOKENS_ACCEPT_0_1,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/tokens/abandon/0.1` — discard a draw the community refused.
    pub async fn pcs_tokens_abandon(
        &self,
        req: &pcs::tokens::abandon::v0_1::Payload,
    ) -> Result<pcs::tokens::abandon::v0_1::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_TOKENS_ABANDON_0_1,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/attest/0.1` — spend a token and attest for an applicant, after the human check.
    pub async fn pcs_attest(
        &self,
        req: &pcs::attest::v0_1::Payload,
    ) -> Result<pcs::attest::v0_1::Response, VtaError> {
        self.pcs_call(trust_tasks::TASK_VTA_PCS_ATTEST_0_1, req, PCS_PROOF_TIMEOUT)
            .await
    }

    /// `vta/pcs/vetter/show/0.1`.
    pub async fn pcs_vetter_show(
        &self,
        req: &pcs::vetter::show::v0_1::Payload,
    ) -> Result<pcs::vetter::show::v0_1::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_VETTER_SHOW_0_1,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/vetter/recover/0.1` — restore the vetter key the community bound the member to
    /// (`boundId`, from `vtc/vetting/vetters/pcs-binding/show`), when the community refuses a
    /// root request with `pcs-root:identifierRebound`. The VTA searches the keys it can derive for
    /// the context, so this gets the longer timeout.
    pub async fn pcs_vetter_recover(
        &self,
        req: &pcs::vetter::recover::v0_1::Payload,
    ) -> Result<pcs::vetter::recover::v0_1::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_VETTER_RECOVER_0_1,
            req,
            PCS_PROOF_TIMEOUT,
        )
        .await
    }

    /// One `vta/pcs/*` task with the payload and the answer as JSON, carried exactly as given
    /// and as received.
    async fn pcs_call_json(
        &self,
        uri: &str,
        payload: serde_json::Value,
        timeout: u64,
    ) -> Result<serde_json::Value, VtaError> {
        self.dispatch_trust_task(uri, payload, timeout).await
    }

    /// [`Self::pcs_voter_register`], with the payload and the answer as JSON.
    ///
    /// # Why the voter tasks have JSON forms
    ///
    /// The typed voter methods round-trip through generated structs. Until `trust-tasks-rs`
    /// 0.46 those held timestamps as chrono `DateTime`s, which changed bytes: a manifest the
    /// community published with `votingOpensAt: "2027-01-01T00:00:00.000Z"` reached the VTA as
    /// `…T00:00:00Z` — another manifest, whose digest is not the community's. Timestamps now
    /// keep the text they were read from, but a typed round trip is still a re-serialisation,
    /// and a manifest, a signed read, a cast or a ticket request has to be the bytes its digest
    /// or proof covers.
    ///
    /// A caller carrying documents between the community, the VTA and the ballot box should use
    /// the `_json` forms: [`Self::pcs_voter_read_json`], [`Self::pcs_voter_register_json`],
    /// [`Self::pcs_voter_accept_json`], [`Self::pcs_vote_json`],
    /// [`Self::pcs_vote_encrypted_json`] and [`Self::pcs_voter_receipt_json`]. Each is checked
    /// against its pinned schema before it is sent, as the typed forms are.
    pub async fn pcs_voter_register_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.pcs_call_json(
            trust_tasks::TASK_VTA_PCS_VOTER_REGISTER_0_5,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// [`Self::pcs_voter_read`], with the payload and the answer as JSON: the answer's
    /// `document` is the signed read to send to the community unchanged. See
    /// [`Self::pcs_voter_register_json`] for why.
    ///
    /// A `tombstone` read goes as `vta/pcs/voter/read/0.7`, the first version that signs one
    /// (VTI-BRD-009); `list` and `show` still go as 0.6, so a VTA from before 0.7 keeps
    /// answering them.
    pub async fn pcs_voter_read_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        let task = if req["read"] == "tombstone" {
            trust_tasks::TASK_VTA_PCS_VOTER_READ_0_7
        } else {
            #[allow(deprecated)] // superseded by 0.7, which only a newer VTA serves
            trust_tasks::TASK_VTA_PCS_VOTER_READ_0_6
        };
        self.pcs_call_json(task, req, PCS_TT_TIMEOUT).await
    }

    /// [`Self::pcs_voter_accept`], with the payload and the answer as JSON. See
    /// [`Self::pcs_voter_register_json`] for why.
    pub async fn pcs_voter_accept_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.pcs_call_json(
            trust_tasks::TASK_VTA_PCS_VOTER_ACCEPT_0_1,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// [`Self::pcs_vote`], with the payload and the answer as JSON: the answer's
    /// `castDocument` is the bytes to post to the ballot box. See
    /// [`Self::pcs_voter_register_json`] for why.
    pub async fn pcs_vote_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.pcs_call_json(trust_tasks::TASK_VTA_PCS_VOTE_0_4, req, PCS_PROOF_TIMEOUT)
            .await
    }

    /// [`Self::pcs_vote_encrypted`], with the payload and the answer as JSON. See
    /// [`Self::pcs_voter_register_json`] for why.
    pub async fn pcs_vote_encrypted_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.pcs_call_json(
            trust_tasks::TASK_VTA_PCS_VOTE_ENCRYPTED_0_5,
            req,
            PCS_PROOF_TIMEOUT,
        )
        .await
    }

    /// [`Self::pcs_voter_receipt`], with the payload and the answer as JSON: the ballot box's
    /// receipt goes in exactly as it answered. See [`Self::pcs_voter_register_json`] for why.
    pub async fn pcs_voter_receipt_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.pcs_call_json(
            trust_tasks::TASK_VTA_PCS_VOTER_RECEIPT_0_1,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// [`Self::pcs_voter_receipts_list`], with the answer as JSON: each receipt exactly as the
    /// ballot box signed it, to hand back to [`Self::pcs_voter_receipt_json`] unchanged.
    pub async fn pcs_voter_receipts_list_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.pcs_call_json(
            trust_tasks::TASK_VTA_PCS_VOTER_RECEIPTS_LIST_0_1,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/voter/register/0.5` — this election's voter key and the blinded ticket request
    /// to carry to `vtc/elections/tickets/issue/0.3`; under a credential roll, with `member` and
    /// `membershipCredential`, the `ticketDocument` carries the member's presentation of that
    /// credential (VTI-VOT-025). A community that answers it `indeterminate` is sent the same
    /// document again, after any `retryAfter` and with backoff.
    ///
    /// Re-serialises the document; to carry signed documents byte for byte use
    /// [`Self::pcs_voter_register_json`].
    #[allow(deprecated)] // superseded by 0.6, which only a newer VTA serves
    pub async fn pcs_voter_register(
        &self,
        req: &pcs::voter::register::v0_5::Payload,
    ) -> Result<pcs::voter::register::v0_5::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_VOTER_REGISTER_0_5,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/voter/read/0.6` — `vtc/elections/list/0.5` or `vtc/elections/show/0.6`, signed as
    /// the member, to send to the community unchanged; a `show` with `membershipCredential`
    /// carries the member's presentation of it, issued by `memberOf` where that is named
    /// (VTI-VOT-015, VTI-VOT-016).
    ///
    /// Re-serialises the document; to carry signed documents byte for byte use
    /// [`Self::pcs_voter_read_json`].
    #[allow(deprecated)] // superseded by 0.7, which only a newer VTA serves
    pub async fn pcs_voter_read(
        &self,
        req: &pcs::voter::read::v0_6::Payload,
    ) -> Result<pcs::voter::read::v0_6::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_VOTER_READ_0_6,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/voter/accept/0.1` — unblind the community's answer into the ticket.
    ///
    /// Re-serialises the document; to carry signed documents byte for byte use
    /// [`Self::pcs_voter_accept_json`].
    pub async fn pcs_voter_accept(
        &self,
        req: &pcs::voter::accept::v0_1::Payload,
    ) -> Result<pcs::voter::accept::v0_1::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_VOTER_ACCEPT_0_1,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/vote/0.4` — the signed cast document. Send it to the ballot box yourself, from
    /// your own connection, and resend that same document if the answer is lost.
    ///
    /// Re-serialises the document; to carry signed documents byte for byte use
    /// [`Self::pcs_vote_json`].
    #[allow(deprecated)] // superseded by 0.6, which only a newer VTA serves
    pub async fn pcs_vote(
        &self,
        req: &pcs::vote::v0_4::Payload,
    ) -> Result<pcs::vote::v0_4::Response, VtaError> {
        self.pcs_call(trust_tasks::TASK_VTA_PCS_VOTE_0_4, req, PCS_PROOF_TIMEOUT)
            .await
    }

    /// `vta/pcs/voter/receipt/0.1` — keep a receipt, and check its inclusion in a head the
    /// community kept.
    ///
    /// Re-serialises the document; to carry signed documents byte for byte use
    /// [`Self::pcs_voter_receipt_json`].
    #[allow(deprecated)] // superseded by 0.2, which only a newer VTA serves
    pub async fn pcs_voter_receipt(
        &self,
        req: &pcs::voter::receipt::v0_1::Payload,
    ) -> Result<pcs::voter::receipt::v0_1::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_VOTER_RECEIPT_0_1,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/voter/receipts/list/0.1` — the ballot box and every receipt the VTA keeps for an
    /// election, to check each after close: fetch its `voting/board/inclusion` from the ballot
    /// box yourself, from your own connection, and pass it with the head the community kept to
    /// [`Self::pcs_voter_receipt`] (VTI-VOT-053).
    ///
    /// Re-serialises the receipts; to hand them back byte for byte use
    /// [`Self::pcs_voter_receipts_list_json`].
    pub async fn pcs_voter_receipts_list(
        &self,
        req: &pcs::voter::receipts::list::v0_1::Payload,
    ) -> Result<pcs::voter::receipts::list::v0_1::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_VOTER_RECEIPTS_LIST_0_1,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/vote-encrypted/0.5` — the signed `voting/ballot/cast-encrypted` document for a
    /// sealed or tallied-encrypted election, under the election key `voting/trustees/status`
    /// reports. Send it as [`Self::pcs_vote`]'s.
    ///
    /// Re-serialises the document; to carry signed documents byte for byte use
    /// [`Self::pcs_vote_encrypted_json`].
    #[allow(deprecated)] // superseded by 0.6, which only a newer VTA serves
    pub async fn pcs_vote_encrypted(
        &self,
        req: &pcs::vote_encrypted::v0_5::Payload,
    ) -> Result<pcs::vote_encrypted::v0_5::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_VOTE_ENCRYPTED_0_5,
            req,
            PCS_PROOF_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/trustee/enrol/0.4` — the trustee's transport key, and its signed enrolment.
    #[allow(deprecated)] // superseded by 0.5, which only a newer VTA serves
    pub async fn pcs_trustee_enrol(
        &self,
        req: &pcs::trustee::enrol::v0_4::Payload,
    ) -> Result<pcs::trustee::enrol::v0_4::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_TRUSTEE_ENROL_0_4,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/trustee/deal/0.5` — the trustee's dealing, signed.
    #[allow(deprecated)] // superseded by 0.6, which only a newer VTA serves
    pub async fn pcs_trustee_deal(
        &self,
        req: &pcs::trustee::deal::v0_5::Payload,
    ) -> Result<pcs::trustee::deal::v0_5::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_TRUSTEE_DEAL_0_5,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/trustee/keys/0.5` — check the shares dealt and confirm; with the formed election
    /// key, keep the trustee's share of it.
    #[allow(deprecated)] // superseded by 0.6, which only a newer VTA serves
    pub async fn pcs_trustee_keys(
        &self,
        req: &pcs::trustee::keys::v0_5::Payload,
    ) -> Result<pcs::trustee::keys::v0_5::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_TRUSTEE_KEYS_0_5,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/trustee/justify/0.5` — answer a complaint with the share that was dealt.
    #[allow(deprecated)] // superseded by 0.6, which only a newer VTA serves
    pub async fn pcs_trustee_justify(
        &self,
        req: &pcs::trustee::justify::v0_5::Payload,
    ) -> Result<pcs::trustee::justify::v0_5::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_5,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/trustee/decrypt/0.1` — the trustee's partial decryptions, signed.
    #[allow(deprecated)] // superseded by 0.3, which only a newer VTA serves
    pub async fn pcs_trustee_decrypt(
        &self,
        req: &pcs::trustee::decrypt::v0_2::Payload,
    ) -> Result<pcs::trustee::decrypt::v0_2::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_TRUSTEE_DECRYPT_0_2,
            req,
            PCS_PROOF_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/trustee/read/0.4` — `voting/trustees/status` or `voting/election/show`, signed as
    /// the trustee, to send to the ballot box yourself: a private board answers them only to a
    /// trustee.
    #[allow(deprecated)] // superseded by 0.5, which only a newer VTA serves
    pub async fn pcs_trustee_read(
        &self,
        req: &pcs::trustee::read::v0_4::Payload,
    ) -> Result<pcs::trustee::read::v0_4::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_TRUSTEE_READ_0_4,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }
}

/// The versions for an election registered under `voting/election/register/0.5` (VTI-VOT-061, 066,
/// 067), each named by its version: the methods above keep sending what they always sent. Which
/// to use is the election's to say, by its `crowdFloor`; a refusal here is never retried with the
/// earlier version, whose rules are weaker.
///
/// The `_json` forms carry a manifest and signed documents byte for byte
/// ([`VtaClient::pcs_voter_register_json`] says why).
impl VtaClient {
    /// `vta/pcs/voter/read/0.9` — `list`, `show` or `tombstone`, signed as the member. Its `show`
    /// is `vtc/elections/show/0.9`, whose answer carries the `crowdFloor` that marks an election
    /// registered under `voting/election/register/0.5` (VTI-VOT-066) and says of a small group vote
    /// that it is not secret (`disclosure.ballotSecrecy`, VTI-VOT-067). Check the answer as that
    /// specification requires before a ticket is requested on it.
    pub async fn pcs_voter_read_0_9(
        &self,
        req: &pcs::voter::read::v0_9::Payload,
    ) -> Result<pcs::voter::read::v0_9::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_VOTER_READ_0_9,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// [`Self::pcs_voter_read_0_9`], with the payload and the answer as JSON.
    pub async fn pcs_voter_read_0_9_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.pcs_call_json(
            trust_tasks::TASK_VTA_PCS_VOTER_READ_0_9,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/voter/register/0.6` — [`Self::pcs_voter_register`] naming the digest the election was
    /// registered under (`manifestDigest`). A small group vote is refused `smallGroupNotConfirmed`
    /// unless `smallGroupConfirmed` is true: set it only once the member has read the warning and
    /// confirmed it for this election, never by default (VTI-VOT-067).
    #[allow(deprecated)] // superseded by 0.7, which only a newer VTA serves
    pub async fn pcs_voter_register_0_6(
        &self,
        req: &pcs::voter::register::v0_6::Payload,
    ) -> Result<pcs::voter::register::v0_6::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_VOTER_REGISTER_0_6,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// [`Self::pcs_voter_register_0_6`], with the payload and the answer as JSON.
    pub async fn pcs_voter_register_0_6_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.pcs_call_json(
            trust_tasks::TASK_VTA_PCS_VOTER_REGISTER_0_6,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/voter/register/0.7` — [`Self::pcs_voter_register_0_6`] with the whole manifest only:
    /// one with a digest in place of a text is refused (VTI-VOT-014). A VTA that does not serve it
    /// may be asked at 0.6, whose rules are the same, and at no earlier version.
    pub async fn pcs_voter_register_0_7(
        &self,
        req: &pcs::voter::register::v0_7::Payload,
    ) -> Result<pcs::voter::register::v0_7::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_VOTER_REGISTER_0_7,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// [`Self::pcs_voter_register_0_7`], with the payload and the answer as JSON.
    pub async fn pcs_voter_register_0_7_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.pcs_call_json(
            trust_tasks::TASK_VTA_PCS_VOTER_REGISTER_0_7,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/vote/0.6` — [`Self::pcs_vote`] building `voting/ballot/cast/0.2`, whose receipt
    /// carries the board entry (`entry`) [`Self::pcs_voter_receipt_0_2_json`] checks it by.
    #[allow(deprecated)] // superseded by 0.7, which only a newer VTA serves
    pub async fn pcs_vote_0_6(
        &self,
        req: &pcs::vote::v0_6::Payload,
    ) -> Result<pcs::vote::v0_6::Response, VtaError> {
        self.pcs_call(trust_tasks::TASK_VTA_PCS_VOTE_0_6, req, PCS_PROOF_TIMEOUT)
            .await
    }

    /// [`Self::pcs_vote_0_6`], with the payload and the answer as JSON.
    pub async fn pcs_vote_0_6_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.pcs_call_json(trust_tasks::TASK_VTA_PCS_VOTE_0_6, req, PCS_PROOF_TIMEOUT)
            .await
    }

    /// `vta/pcs/vote/0.7` — [`Self::pcs_vote_0_6`] with the whole manifest only, as
    /// [`Self::pcs_voter_register_0_7`]. Show the member each question by its text and each option
    /// by its label from that manifest first; where it has none, say so (VTI-VOT-014).
    pub async fn pcs_vote_0_7(
        &self,
        req: &pcs::vote::v0_7::Payload,
    ) -> Result<pcs::vote::v0_7::Response, VtaError> {
        self.pcs_call(trust_tasks::TASK_VTA_PCS_VOTE_0_7, req, PCS_PROOF_TIMEOUT)
            .await
    }

    /// [`Self::pcs_vote_0_7`], with the payload and the answer as JSON.
    pub async fn pcs_vote_0_7_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.pcs_call_json(trust_tasks::TASK_VTA_PCS_VOTE_0_7, req, PCS_PROOF_TIMEOUT)
            .await
    }

    /// `vta/pcs/vote-encrypted/0.6` — [`Self::pcs_vote_encrypted`] over the voting/_shared/0.5
    /// manifest.
    #[allow(deprecated)] // superseded by 0.7, which only a newer VTA serves
    pub async fn pcs_vote_encrypted_0_6(
        &self,
        req: &pcs::vote_encrypted::v0_6::Payload,
    ) -> Result<pcs::vote_encrypted::v0_6::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_VOTE_ENCRYPTED_0_6,
            req,
            PCS_PROOF_TIMEOUT,
        )
        .await
    }

    /// [`Self::pcs_vote_encrypted_0_6`], with the payload and the answer as JSON.
    pub async fn pcs_vote_encrypted_0_6_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.pcs_call_json(
            trust_tasks::TASK_VTA_PCS_VOTE_ENCRYPTED_0_6,
            req,
            PCS_PROOF_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/voter/receipt/0.2` — [`Self::pcs_voter_receipt`] for a committed cast too: `entry` as the
    /// ballot box answered it and, after close, the `revealedCast` entry and its audit path
    /// (`reveal`, `revealInclusion`). `notIncluded` and `revealMismatch` are to be shown to the
    /// voter plainly and unasked (VTI-VOT-053).
    pub async fn pcs_voter_receipt_0_2(
        &self,
        req: &pcs::voter::receipt::v0_2::Payload,
    ) -> Result<pcs::voter::receipt::v0_2::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_VOTER_RECEIPT_0_2,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// [`Self::pcs_voter_receipt_0_2`], with the payload and the answer as JSON.
    pub async fn pcs_voter_receipt_0_2_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.pcs_call_json(
            trust_tasks::TASK_VTA_PCS_VOTER_RECEIPT_0_2,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/trustee/enrol/0.5` — [`Self::pcs_trustee_enrol`] naming the digest and the crowd
    /// floor the election was registered with, which this trustee then holds it to (VTI-VOT-066).
    pub async fn pcs_trustee_enrol_0_5(
        &self,
        req: &pcs::trustee::enrol::v0_5::Payload,
    ) -> Result<pcs::trustee::enrol::v0_5::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_TRUSTEE_ENROL_0_5,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// [`Self::pcs_trustee_enrol_0_5`], with the payload and the answer as JSON.
    pub async fn pcs_trustee_enrol_0_5_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.pcs_call_json(
            trust_tasks::TASK_VTA_PCS_TRUSTEE_ENROL_0_5,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/trustee/deal/0.6` — [`Self::pcs_trustee_deal`] over the voting/_shared/0.5 manifest.
    pub async fn pcs_trustee_deal_0_6(
        &self,
        req: &pcs::trustee::deal::v0_6::Payload,
    ) -> Result<pcs::trustee::deal::v0_6::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_TRUSTEE_DEAL_0_6,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// [`Self::pcs_trustee_deal_0_6`], with the payload and the answer as JSON.
    pub async fn pcs_trustee_deal_0_6_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.pcs_call_json(
            trust_tasks::TASK_VTA_PCS_TRUSTEE_DEAL_0_6,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/trustee/keys/0.6` — [`Self::pcs_trustee_keys`] over the voting/_shared/0.5 manifest.
    pub async fn pcs_trustee_keys_0_6(
        &self,
        req: &pcs::trustee::keys::v0_6::Payload,
    ) -> Result<pcs::trustee::keys::v0_6::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_TRUSTEE_KEYS_0_6,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// [`Self::pcs_trustee_keys_0_6`], with the payload and the answer as JSON.
    pub async fn pcs_trustee_keys_0_6_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.pcs_call_json(
            trust_tasks::TASK_VTA_PCS_TRUSTEE_KEYS_0_6,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/trustee/justify/0.6` — [`Self::pcs_trustee_justify`] over the voting/_shared/0.5
    /// manifest.
    pub async fn pcs_trustee_justify_0_6(
        &self,
        req: &pcs::trustee::justify::v0_6::Payload,
    ) -> Result<pcs::trustee::justify::v0_6::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_6,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// [`Self::pcs_trustee_justify_0_6`], with the payload and the answer as JSON.
    pub async fn pcs_trustee_justify_0_6_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.pcs_call_json(
            trust_tasks::TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_6,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/trustee/read/0.5` — `voting/trustees/status/0.2` or `voting/election/show/0.5`,
    /// signed as the trustee.
    pub async fn pcs_trustee_read_0_5(
        &self,
        req: &pcs::trustee::read::v0_5::Payload,
    ) -> Result<pcs::trustee::read::v0_5::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_TRUSTEE_READ_0_5,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// [`Self::pcs_trustee_read_0_5`], with the payload and the answer as JSON.
    pub async fn pcs_trustee_read_0_5_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.pcs_call_json(
            trust_tasks::TASK_VTA_PCS_TRUSTEE_READ_0_5,
            req,
            PCS_TT_TIMEOUT,
        )
        .await
    }

    /// `vta/pcs/trustee/decrypt/0.3` — [`Self::pcs_trustee_decrypt`] with the community's signed
    /// count of the tickets it issued (`ticketCount`). `belowCrowdFloor` without one is
    /// retryable; below the floor the election is withheld for good (VTI-VOT-066).
    pub async fn pcs_trustee_decrypt_0_3(
        &self,
        req: &pcs::trustee::decrypt::v0_3::Payload,
    ) -> Result<pcs::trustee::decrypt::v0_3::Response, VtaError> {
        self.pcs_call(
            trust_tasks::TASK_VTA_PCS_TRUSTEE_DECRYPT_0_3,
            req,
            PCS_PROOF_TIMEOUT,
        )
        .await
    }

    /// [`Self::pcs_trustee_decrypt_0_3`], with the payload and the answer as JSON.
    pub async fn pcs_trustee_decrypt_0_3_json(
        &self,
        req: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.pcs_call_json(
            trust_tasks::TASK_VTA_PCS_TRUSTEE_DECRYPT_0_3,
            req,
            PCS_PROOF_TIMEOUT,
        )
        .await
    }
}
