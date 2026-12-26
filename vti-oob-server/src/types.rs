//! The `auth/oob/*` wire types, generated from the specification
//! (trust-tasks-tf #738) and re-exported under the names the handlers use.
//! Behaviour stays hand-written over them; a type URI comes from the
//! generated payload's `TYPE_URI`.
//!
//! Two exchanges are served, for `purpose: login` only:
//!
//! - **The attested exchange**: `claim/0.2`, `prove/0.3` carrying an
//!   `identify/0.1`, and `respond/0.3` carrying a `grant/0.3`. Step 1 and
//!   step 2 are signed for `assertionMethod`, so a service whose identity
//!   separates its keys by role (key assurance level 2 or 3) does not serve
//!   it (VTI-KEY-087; [`crate::OobHost::serves_attested_steps`]). The
//!   unprefixed names below are this exchange's, as they always were.
//! - **The operational exchange**: `claim/0.4`, `prove/0.6` carrying an
//!   `identify/0.2`, and `respond/0.4` carrying a `grant/0.4`
//!   (trust-tasks-tf #1595). Step 1 and step 2 are signed with a key the
//!   service lists under `authentication`, for `authentication`, addressed to
//!   the lock key (`auth/oob` CONVENTIONS 0.2 §5 rule 4), so every service
//!   serves it. The `…V0_4` / `…V0_6` / `…V0_2` names are this exchange's.
//!   Its decision may also arrive as `respond/0.5` carrying a `grant/0.5`
//!   (trust-tasks-tf #1652), signed by the approver for `authentication`
//!   rather than `assertionMethod`: the only grant an approver whose identity
//!   separates its keys by role can sign (VTI-KEY-089), accepted from such an
//!   approver only under an `operational` method (VTI-KEY-234). The `…V0_5`
//!   names are that version's.
//!
//! `request/0.2`, `redeem/0.2` and `cancel/0.1` are the starter's, and serve
//! both. `redeem/0.7` is served beside `redeem/0.2` (trust-tasks-tf #1656):
//! "not yet" is a `trust-task-next-step/0.1`, a declined or cancelled request
//! is a response, and a decline decided after the person approved may say
//! why (`reason`). The `…V0_7` names are that version's. The 0.2/0.3 revisions spell every instant an RFC 3339 `…At`
//! (`claimClosesAt`, `decisionClosesAt`, `sessionEndsAt`) where 0.1 had
//! integer epoch seconds; the record keeps epoch seconds and converts at the
//! wire.
//!
//! Not served: `purpose: deviceEnrol` (request 0.3 and the family versions
//! that define it), which is a VTA's to serve, and `claim/0.3`,
//! `prove/0.4`–`0.5`, which add nothing to a `login` beyond the versions
//! above.

// The attested exchange's versions are superseded (by claim 0.3, prove 0.4, identify 0.2,
// respond 0.4 and grant 0.4). They stay served beside the operational exchange so a
// wallet that predates it still signs in at key assurance level 1.
#![allow(deprecated)]

use vti_specs_core::auth::oob as spec;

pub use spec::cancel::v0_1::{Payload as CancelPayload, Response as CancelResponse};
pub use spec::claim::v0_2::{Payload as ClaimPayload, Response as Step1, Service as ServiceRef};
pub use spec::grant::v0_3::{Payload as GrantPayload, PayloadDecision as GrantDecision};
pub use spec::identify::v0_1::Payload as IdentifyPayload;
pub use spec::prove::v0_3::{Payload as ProvePayload, Requester, Response as Step2};
pub use spec::redeem::v0_2::{Payload as RedeemPayload, Response as RedeemResponse};
pub use spec::redeem::v0_7::{
    Payload as RedeemPayloadV0_7, PendingHint as PendingHintV0_7, Response as RedeemResponseV0_7,
    ResponseReason as RedeemReasonV0_7,
};
pub use spec::request::v0_2::{Payload as RequestPayload, Response as RequestResponse};
pub use spec::respond::v0_3::{Payload as RespondPayload, Response as RespondResponse};

pub use spec::claim::v0_4::{Payload as ClaimPayloadV0_4, Response as Step1V0_4};
pub use spec::grant::v0_4::{
    OobPurpose as GrantPurposeV0_4, Payload as GrantPayloadV0_4,
    PayloadDecision as GrantDecisionV0_4,
};
pub use spec::identify::v0_2::Payload as IdentifyPayloadV0_2;
pub use spec::prove::v0_6::{Payload as ProvePayloadV0_6, Response as Step2V0_6};
pub use spec::respond::v0_4::{Payload as RespondPayloadV0_4, Response as RespondResponseV0_4};

pub use spec::grant::v0_5::{
    OobPurpose as GrantPurposeV0_5, Payload as GrantPayloadV0_5,
    PayloadDecision as GrantDecisionV0_5,
};
pub use spec::respond::v0_5::{Payload as RespondPayloadV0_5, Response as RespondResponseV0_5};

pub const REQUEST_TYPE: &str = <RequestPayload as trust_tasks_rs::Payload>::TYPE_URI;
pub const CLAIM_TYPE: &str = <ClaimPayload as trust_tasks_rs::Payload>::TYPE_URI;
pub const PROVE_TYPE: &str = <ProvePayload as trust_tasks_rs::Payload>::TYPE_URI;
pub const IDENTIFY_TYPE: &str = <IdentifyPayload as trust_tasks_rs::Payload>::TYPE_URI;
pub const RESPOND_TYPE: &str = <RespondPayload as trust_tasks_rs::Payload>::TYPE_URI;
pub const GRANT_TYPE: &str = <GrantPayload as trust_tasks_rs::Payload>::TYPE_URI;
pub const REDEEM_TYPE: &str = <RedeemPayload as trust_tasks_rs::Payload>::TYPE_URI;
pub const CANCEL_TYPE: &str = <CancelPayload as trust_tasks_rs::Payload>::TYPE_URI;

/// `auth/oob/redeem/0.7`: "not yet" as a next step, declined and cancelled as
/// responses, and a decline's `reason` once the person approved.
pub const REDEEM_V0_7_TYPE: &str = <RedeemPayloadV0_7 as trust_tasks_rs::Payload>::TYPE_URI;

/// `auth/oob/claim/0.4`: step 1 signed for `authentication`.
pub const CLAIM_V0_4_TYPE: &str = <ClaimPayloadV0_4 as trust_tasks_rs::Payload>::TYPE_URI;
/// `auth/oob/prove/0.6`: step 2 signed for `authentication`.
pub const PROVE_V0_6_TYPE: &str = <ProvePayloadV0_6 as trust_tasks_rs::Payload>::TYPE_URI;
/// `auth/oob/identify/0.2`, carried in `prove/0.6`.
pub const IDENTIFY_V0_2_TYPE: &str = <IdentifyPayloadV0_2 as trust_tasks_rs::Payload>::TYPE_URI;
/// `auth/oob/respond/0.4`, carrying a `grant/0.4`.
pub const RESPOND_V0_4_TYPE: &str = <RespondPayloadV0_4 as trust_tasks_rs::Payload>::TYPE_URI;
/// `auth/oob/grant/0.4`, offered towards by a `prove/0.6` step 2.
pub const GRANT_V0_4_TYPE: &str = <GrantPayloadV0_4 as trust_tasks_rs::Payload>::TYPE_URI;
/// `auth/oob/respond/0.5`, carrying a `grant/0.5` signed for
/// `authentication` (VTI-KEY-089).
pub const RESPOND_V0_5_TYPE: &str = <RespondPayloadV0_5 as trust_tasks_rs::Payload>::TYPE_URI;
/// `auth/oob/grant/0.5`, the grant a `prove/0.6` step 2 may also be answered
/// with: signed for `authentication`, by the approver's `operational` key at
/// key level 2 or 3 (VTI-KEY-089, VTI-KEY-234).
pub const GRANT_V0_5_TYPE: &str = <GrantPayloadV0_5 as trust_tasks_rs::Payload>::TYPE_URI;

/// How a response the service signs is proved.
///
/// Serialised on the request row ([`crate::OobRequest::step_proof`]) as the
/// proof of the last step the service signed for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum StepProof {
    /// The attested exchange's step 1 and step 2 (`claim/0.2`, `prove/0.3`):
    /// signed with a key the service lists under `assertionMethod`, for
    /// `assertionMethod`. Asked for only when
    /// [`crate::OobHost::serves_attested_steps`] says the service can.
    Attestation,
    /// The operational exchange's step 1 and step 2 (`claim/0.4`,
    /// `prove/0.6`), and every other reply the service signs once it no
    /// longer serves [`StepProof::Attestation`]: signed with a key the
    /// service lists under `authentication`, for `authentication`. The
    /// response is addressed to the lock key already (its `recipient` is the
    /// request's issuer).
    Authentication,
}

impl StepProof {
    /// The `proofPurpose` a proof of this kind names.
    pub fn proof_purpose(self) -> &'static str {
        match self {
            StepProof::Attestation => "assertionMethod",
            StepProof::Authentication => "authentication",
        }
    }
}
