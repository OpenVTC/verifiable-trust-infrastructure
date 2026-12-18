//! A member's own **payment approvers** (`payments/community/approvers/*`,
//! feature `payments`): devices a member enrols and removes themselves, which
//! answer only that member's own community-card payment step-ups
//! (`payments/community/pay` rule 5; the family's CONVENTIONS rule 10).
//!
//! ## Why this is not a step-up approver
//!
//! A step-up approver (VTI-APV-016, [`crate::acl::approver`]) rests on an anchor
//! independent of its subject's signing keys, because it guards what the
//! subject's own key could otherwise do alone. A payment approver rests on the
//! member's own DID: what it guards against is the portal's sign-in key, which
//! cannot sign as that DID. So it is kept out of everything a step-up approver
//! counts for — [`crate::acl::approver::live_approvers`] leaves it out, so no
//! administrative step-up, no factor count (`enroll/0.1`'s "a factor you
//! already hold", the dedicated-factor rule for passkeys) and no list of step-up
//! approvers ever sees it — and offered only by
//! [`crate::acl::bound_step_up::payment_factors_of`].
//!
//! ## The ceremony
//!
//! `enrol/start` (signed with the member's own DID, never a delegated key) mints
//! a challenge bound to the member, single use, five minutes. `enrol/finish`
//! carries the approver's `auth/step-up/approver/attest/0.2` statement with
//! `purpose: enrol`, `boundTo` the enrolment id — the proof the device holds its
//! key, checked exactly as an invited approver's is — and binds it under the
//! approver lock, the cap counting payment approvers alone.
//!
//! Storage: `payenr:<enrollmentId>` in `step_up_approvers` beside the bindings,
//! which are [`ApproverRecord`]s with `payments_only`.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::{info, warn};
use vti_common::error::AppError;
use vti_specs::auth::step_up::approver::attest::v0_2 as attest;

use crate::acl::approver::{
    self, ApproverRecord, BindError, EnrolledVia, ExpectedApprover, ExpectedStatement,
    StatementError,
};
use crate::auth::session::now_epoch;
use crate::server::AppState;
use crate::step_up_approver::{
    CEREMONY_TTL_SECS, audit, epoch_to_utc, random_b64, random_hex, stage, vtc_did,
};

/// The audit's `enrolledVia` for a payment approver.
pub const ENROLLED_VIA: &str = "memberPayments";

/// Why a payment-approver task is refused: one of the family's codes, with
/// the words the member reads.
#[derive(Debug)]
pub enum Refusal {
    /// `payments:*`, as the task declares it.
    Code(&'static str, String),
    Internal(AppError),
}

impl From<AppError> for Refusal {
    fn from(e: AppError) -> Self {
        Self::Internal(e)
    }
}

pub const ENROLLMENT_NOT_FOUND: &str = "payments:enrollmentNotFound";
pub const STATEMENT_INVALID: &str = "payments:statementInvalid";
pub const APPROVER_NOT_DISTINCT: &str = "payments:approverNotDistinct";
pub const APPROVER_ALREADY_BOUND: &str = "payments:approverAlreadyBound";
pub const APPROVER_NOT_FOUND: &str = "payments:approverNotFound";
pub const TOO_MANY_APPROVERS: &str = "payments:tooManyApprovers";

/// An open enrolment.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Enrolment {
    subject: String,
    challenge: String,
    created_at: u64,
    expires_at: u64,
}

fn enrolment_key(id: &str) -> String {
    format!("payenr:{id}")
}

fn too_many() -> Refusal {
    Refusal::Code(
        TOO_MANY_APPROVERS,
        format!(
            "you already hold {} payment approvers here; remove one first",
            approver::MAX_PER_SUBJECT
        ),
    )
}

/// The member's view of a payment approver (`PaymentApprover`).
pub fn to_wire(r: &ApproverRecord) -> Value {
    let mut v = json!({ "approverDid": r.approver_did, "enrolledAt": crate::clock::rfc3339(r.enrolled_at) });
    if let Some(label) = &r.label {
        v["label"] = json!(label);
    }
    if let Some(at) = r.last_used_at {
        v["lastUsedAt"] = json!(crate::clock::rfc3339(at));
    }
    v
}

/// `enrol/start`: `member` is the signer, already established as an active
/// member signing with their own DID.
pub async fn start(state: &AppState, member: &str) -> Result<Value, Refusal> {
    let live = approver::stored_live_payment(&state.step_up_approvers_ks, member).await?;
    if live.len() >= approver::MAX_PER_SUBJECT {
        return Err(too_many());
    }
    let id = format!("enr_{}", random_hex(16));
    let challenge = random_b64(32);
    let now = now_epoch();
    let expires_at = now.saturating_add(CEREMONY_TTL_SECS);
    state
        .step_up_approvers_ks
        .insert(
            enrolment_key(&id),
            &Enrolment {
                subject: member.to_string(),
                challenge: challenge.clone(),
                created_at: now,
                expires_at,
            },
        )
        .await?;
    Ok(json!({
        "enrollmentId": id,
        "challenge": challenge,
        "audience": vtc_did(state).await?,
        "expiresAt": crate::clock::rfc3339(epoch_to_utc(expires_at)),
    }))
}

/// `enrol/finish`: binds `approver_did` to `member` on its proof of possession.
pub async fn finish(
    state: &AppState,
    member: &str,
    enrollment_id: &str,
    approver_did: &str,
    label: Option<String>,
    statement: &Value,
) -> Result<Value, Refusal> {
    let ks = &state.step_up_approvers_ks;
    let not_found = || {
        Refusal::Code(
            ENROLLMENT_NOT_FOUND,
            "no enrolment of yours is open with this id; start again".into(),
        )
    };
    // The binding, the cap and the enrolment's use: one critical section with
    // every other write of approvers (rule 5).
    let _guard = approver::lock().await;
    let Some(e) = ks.get::<Enrolment>(enrolment_key(enrollment_id)).await? else {
        return Err(not_found());
    };
    if now_epoch() >= e.expires_at {
        ks.remove(enrolment_key(enrollment_id)).await?;
        return Err(not_found());
    }
    // Rule 1: another signer leaves the enrolment open.
    if e.subject != member {
        return Err(not_found());
    }
    // Rule 2.
    let expected = ExpectedStatement {
        purpose: attest::PayloadPurpose::Enrol,
        subject: member,
        challenge: &e.challenge,
        bound_to: enrollment_id,
        not_before: epoch_to_utc(e.created_at),
        not_after: epoch_to_utc(e.expires_at),
        approver: ExpectedApprover::Enrolling(approver_did),
    };
    match approver::verify_statement(state, statement, &expected).await {
        Ok(_) => {}
        Err(StatementError::Internal(e)) => return Err(e.into()),
        Err(_) => {
            return Err(Refusal::Code(
                STATEMENT_INVALID,
                "the device's enrolment statement is not valid for this enrolment".into(),
            ));
        }
    }
    // Rule 3.
    if let Err(why) = approver::check_distinct(state, member, approver_did).await? {
        warn!(%member, approver = %approver_did, why, "payment approver refused: not distinct");
        return Err(Refusal::Code(
            APPROVER_NOT_DISTINCT,
            "that device key is one you already sign with, or holds standing here; a payment \
             approver must be a key of its own"
                .into(),
        ));
    }
    let record = ApproverRecord {
        approver_did: approver_did.to_string(),
        subject: member.to_string(),
        label,
        enrolled_at: crate::clock::now(),
        // Not read for a payment approver (`payments_only` decides); the anchor
        // and the audit say what it rested on.
        enrolled_via: EnrolledVia::SelfService,
        anchor: format!("memberDid:{member}"),
        last_used_at: None,
        revoked_at: None,
        revoked_by: None,
        payments_only: true,
    };
    // Rules 4 and 5.
    approver::write_binding(ks, &record, None, member)
        .await
        .map_err(|e| match e {
            BindError::AlreadyBound => Refusal::Code(
                APPROVER_ALREADY_BOUND,
                "that device key is bound already, or was bound and removed; use a new one".into(),
            ),
            BindError::TooMany => too_many(),
            BindError::ReplaceNotFound => Refusal::Internal(AppError::Internal(
                "a payment approver replaces nothing".into(),
            )),
            BindError::Internal(e) => Refusal::Internal(e),
        })?;
    ks.remove(enrolment_key(enrollment_id)).await?;
    drop(_guard);
    // Rule 6.
    audit(
        state,
        member,
        vtc_audit::StepUpApproverData {
            approver_did: Some(approver_did.to_string()),
            enrolled_via: Some(ENROLLED_VIA.into()),
            anchor: Some(record.anchor.clone()),
            ..stage("enrolled", member)
        },
    )
    .await?;
    info!(%member, approver = %approver_did, "payment approver enrolled by its member");
    Ok(json!({ "approver": to_wire(&record) }))
}

/// `list`: the member's live payment approvers.
pub async fn list(state: &AppState, member: &str) -> Result<Value, Refusal> {
    let approvers: Vec<Value> = approver::stored_live_payment(&state.step_up_approvers_ks, member)
        .await?
        .iter()
        .map(to_wire)
        .collect();
    Ok(json!({ "approvers": approvers }))
}

/// `revoke`: removes one of the member's payment approvers. A stop: allowed to
/// whoever may read the member's own (the portal's key included).
pub async fn revoke(state: &AppState, member: &str, approver_did: &str) -> Result<Value, Refusal> {
    let ks = &state.step_up_approvers_ks;
    let gone = || {
        Refusal::Code(
            APPROVER_NOT_FOUND,
            "you hold no payment approver with this DID".into(),
        )
    };
    let before = {
        let _guard = approver::lock().await;
        match approver::get(ks, approver_did).await? {
            Some(r) if r.payments_only && r.subject == member && r.is_live() => {}
            _ => return Err(gone()),
        }
        approver::tombstone(ks, member, approver_did, member)
            .await?
            .ok_or_else(gone)?
    };
    audit(
        state,
        member,
        vtc_audit::StepUpApproverData {
            approver_did: Some(approver_did.to_string()),
            enrolled_via: Some(ENROLLED_VIA.into()),
            ..stage("revoked", member)
        },
    )
    .await?;
    info!(%member, approver = %approver_did, "payment approver removed by its member");
    Ok(json!({ "approver": to_wire(&before) }))
}
