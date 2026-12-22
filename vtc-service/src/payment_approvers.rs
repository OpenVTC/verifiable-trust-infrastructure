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

use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tracing::{info, warn};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;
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
    /// `payments:*` with `details`.
    CodeWith(&'static str, String, Value),
    /// Held for one of the member's existing payment approvers
    /// (`enrol/finish` rule 7): the step-up request to answer.
    StepUp(Box<crate::acl::bound_step_up::ApproveRequest>),
    /// The framework's `permissionDenied`.
    Denied(String),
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
pub const ENROLLMENT_COOLING_OFF: &str = "payments:enrollmentCoolingOff";

/// How long after the member's last payment approver is removed no new one is
/// enrolled (`enrol/start` rule 4): a DID someone else has taken cannot remove
/// the member's approvers and enrol its own at once.
pub const COOLING_OFF_SECS: u64 = 72 * 3_600;
/// How long an enrolment held for an existing approver stays open
/// (`enrol/finish` rule 7).
pub const HELD_TTL_SECS: u64 = 15 * 60;
/// How long notices are kept (`enrol/finish` rule 9: at least ninety days).
pub const NOTICE_RETENTION_SECS: u64 = 90 * 86_400;
/// How long a removed approver may still read its member's notices.
pub const REMOVED_READ_SECS: u64 = 30 * 86_400;
/// The most notices one answer carries (`notices/0.1`).
pub const NOTICES_PER_PAGE: usize = 100;
/// The most notices kept for one member; the oldest go first.
const NOTICES_KEPT: usize = 500;

/// Who removed a payment approver (`removedBy`).
pub const REMOVED_BY_MEMBER: &str = "member";
pub const REMOVED_BY_KEYS: &str = "keysChanged";

/// An open enrolment.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Enrolment {
    subject: String,
    challenge: String,
    created_at: u64,
    expires_at: u64,
    /// Set once the finish was held for an existing approver (rule 7): the
    /// approver and statement first checked, which a resend must carry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    held: Option<Held>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct Held {
    approver_did: String,
    statement_digest: String,
}

/// Something that changed a member's payment approvers (`PaymentApproverNotice`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Notice {
    notice_id: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    at: SystemTime,
    kind: String,
    approver_did: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    removed_by: Option<String>,
}

impl Notice {
    fn to_wire(&self) -> Value {
        let mut v = json!({
            "noticeId": self.notice_id,
            "at": crate::clock::rfc3339(self.at),
            "kind": self.kind,
            "approverDid": self.approver_did,
        });
        if let Some(l) = &self.label {
            v["label"] = json!(l);
        }
        if let Some(b) = &self.removed_by {
            v["removedBy"] = json!(b);
        }
        v
    }
}

fn enrolment_key(id: &str) -> String {
    format!("payenr:{id}")
}

/// The member as the notice and removal rows name them: a digest, so a key
/// never carries a DID.
fn member_tag(member: &str) -> String {
    hex::encode(Sha256::digest(member.as_bytes()))
}

fn notice_prefix(member: &str) -> String {
    format!("paynote:{}:", member_tag(member))
}

fn notice_seq_key(member: &str) -> String {
    format!("paynoteseq:{}", member_tag(member))
}

fn last_removed_key(member: &str) -> String {
    format!("paylast:{}", member_tag(member))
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

// ─── notices (`enrol/finish` rule 9) ──────────────────────────────────────

/// Keep a notice for the member's approvers. Called under [`approver::lock`],
/// which orders the sequence. Notices past their retention, and the oldest
/// beyond [`NOTICES_KEPT`], go as one is written.
async fn write_notice(
    ks: &KeyspaceHandle,
    member: &str,
    kind: &str,
    approver_did: &str,
    label: Option<String>,
    removed_by: Option<&str>,
    at: SystemTime,
) -> Result<(), AppError> {
    let seq: u64 = ks.get(notice_seq_key(member)).await?.unwrap_or(0) + 1;
    ks.insert(notice_seq_key(member), &seq).await?;
    // The sequence first, so identifiers sort in the order notices were made.
    let notice_id = format!("ntc_{seq:016x}{}", random_hex(8));
    let notice = Notice {
        notice_id: notice_id.clone(),
        at,
        kind: kind.to_string(),
        approver_did: approver_did.to_string(),
        label,
        removed_by: removed_by.map(str::to_string),
    };
    ks.insert(format!("{}{notice_id}", notice_prefix(member)), &notice)
        .await?;
    let held = ks.prefix_iter_raw(notice_prefix(member)).await?;
    let cutoff = crate::clock::sub(at, std::time::Duration::from_secs(NOTICE_RETENTION_SECS));
    let excess = held.len().saturating_sub(NOTICES_KEPT);
    for (i, (key, raw)) in held.into_iter().enumerate() {
        let stale = serde_json::from_slice::<Notice>(&raw)
            .map(|n| n.at < cutoff)
            .unwrap_or(true);
        if i < excess || stale {
            ks.remove(key).await?;
        }
    }
    Ok(())
}

/// When the member's last payment approver was removed, if one was.
async fn last_removed(ks: &KeyspaceHandle, member: &str) -> Result<Option<u64>, AppError> {
    ks.get(last_removed_key(member)).await
}

/// Refused while the member holds no live payment approver and their last
/// was removed less than [`COOLING_OFF_SECS`] ago (`enrol/start` rule 4).
async fn cooling_off(ks: &KeyspaceHandle, member: &str, live: usize) -> Result<(), Refusal> {
    if live > 0 {
        return Ok(());
    }
    let Some(removed) = last_removed(ks, member).await? else {
        return Ok(());
    };
    let until = removed.saturating_add(COOLING_OFF_SECS);
    if now_epoch() >= until {
        return Ok(());
    }
    Err(Refusal::CodeWith(
        ENROLLMENT_COOLING_OFF,
        "your last payment approver was removed less than 72 hours ago; a new one can be \
         enrolled after the time given"
            .into(),
        json!({ "retryAfter": crate::clock::rfc3339(epoch_to_utc(until)) }),
    ))
}

/// Remove one payment approver of `member`, as `by` (the member, or a change
/// of the member's keys): tombstoned, the removal time kept, a notice for the
/// member's approvers, audited. Under [`approver::lock`].
async fn remove_locked(
    state: &AppState,
    member: &str,
    approver_did: &str,
    removed_by: &str,
) -> Result<Option<ApproverRecord>, AppError> {
    let ks = &state.step_up_approvers_ks;
    let Some(before) = approver::tombstone(ks, member, approver_did, removed_by).await? else {
        return Ok(None);
    };
    let at = approver::get(ks, approver_did)
        .await?
        .and_then(|r| r.revoked_at)
        .unwrap_or_else(crate::clock::now);
    ks.insert(
        last_removed_key(member),
        &crate::clock::unix_secs(at).max(0).unsigned_abs(),
    )
    .await?;
    write_notice(
        ks,
        member,
        "removed",
        approver_did,
        before.label.clone(),
        Some(removed_by),
        at,
    )
    .await?;
    Ok(Some(before))
}

/// The member's live payment approvers, after removing every one bound
/// under keys the member's DID document no longer lists (`enrol/finish`
/// rule 8). A document that cannot be read removes nothing: the approvers
/// are then refused at use, since none is distinct from keys unknown.
pub async fn reconcile(state: &AppState, member: &str) -> Result<Vec<ApproverRecord>, AppError> {
    let ks = &state.step_up_approvers_ks;
    let stored = approver::stored_live_payment(ks, member).await?;
    if stored.is_empty() {
        return Ok(stored);
    }
    let digest = match approver::subject_keys_digest(state, member).await {
        Ok(d) => d,
        Err(e) => {
            warn!(%member, error = %e, "member's DID document unreadable; payment approvers kept, not counted");
            return Ok(stored);
        }
    };
    if stored
        .iter()
        .all(|r| r.member_keys.as_deref() == Some(digest.as_str()))
    {
        return Ok(stored);
    }
    let mut removed = Vec::new();
    {
        let _guard = approver::lock().await;
        for r in approver::stored_live_payment(ks, member).await? {
            if r.member_keys.as_deref() != Some(digest.as_str())
                && remove_locked(state, member, &r.approver_did, REMOVED_BY_KEYS)
                    .await?
                    .is_some()
            {
                removed.push(r.approver_did);
            }
        }
    }
    for approver_did in &removed {
        warn!(%member, approver = %approver_did, security_alert = true, "payment approver removed: the member's DID keys changed");
        audit(
            state,
            member,
            vtc_audit::StepUpApproverData {
                approver_did: Some(approver_did.clone()),
                enrolled_via: Some(ENROLLED_VIA.into()),
                reason: Some(REMOVED_BY_KEYS.into()),
                ..stage("revoked", member)
            },
        )
        .await?;
    }
    approver::stored_live_payment(ks, member).await
}

// ─── the tasks ────────────────────────────────────────────────────────────

/// `enrol/start`: `member` is the signer, already established as an active
/// member signing with their own DID.
pub async fn start(state: &AppState, member: &str) -> Result<Value, Refusal> {
    let live = reconcile(state, member).await?;
    if live.len() >= approver::MAX_PER_SUBJECT {
        return Err(too_many());
    }
    cooling_off(&state.step_up_approvers_ks, member, live.len()).await?;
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
                held: None,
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

/// The request being answered: its Type URI and payload, which an existing
/// approver's step-up is bound to (`enrol/finish` rule 7).
pub struct Operation<'a> {
    pub type_uri: &'a str,
    pub payload: &'a Value,
}

/// `enrol/finish`: binds `approver_did` to `member` on its proof of possession
/// — and, while the member holds a live payment approver, on that approver's
/// approval of this request.
#[allow(clippy::too_many_arguments)]
pub async fn finish(
    state: &AppState,
    member: &str,
    enrollment_id: &str,
    approver_did: &str,
    label: Option<String>,
    statement: &Value,
    operation: Operation<'_>,
) -> Result<Value, Refusal> {
    let ks = &state.step_up_approvers_ks;
    let not_found = || {
        Refusal::Code(
            ENROLLMENT_NOT_FOUND,
            "no enrolment of yours is open with this id; start again".into(),
        )
    };
    // Rule 8 before anything is counted: approvers bound under keys the
    // member no longer lists are gone.
    let live = reconcile(state, member).await?;
    let statement_digest = hex::encode(Sha256::digest(
        serde_json::to_vec(statement).map_err(|e| AppError::Internal(e.to_string()))?,
    ));

    // Rules 1 – 3, and the hold when an existing approver must agree.
    let newly_held = {
        let _guard = approver::lock().await;
        let Some(mut e) = ks.get::<Enrolment>(enrolment_key(enrollment_id)).await? else {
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
        // Rule 2. A request held for an approver (rule 7) carries the
        // statement first checked; it is not checked for freshness again.
        let wanted = Held {
            approver_did: approver_did.to_string(),
            statement_digest: statement_digest.clone(),
        };
        match &e.held {
            Some(held) if *held == wanted => {}
            Some(_) => {
                return Err(Refusal::Code(
                    STATEMENT_INVALID,
                    "this enrolment is waiting for another device's statement".into(),
                ));
            }
            None => {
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
                            "the device's enrolment statement is not valid for this enrolment"
                                .into(),
                        ));
                    }
                }
            }
        }
        // Rule 3.
        if let Err(why) = approver::check_distinct(state, member, approver_did).await? {
            warn!(%member, approver = %approver_did, why, "payment approver refused: not distinct");
            return Err(Refusal::Code(
                APPROVER_NOT_DISTINCT,
                "that device key is one you already sign with, or holds standing here; a \
                 payment approver must be a key of its own"
                    .into(),
            ));
        }
        // Rule 7: held, kept open a while longer, for an existing approver.
        if !live.is_empty() && e.held.is_none() {
            e.held = Some(wanted);
            e.expires_at = now_epoch().saturating_add(HELD_TTL_SECS);
            ks.insert(enrolment_key(enrollment_id), &e).await?;
            write_notice(
                ks,
                member,
                "enrollmentHeld",
                approver_did,
                label.clone(),
                None,
                crate::clock::now(),
            )
            .await?;
            true
        } else {
            false
        }
    };
    if !live.is_empty() {
        if newly_held {
            info!(%member, approver = %approver_did, "payment approver enrolment held for an existing approver");
        }
        let shown = label.clone().unwrap_or_else(|| "a new device".into());
        let reason = format!(
            "Add a payment approver: {shown} ({}) — it will approve your community card payments",
            short_did(approver_did)
        );
        use crate::acl::bound_step_up::{self, Gate};
        match bound_step_up::redeem_or_request_by_payment_approver(
            state,
            member,
            operation.type_uri,
            operation.payload,
            &reason,
        )
        .await?
        {
            Gate::Satisfied => {}
            Gate::Required(request) => return Err(Refusal::StepUp(request)),
        }
    }

    // The binding, the cap, the cooling-off and the enrolment's use: one
    // critical section with every other write of approvers (rule 5).
    let member_keys = approver::subject_keys_digest(state, member)
        .await
        .map_err(|_| {
            Refusal::Code(
                APPROVER_NOT_DISTINCT,
                "your DID document could not be read, so the device cannot be checked against \
                 your keys; try again"
                    .into(),
            )
        })?;
    let _guard = approver::lock().await;
    let Some(e) = ks.get::<Enrolment>(enrolment_key(enrollment_id)).await? else {
        return Err(not_found());
    };
    if e.subject != member || now_epoch() >= e.expires_at {
        return Err(not_found());
    }
    let live_now = approver::stored_live_payment(ks, member).await?;
    if live.is_empty() && !live_now.is_empty() {
        // An approver was bound since this finish began: it must agree.
        return Err(Refusal::Code(
            ENROLLMENT_NOT_FOUND,
            "another payment approver was enrolled meanwhile; start again".into(),
        ));
    }
    cooling_off(ks, member, live_now.len()).await?;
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
        member_keys: Some(member_keys),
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
    // Rule 9.
    write_notice(
        ks,
        member,
        "enrolled",
        approver_did,
        record.label.clone(),
        None,
        record.enrolled_at,
    )
    .await?;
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
    info!(%member, approver = %approver_did, approved_by_existing = !live.is_empty(), "payment approver enrolled by its member");
    Ok(json!({ "approver": to_wire(&record) }))
}

/// `did:key:z6Mk…` shortened to its last eight characters, for a device to show.
fn short_did(did: &str) -> String {
    let tail: String = did
        .chars()
        .rev()
        .take(8)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("…{tail}")
}

/// `list`: the member's live payment approvers.
pub async fn list(state: &AppState, member: &str) -> Result<Value, Refusal> {
    let approvers: Vec<Value> = reconcile(state, member)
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
        remove_locked(state, member, approver_did, REMOVED_BY_MEMBER)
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

/// `notices`: what changed the payment approvers of the member `signer` is,
/// or was, bound to — read by the approver itself, signing as its own
/// `did:key` (`payments/community/approvers/notices/0.1`). Anyone else, and an
/// approver removed more than thirty days ago, is the one `permissionDenied`.
pub async fn notices(
    state: &AppState,
    signer: &str,
    after: Option<&str>,
) -> Result<Value, Refusal> {
    let denied = || Refusal::Denied("only a member's payment approver reads its notices".into());
    let ks = &state.step_up_approvers_ks;
    let Some(record) = approver::get(ks, signer).await? else {
        return Err(denied());
    };
    if !record.payments_only {
        return Err(denied());
    }
    if let Some(revoked) = record.revoked_at
        && crate::clock::since(crate::clock::now(), revoked).as_secs() > REMOVED_READ_SECS
    {
        return Err(denied());
    }
    let member = record.subject.clone();
    let prefix = notice_prefix(&member);
    let mut out = Vec::new();
    for (key, raw) in ks.prefix_iter_raw(prefix.clone()).await? {
        let Ok(n) = serde_json::from_slice::<Notice>(&raw) else {
            continue;
        };
        let id = String::from_utf8_lossy(&key[prefix.len()..]).to_string();
        if after.is_some_and(|a| id.as_str() <= a) {
            continue;
        }
        // Rule 2: nothing before its enrolment, nothing after its removal.
        if n.at < record.enrolled_at {
            continue;
        }
        if record.revoked_at.is_some_and(|r| n.at > r) {
            continue;
        }
        out.push(n.to_wire());
        if out.len() == NOTICES_PER_PAGE {
            break;
        }
    }
    Ok(json!({ "member": member, "notices": out }))
}

/// Move the member's last removal `secs` into the past, so a test can pass the
/// cooling-off without waiting it out. Never compiled into a release build.
#[cfg(any(test, feature = "test-support"))]
pub async fn age_last_removal_for_test(
    state: &AppState,
    member: &str,
    secs: u64,
) -> Result<(), AppError> {
    let ks = &state.step_up_approvers_ks;
    if let Some(at) = last_removed(ks, member).await? {
        ks.insert(last_removed_key(member), &at.saturating_sub(secs))
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A payment approver bound under keys the member's DID document no longer
    /// lists is removed at the next read, told to the approvers, and starts the
    /// cooling-off (`enrol/finish` rule 8, `enrol/start` rule 4).
    #[tokio::test]
    async fn a_change_of_the_members_keys_removes_their_payment_approvers() {
        let vtc = crate::test_support::TestVtc::builder().build().await;
        let state = &vtc.state;
        let ks = &state.step_up_approvers_ks;
        // A did:key member: its document is read locally.
        let member = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let digest = approver::subject_keys_digest(state, member).await.unwrap();
        let record = |did: &str, keys: &str| ApproverRecord {
            approver_did: did.into(),
            subject: member.into(),
            label: Some("phone".into()),
            enrolled_at: crate::clock::now(),
            enrolled_via: EnrolledVia::SelfService,
            anchor: format!("memberDid:{member}"),
            last_used_at: None,
            revoked_at: None,
            revoked_by: None,
            payments_only: true,
            member_keys: Some(keys.into()),
        };
        let current = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
        let stale = "did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG";
        {
            let _guard = approver::lock().await;
            approver::write_binding(ks, &record(current, &digest), None, member)
                .await
                .unwrap();
            approver::write_binding(ks, &record(stale, "an-earlier-document"), None, member)
                .await
                .unwrap();
        }

        let live = reconcile(state, member).await.unwrap();
        assert_eq!(
            live.iter()
                .map(|r| r.approver_did.as_str())
                .collect::<Vec<_>>(),
            vec![current]
        );
        let gone = approver::get(ks, stale).await.unwrap().unwrap();
        assert_eq!(gone.revoked_by.as_deref(), Some(REMOVED_BY_KEYS));
        // The remaining approver is told; the removed one sees its own removal.
        let told = notices(state, current, None).await.unwrap();
        let kinds: Vec<_> = told["notices"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| (n["kind"].clone(), n["removedBy"].clone()))
            .collect();
        assert!(
            kinds.contains(&(json!("removed"), json!(REMOVED_BY_KEYS))),
            "{told}"
        );
        assert_eq!(
            notices(state, stale, None).await.unwrap()["member"],
            json!(member)
        );
        // Not yet the last one: no cooling-off while an approver stands.
        assert!(cooling_off(ks, member, live.len()).await.is_ok());
        assert!(last_removed(ks, member).await.unwrap().is_some());
        assert!(matches!(
            cooling_off(ks, member, 0).await,
            Err(Refusal::CodeWith(ENROLLMENT_COOLING_OFF, _, _))
        ));
        age_last_removal_for_test(state, member, COOLING_OFF_SECS)
            .await
            .unwrap();
        assert!(cooling_off(ks, member, 0).await.is_ok());
    }

    #[tokio::test]
    async fn only_a_payment_approver_reads_notices() {
        let vtc = crate::test_support::TestVtc::builder().build().await;
        assert!(matches!(
            notices(&vtc.state, "did:key:z6MkStranger", None).await,
            Err(Refusal::Denied(_))
        ));
    }

    #[test]
    fn notice_ids_sort_in_the_order_they_were_made() {
        let a = format!("ntc_{:016x}{}", 9u64, "f".repeat(16));
        let b = format!("ntc_{:016x}{}", 10u64, "0".repeat(16));
        assert!(a < b);
    }
}
