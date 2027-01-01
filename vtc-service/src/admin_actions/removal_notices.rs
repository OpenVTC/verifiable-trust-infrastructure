//! The action-list items a community room's removal raises and closes (VTI-APV-025,
//! `vtc/rooms/community/remove/0.2` items 6 – 9, `removal/cancel/0.2`,
//! `removal/settings/update/0.1`).
//!
//! A **notice** is an `acknowledge` item naming the task's Type URI and the request's
//! payload exactly as received, for every other holder of `vtc.rooms.manage`: nothing is
//! consented to, and nothing executes. The held **expedite** and **lowering** requests are
//! ordinary `approval` actions, raised by [`super::park`]; this module closes them when
//! the removal they would bring forward is replaced, cancelled or begun.

use super::{
    ACTION_LOCK, ActionRecord, Category, ClosedReason, RequesterStepUp, StatePin, Status, audit,
    load, now_epoch, save,
};
use crate::acl::admin_consent::{Act, Operation};
use crate::server::AppState;
use serde_json::Value;
use vti_common::error::AppError;

/// What a notice says, and to whom.
pub(crate) struct Notice<'a> {
    pub op: Operation<'a>,
    pub requester: &'a str,
    /// The room's identifier, or the settings record's subject.
    pub subject: &'a str,
    pub summary: String,
    /// Who must acknowledge it: every holder told, never the requester.
    pub recipients: Vec<String>,
}

/// Raise `notice`. `Ok(None)` when it has nobody to tell: the requester is the only holder
/// of `vtc.rooms.manage`, and an acknowledge item for nobody would fall back to every
/// administrator, the requester included.
pub(crate) async fn raise(
    state: &AppState,
    notice: Notice<'_>,
) -> Result<Option<String>, AppError> {
    if notice.recipients.is_empty() {
        return Ok(None);
    }
    let now = now_epoch();
    let act = Act::RoomRemovalNotice;
    let rec = ActionRecord {
        id: format!("act-{}", uuid::Uuid::new_v4().simple()),
        kind: act.kind(notice.op.type_uri).to_string(),
        act,
        stake: act.default_stake(),
        type_uri: notice.op.type_uri.to_string(),
        payload: notice.op.payload.clone(),
        digest: vti_common::task_consent::payload_digest(notice.op.type_uri, notice.op.payload)?,
        submitted_doc: Value::Null,
        submitted_signer: String::new(),
        transport: "host".into(),
        requester: notice.requester.to_string(),
        subject: notice.subject.to_string(),
        requester_step_up: RequesterStepUp {
            kind: "none".into(),
            credential_id: String::new(),
            bound_to: String::new(),
            at: now,
        },
        approver_set: act.approver_set().to_string(),
        approvers: Vec::new(),
        threshold: 0,
        approvals: Vec::new(),
        state_pin: StatePin {
            resource: String::new(),
            version: String::new(),
        },
        summary_text: notice.summary,
        status: Status::Open,
        created_at: now,
        expires_at: now,
        executing_since: None,
        closed_at: None,
        closed_reason: None,
        closed_message: None,
        closed_by: None,
        result: None,
        result_secret: false,
        category: Category::Acknowledge,
        cooling_off_until: None,
        execution_id: None,
        acknowledgers: Some(notice.recipients),
        approver_invite: None,
        consent_waived: false,
        queue_key: None,
        landed_now: None,
        ballot_box_wait: None,
    };
    {
        let _guard = ACTION_LOCK.lock().await;
        save(state, &rec).await?;
    }
    audit(state, &rec, &rec.requester.clone(), "raised", Vec::new()).await;
    Ok(Some(rec.id))
}

/// Close the open action `id` as `invalidated` with `message`: a notice revised or no
/// longer needed, or a held request whose removal was replaced, cancelled or begun.
/// `Ok(false)` when it is already closed, or gone.
pub(crate) async fn close(state: &AppState, id: &str, message: &str) -> Result<bool, AppError> {
    let rec = {
        let _guard = ACTION_LOCK.lock().await;
        let Some(mut rec) = load(state, id).await? else {
            return Ok(false);
        };
        if rec.status != Status::Open {
            return Ok(false);
        }
        rec.close(
            Status::Cancelled,
            ClosedReason::Invalidated,
            Some(message.to_string()),
            now_epoch(),
        );
        save(state, &rec).await?;
        rec
    };
    audit(
        state,
        &rec,
        &rec.requester.clone(),
        "invalidated",
        Vec::new(),
    )
    .await;
    Ok(true)
}

/// The DID of the administrator whose approval completed the action `id`, if any.
pub(crate) async fn approver_of(state: &AppState, id: &str) -> Result<Option<String>, AppError> {
    Ok(load(state, id)
        .await?
        .and_then(|r| r.approvals.first().map(|a| a.did.clone())))
}
