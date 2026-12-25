//! Replacing a `remoteApprover` UV key with the phone's approval, asked for
//! remotely (`docs/02-vta/wallet-sign-in-uv-keys.md`, "Replacing a UV key").
//!
//! A browser whose UV key is a `remoteApprover` cannot sign the decision that
//! approves its replacement: only the phone can. So instead of a `decision`,
//! the heartbeat carries `ext["org.openvtc.uv-key-change"] = { "remote": true }`
//! beside the new enrolment, and:
//!
//! 1. the VTA raises a task-consent request **bound to the enrolled approver**
//!    whose `challenge` and `payloadDigest` are both
//!    [`super::device::uv_key_change_digest`] of this device and the new
//!    enrolment (not salted: the phone recomputes it from the request's
//!    `requester` and the effect's `after`, so what it signs is bound to the
//!    device and the key it showed), pushes it to the phone with exactly
//!    one effect — `uvKeyChange` at `org.openvtc.uv-key`, `before` the current
//!    enrolment, `after` the new one exactly as sent; the request's `subject`
//!    is the browser's DID, and its self-chosen name appears only labelled as
//!    such in the summary — and refuses the heartbeat `device:uvKeyChangePending` with the
//!    match code;
//! 2. the phone answers with its ordinary `task-consent/decision/0.2`; the
//!    decision handler keeps the **whole signed decision** for
//!    `(device, request)` (a denial marks the request declined);
//! 3. the browser's next `{ remote: true }` heartbeat with the same enrolment
//!    takes that decision (single use), checks it exactly as a decision sent
//!    inline is checked
//!    ([`super::vault::oob_sign_in::verify_uv_key_change_decision`], with this
//!    VTA's DID), spends its `id` so it can never be presented again, and the
//!    change is applied and audited as `device.uv-key.replace`.
//!
//! Requests lapse after [`UV_KEY_CHANGE_WINDOW_SECS`], and a device may have
//! at most [`MAX_LIVE_PER_DEVICE`] in flight, so a compromised browser cannot
//! ring the phone without bound.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vta_sdk::protocols::device_management::UvKeyMaterial;
use vti_common::acl::UvKey;
use vti_common::error::AppError;
use vti_common::store::Batch;
use vti_common::task_consent as consent;

use super::device::{HeartbeatError, audit_refused_change, uv_key_change_digest};
use crate::store::KeyspaceHandle;

/// The approver-set label a remote UV key change request carries — what the
/// decision handler recognises it by. Not a policy set: the request is bound
/// to one approver ([`consent::PendingTaskConsent::bound_approver`]).
pub const UV_KEY_CHANGE_APPROVER_SET: &str = "org.openvtc.uv-key-change";

/// The effect kind the request carries (the phone recognises a key change by
/// it).
pub const UV_KEY_CHANGE_EFFECT: &str = "uvKeyChange";

/// How long the phone has to answer.
pub const UV_KEY_CHANGE_WINDOW_SECS: u64 = 180;

/// How long a raised request's mark outlives it (the sweeper removes it after).
const MARK_KEEP_SECS: u64 = 600;

/// How long after a request lapses unanswered a poll still reads "expired"
/// before the same change may be asked for again.
const EXPIRED_SHOWN_SECS: u64 = 60;

/// How long the phone's decision waits for the browser to collect it. The
/// decision's own `issuedAt` window still applies when it is checked.
pub const DECISION_KEEP_SECS: u64 = 120;

/// At most this many key-change requests in flight per device.
pub const MAX_LIVE_PER_DEVICE: usize = 2;

/// What the phone is shown about the change it is asked to approve.
#[derive(Debug, Clone)]
pub struct KeyChangeAsk {
    /// The browser's display name, as the browser set it (by registration or
    /// heartbeat): requester-controlled, so shown only labelled as its own
    /// claim. The request's `subject` is the device DID.
    pub device_name: String,
    /// The current enrolment (the effect's `before`).
    pub before: Value,
    /// The new enrolment exactly as sent (the effect's `after`).
    pub after: Value,
}

/// What the remote flow needs from the service around the heartbeat.
#[async_trait::async_trait]
pub trait RemoteKeyChange: Send + Sync {
    /// Where requests, marks and decisions are kept.
    fn task_consent_ks(&self) -> &KeyspaceHandle;
    /// Whether `device_did` may (still) name `approver`.
    async fn approver_permitted(&self, device_did: &str, approver: &str) -> Result<bool, AppError>;
    /// Sign the `task-consent/request` for `pending` and push it to its bound
    /// approver. Called once per raised request, never per poll.
    async fn ask(
        &self,
        pending: &consent::PendingTaskConsent,
        ask: &KeyChangeAsk,
    ) -> Result<(), AppError>;
}

/// Whether the change member asks for the remote flow (`{ "remote": true }`,
/// no inline decision).
pub fn wants_remote(change_member: Option<&Value>) -> bool {
    change_member.is_some_and(|v| {
        v.get("remote").and_then(Value::as_bool) == Some(true) && v.get("decision").is_none()
    })
}

fn refusal(code: &'static str, message: impl Into<String>, details: Value) -> HeartbeatError {
    HeartbeatError::UvKeyChange {
        code,
        message: message.into(),
        details,
    }
}

fn now_u64(now: i64) -> u64 {
    u64::try_from(now).unwrap_or(0)
}

/// The internal digest a device's request for one new enrolment is kept
/// under: this device, this approver, this new key. A changed approver never
/// reuses another's request.
fn request_digest(device_did: &str, approver: &str, digest: &str) -> Result<String, AppError> {
    consent::payload_digest(
        heartbeat_type_uri(),
        &json!({ "uvKeyChangeDigest": digest, "device": device_did, "approver": approver }),
    )
}

fn heartbeat_type_uri() -> &'static str {
    <vti_specs::device::heartbeat::v0_3::Payload as trust_tasks_rs::Payload>::TYPE_URI
}

/// `device:uvKeyChangePending` for `p`, with the code the phone shows.
fn pending_refusal(p: &consent::PendingTaskConsent) -> HeartbeatError {
    let match_code = vta_sdk::task_consent::match_code(&p.wire_digest).unwrap_or_default();
    refusal(
        "device:uvKeyChangePending",
        "the change was put to the approving phone; send the same heartbeat again once it \
         has answered",
        json!({
            "code": "device:uvKeyChangePending",
            "matchCode": match_code,
            "expiresAt": p.expires_at,
        }),
    )
}

/// Authorise replacing the `remoteApprover` key `current` with `sent` by the
/// phone's remotely-asked approval. `Ok(())` only when the phone's stored
/// decision verified and was spent; every other outcome is a refusal the
/// browser reads (`pending`, `declined`, `expired`, or invalid).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn authorize_remote(
    port: Option<&dyn RemoteKeyChange>,
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    device_did: &str,
    device_name: &str,
    current: &UvKey,
    sent: &Value,
    vta_did: Option<&str>,
    now: i64,
) -> Result<(), HeartbeatError> {
    let UvKeyMaterial::RemoteApprover { approver } = &current.enrolment.key else {
        let r = refusal(
            "device:uvKeyChangeProofRequired",
            "remote approval replaces only a remoteApprover key; send the current key's decision",
            json!({ "code": "device:uvKeyChangeProofRequired" }),
        );
        audit_refused(audit, device_did, &r).await;
        return Err(r);
    };
    let (Some(port), Some(vta_did)) = (port, vta_did) else {
        return Err(HeartbeatError::App(AppError::Internal(
            "remote UV key change is not available on this VTA".into(),
        )));
    };
    // Re-checked on every approval: an approver the operator stopped
    // designating stops approving, its replacement included.
    if !port.approver_permitted(device_did, approver).await? {
        let r = refusal(
            "device:uvKeyChangeProofInvalid",
            "the enrolled approver is no longer one this device may name; a manager must \
             disable or wipe the device",
            json!({ "code": "device:uvKeyChangeProofInvalid" }),
        );
        audit_refused(audit, device_did, &r).await;
        return Err(r);
    }

    let ks = port.task_consent_ks();
    let now_s = now_u64(now);
    let digest = uv_key_change_digest(device_did, sent)?;
    let internal = request_digest(device_did, approver, &digest)?;

    // The phone approved: its decision is waiting. Taken single-use, then
    // checked as an inline decision is, then its id spent.
    if let Some(stored) = consent::take_bound_decision(ks, device_did, &internal, now_s).await? {
        let outcome = check_stored(
            acl_ks, device_did, approver, current, sent, &stored, vta_did, now,
        )
        .await;
        if let Err(r) = &outcome {
            audit_refused(audit, device_did, r).await;
        }
        return outcome;
    }

    if let Some(mark) = consent::get_bound_mark(ks, device_did, &internal).await? {
        if mark.denied {
            let r = refusal(
                "device:uvKeyChangeDeclined",
                "the approving phone declined this change",
                json!({ "code": "device:uvKeyChangeDeclined" }),
            );
            audit_refused(audit, device_did, &r).await;
            return Err(r);
        }
        if let Some(p) = consent::get_pending(ks, &internal, now_s).await? {
            return Err(pending_refusal(&p));
        }
        // Lapsed unanswered. Say so for a while, then let it be asked again.
        let lapsed_before = now_s.saturating_sub(EXPIRED_SHOWN_SECS);
        if !consent::clear_lapsed_bound_mark(ks, device_did, &internal, lapsed_before).await? {
            return Err(refusal(
                "device:uvKeyChangeExpired",
                "the approving phone did not answer in time",
                json!({ "code": "device:uvKeyChangeExpired", "expiresAt": mark.expires_at }),
            ));
        }
    }

    // Bounded: a browser cannot ring the phone without limit.
    if consent::live_bound_pendings(ks, device_did, UV_KEY_CHANGE_APPROVER_SET, now_s).await?
        >= MAX_LIVE_PER_DEVICE
    {
        return Err(refusal(
            "device:uvKeyChangeTooMany",
            "too many key changes are awaiting the phone; wait for them to be answered or lapse",
            json!({ "code": "device:uvKeyChangeTooMany" }),
        ));
    }

    let expires_at = now_s + UV_KEY_CHANGE_WINDOW_SECS;
    let pending = consent::PendingTaskConsent {
        digest: internal.clone(),
        // Not salted: the phone recomputes the digest from the key it shows
        // and signs exactly that, as `challenge` and `payloadDigest` both.
        wire_digest: digest.clone(),
        correlator: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        type_uri: heartbeat_type_uri().to_string(),
        requester_did: device_did.to_string(),
        approver_set: UV_KEY_CHANGE_APPROVER_SET.to_string(),
        min_approvals: 1,
        exclude_requester: true,
        challenge: digest,
        approvals: Vec::new(),
        state_pin: None,
        guards: Default::default(),
        subject_context: None,
        requester_authorized: true,
        bound_approver: Some(approver.clone()),
        approval_reach: None,
        created_at: now_s,
        expires_at,
    };
    if !consent::store_bound_pending(ks, &pending, expires_at + MARK_KEEP_SECS).await? {
        // A concurrent poll raised it first, and it has since lapsed or been
        // answered.
        return Err(match consent::get_pending(ks, &internal, now_s).await? {
            Some(p) => pending_refusal(&p),
            None => refusal(
                "device:uvKeyChangeBusy",
                "a request for this change is already in flight; try again shortly",
                json!({ "code": "device:uvKeyChangeBusy" }),
            ),
        });
    }
    let before = serde_json::to_value(&current.enrolment)
        .map_err(|e| AppError::Internal(format!("serialize the current UV key: {e}")))?;
    let ask = KeyChangeAsk {
        device_name: device_name.to_string(),
        before,
        after: sent.clone(),
    };
    if let Err(e) = port.ask(&pending, &ask).await {
        // Nobody was asked: withdraw the question so the next poll asks again.
        tracing::warn!(error = %e, device = %device_did, "remote UV key change: could not ask the approver");
        consent::discard_bound_pending(ks, &pending).await?;
        return Err(HeartbeatError::App(e));
    }
    tracing::info!(
        audit = true,
        did = %device_did,
        approver = %approver,
        action = "device.uv-key.replace",
        "UV key change put to the approving phone"
    );
    crate::audit::record_with_detail_best_effort(
        audit,
        "device.uv-key.replace",
        device_did,
        Some(device_did),
        "requested",
        None,
        None,
        Some("remoteApprover"),
    )
    .await;
    Err(pending_refusal(&pending))
}

/// Check a decision the phone left for this request and spend its id.
#[allow(clippy::too_many_arguments)]
async fn check_stored(
    acl_ks: &KeyspaceHandle,
    device_did: &str,
    approver: &str,
    current: &UvKey,
    sent: &Value,
    stored: &consent::BoundDecision,
    vta_did: &str,
    now: i64,
) -> Result<(), HeartbeatError> {
    let invalid = |why: String| {
        refusal(
            "device:uvKeyChangeProofInvalid",
            why,
            json!({ "code": "device:uvKeyChangeProofInvalid" }),
        )
    };
    if stored.approver != approver {
        return Err(invalid(
            "the stored decision is not by the enrolled approver".into(),
        ));
    }
    let expected = super::device::uv_key_change_digest_bytes(device_did, sent)?;
    let at = crate::clock::from_unix_secs(now).unwrap_or_else(crate::clock::now);
    super::vault::oob_sign_in::verify_uv_key_change_decision(
        device_did,
        current,
        &stored.decision,
        &expected,
        Some(vta_did),
        at,
    )
    .await
    .map_err(invalid)?;
    let id = stored
        .decision
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !spend_decision_id(acl_ks, device_did, id, now).await? {
        return Err(invalid("the change decision was already used".into()));
    }
    Ok(())
}

async fn audit_refused(audit: &vta_audit::SharedAuditSink, did: &str, r: &HeartbeatError) {
    if let HeartbeatError::UvKeyChange { code, message, .. } = r {
        audit_refused_change(audit, did, code, message).await;
    }
}

// ── Spent decision ids ─────────────────────────────────────────────────────

/// One spent change decision: its `id`, kept until no decision with that id
/// could still pass the `issuedAt` window.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SpentDecision {
    id: String,
    keep_until: u64,
}

/// At most this many spent ids per device at once. Each one needed a valid
/// approval by the current key, and each lapses within ten minutes.
const MAX_SPENT_PER_DEVICE: usize = 64;

fn spent_key(device_did: &str) -> String {
    // Beside the device's ACL row, outside the `acl:` prefix (as `uv-pin:`).
    format!("uv-key-change-spent:{device_did}")
}

/// Record that the change decision `id` has authorised a change of
/// `device_did`'s UV key. `false` if it already had: a decision approves one
/// change, once, however it reaches the VTA (inline or left by the phone).
///
/// A conditional write against the record as read, so two heartbeats racing
/// with one decision cannot both spend it.
pub(crate) async fn spend_decision_id(
    acl_ks: &KeyspaceHandle,
    device_did: &str,
    id: &str,
    now: i64,
) -> Result<bool, AppError> {
    if id.is_empty() {
        return Ok(false);
    }
    let now_s = now_u64(now);
    // A decision passes only within MAX_SKEW_SECS of its issuedAt, and its
    // issuedAt may be up to MAX_SKEW_SECS ahead of this clock.
    let keep_until =
        now_s + 2 * u64::try_from(super::vault::oob_sign_in::MAX_SKEW_SECS).unwrap_or(300);
    let key = spent_key(device_did);
    for _ in 0..16 {
        let raw = acl_ks.get_raw(key.clone()).await?;
        let mut spent: Vec<SpentDecision> = match &raw {
            Some(b) => serde_json::from_slice(b).unwrap_or_default(),
            None => Vec::new(),
        };
        spent.retain(|s| s.keep_until > now_s);
        if spent.iter().any(|s| s.id == id) {
            return Ok(false);
        }
        if spent.len() >= MAX_SPENT_PER_DEVICE {
            return Err(AppError::Conflict(
                "too many UV key changes in a short time; try again later".into(),
            ));
        }
        spent.push(SpentDecision {
            id: id.to_string(),
            keep_until,
        });
        let mut batch = Batch::new();
        match raw {
            Some(r) => batch.require_unchanged(key.clone(), r),
            None => batch.require_absent(key.clone()),
        };
        batch.insert(key.clone(), &spent)?;
        if acl_ks.apply_batch(batch).await?.is_applied() {
            return Ok(true);
        }
    }
    Err(AppError::Conflict(
        "the UV key change record kept changing; try again".into(),
    ))
}
