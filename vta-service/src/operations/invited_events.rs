//! Answering a person's invitation (`vta/events/invited/*`, VTI-PEV-032 – 036): the invitee's
//! side of events hosted by a person.
//!
//! A host's VTA invites by an `event` notification signed as the host (VTI-PEV-011), and the
//! invitee's VTA holds it like any other notification (VTI-NTF-040). This module reads those
//! held notifications as invitations, and acts on one only when a party with authority in the
//! invited identifier's trust context asks (VTI-PEV-033):
//!
//! - **`list`** reads what the VTA holds and sends nothing, so it never tells a host anything.
//! - **`show`** sends `vta/events/invitee/show`, and **`respond`** sends
//!   `vta/events/invitee/register` or `withdraw`, **as the invited identifier**
//!   ([`super::send_as`], VTI-TRN-023) — never as this VTA's own identity (VTI-PEV-034).
//! - **A retried `respond` resends the same document** (VTI-PEV-034): the signed document is
//!   kept under the request's own `id` before it is sent, so a retry carrying the same request
//!   `id` sends the same bytes again, and a host that already answered it answers the duplicate
//!   as it answers any repeated document.
//! - **The host's reply is kept as a receipt** beside the communities' receipts
//!   ([`super::calendar::deposit_host_receipt`], VTI-PEV-035), and a refusal is reported with
//!   the host's own code, unchanged.
//!
//! Records (`calendar` keyspace, backed up with the calendar and cleared with the context):
//!
//! | Key | Value |
//! |---|---|
//! | `invited:open:<ctx>\0<host>\0<eventId>` | when it was first opened (VTI-PEV-033) |
//! | `invited:out:<ctx>\0<requestId>` | [`Outgoing`]: the signed document a request sent |

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::SystemTime;
use vta_sdk::notifications::{KIND_EVENT, identity};
use vti_common::error::AppError;

use crate::auth::AuthClaims;
use crate::operations::calendar::Receipt;
use crate::operations::notifications::HeldRecord;
use crate::server::AppState;

/// The type an invitee reads the event it was invited to with.
pub const INVITEE_SHOW_TYPE: &str = vta_sdk::trust_tasks::TASK_VTA_EVENTS_INVITEE_SHOW_0_1;
/// The type an invitee registers, or changes its registration, with.
pub const INVITEE_REGISTER_TYPE: &str = vta_sdk::trust_tasks::TASK_VTA_EVENTS_INVITEE_REGISTER_0_1;
/// The type an invitee withdraws with.
pub const INVITEE_WITHDRAW_TYPE: &str = vta_sdk::trust_tasks::TASK_VTA_EVENTS_INVITEE_WITHDRAW_0_1;

/// The framework's refusal document, at any version.
const TRUST_TASK_ERROR_PREFIX: &str = "https://trusttasks.org/spec/trust-task-error/";

fn stamp(t: SystemTime) -> String {
    crate::clock::rfc3339_secs(t)
}

fn open_key(ctx: &str, host: &str, event_id: &str) -> String {
    format!("invited:open:{ctx}\0{}\0{event_id}", identity(host))
}

fn out_key(ctx: &str, request_id: &str) -> String {
    format!("invited:out:{ctx}\0{request_id}")
}

/// The state of an invitation, from its notification (VTI-PEV-012).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvitedState {
    InForce,
    Withdrawn,
    Lapsed,
}

impl InvitedState {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InForce => "inForce",
            Self::Withdrawn => "withdrawn",
            Self::Lapsed => "lapsed",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "inForce" => Self::InForce,
            "withdrawn" => Self::Withdrawn,
            "lapsed" => Self::Lapsed,
            _ => return None,
        })
    }
}

/// One invitation the VTA holds for its principal (`VtaInvitedEvent`).
#[derive(Debug, Clone)]
pub struct Invited {
    pub context_id: String,
    pub host: String,
    pub event_id: String,
    pub invitee: String,
    pub revision: u64,
    pub state: InvitedState,
    pub received_at: SystemTime,
    pub opened: bool,
    /// The status the latest receipt for the event states (VTI-PEV-035).
    pub registration: Option<String>,
}

impl Invited {
    #[must_use]
    pub fn to_wire(&self) -> Value {
        let mut v = json!({
            "contextId": self.context_id,
            "host": self.host,
            "eventId": self.event_id,
            "invitee": self.invitee,
            "revision": self.revision,
            "state": self.state.as_str(),
            "receivedAt": stamp(self.received_at),
            "opened": self.opened,
        });
        if let Some(r) = &self.registration {
            v["registration"] = json!(r);
        }
        v
    }
}

/// Whether `rec` is a person's invitation: an `event` notification that opens with
/// `vta/events/invitee/show` — never a community's, which opens with a community's own task.
fn is_invitation(rec: &HeldRecord) -> bool {
    rec.kind == KIND_EVENT
        && rec
            .notification
            .pointer("/subject/openWith")
            .and_then(Value::as_str)
            == Some(super::hosted_invitations::INVITEE_OPEN_WITH)
}

/// The latest receipt kept in `ctx` from `host` about `event_id`, and the status it states.
fn latest_receipt<'a>(receipts: &'a [Receipt], host: &str, event_id: &str) -> Option<&'a Receipt> {
    receipts
        .iter()
        .filter(|r| {
            identity(&r.community) == identity(host)
                && r.event_id.as_deref() == Some(event_id)
                && r.reply_type.contains("/vta/events/invitee/")
        })
        .max_by_key(|r| r.received_at)
}

fn receipt_status(r: &Receipt) -> Option<String> {
    r.document
        .pointer("/payload/registration/status")
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// Every invitation the VTA holds in `ctx`, one per host and event, most recently received
/// first (VTI-PEV-032).
///
/// # Errors
/// A store failure.
pub async fn invitations(
    state: &AppState,
    ctx: &str,
    now: SystemTime,
) -> Result<Vec<Invited>, AppError> {
    use std::collections::BTreeMap;
    let mut latest: BTreeMap<(String, String), HeldRecord> = BTreeMap::new();
    for (_, raw) in state
        .notifications_ks
        .prefix_iter_raw(format!("held:{ctx}\0"))
        .await?
    {
        let Ok(rec) = serde_json::from_slice::<HeldRecord>(&raw) else {
            continue;
        };
        if rec.context_id != ctx || !is_invitation(&rec) {
            continue;
        }
        let Some(event_id) = rec
            .notification
            .pointer("/subject/id")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            continue;
        };
        let key = (identity(&rec.held_by).to_string(), event_id);
        match latest.get(&key) {
            Some(prev) if prev.revision >= rec.revision => {}
            _ => {
                latest.insert(key, rec);
            }
        }
    }
    let receipts = super::calendar::receipts(&state.calendar_ks, ctx).await?;
    let mut out = Vec::with_capacity(latest.len());
    for ((_, event_id), rec) in latest {
        let state_now = if rec.withdrawn {
            InvitedState::Withdrawn
        } else if rec.is_lapsed(now) {
            InvitedState::Lapsed
        } else {
            InvitedState::InForce
        };
        let opened = state
            .calendar_ks
            .get_raw(open_key(ctx, &rec.held_by, &event_id))
            .await?
            .is_some();
        let registration =
            latest_receipt(&receipts, &rec.held_by, &event_id).and_then(receipt_status);
        out.push(Invited {
            context_id: ctx.to_string(),
            host: rec.held_by.clone(),
            invitee: rec.addressee.clone(),
            event_id,
            revision: rec.revision,
            state: state_now,
            received_at: rec.received_at,
            opened,
            registration,
        });
    }
    out.sort_by(|a, b| {
        b.received_at
            .cmp(&a.received_at)
            .then_with(|| a.event_id.cmp(&b.event_id))
    });
    Ok(out)
}

/// Why an invitation cannot be acted on (VTI-PEV-033).
#[derive(Debug)]
#[non_exhaustive]
pub enum InvitedError {
    /// No invitation from this host for this event is held here, nor a receipt for it.
    NotFound,
    /// The host withdrew it and no receipt for the event is held.
    Withdrawn,
    /// The invited identifier's document and the host's share no transport (VTI-TRN-023).
    NoMatchingProtocol(String),
    /// Sent, and no reply came in the VTA's wait; a retry resends the same document.
    HostUnreachable(String),
    /// The host answered with an error, carried unchanged.
    HostRefused {
        code: String,
        message: String,
    },
    Store(AppError),
}

impl From<AppError> for InvitedError {
    fn from(e: AppError) -> Self {
        Self::Store(e)
    }
}

impl std::fmt::Display for InvitedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str(
                "no invitation from this host for this event is held in this trust context",
            ),
            Self::Withdrawn => f.write_str("the host withdrew this invitation"),
            Self::NoMatchingProtocol(m) => write!(f, "no transport in common with the host: {m}"),
            Self::HostUnreachable(m) => write!(f, "no reply from the host: {m}"),
            Self::HostRefused { code, message } => {
                write!(f, "the host refused: {message} [{code}]")
            }
            Self::Store(e) => write!(f, "{e}"),
        }
    }
}

/// The invitation `show` or `respond` acts on: the identifier it names and whether a receipt
/// stands for it. Refused `NotFound` where neither an invitation nor a receipt is held, and
/// `Withdrawn` where the host withdrew it and no receipt stands.
async fn actionable(
    state: &AppState,
    ctx: &str,
    host: &str,
    event_id: &str,
    now: SystemTime,
) -> Result<String, InvitedError> {
    let held = invitations(state, ctx, now)
        .await?
        .into_iter()
        .find(|i| identity(&i.host) == identity(host) && i.event_id == event_id);
    let receipts = super::calendar::receipts(&state.calendar_ks, ctx).await?;
    let receipt = latest_receipt(&receipts, host, event_id);
    match (held, receipt) {
        (Some(i), _) if i.state == InvitedState::InForce => Ok(i.invitee),
        (Some(i), Some(_)) => Ok(i.invitee),
        (Some(_), None) => Err(InvitedError::Withdrawn),
        (None, Some(r)) => r
            .document
            .get("recipient")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or(InvitedError::NotFound),
        (None, None) => Err(InvitedError::NotFound),
    }
}

/// The authority a document is signed as the invited identifier with: the caller's own, which
/// must reach the identifier's context (VTI-PEV-033) — the signing oracle refuses otherwise.
pub(crate) fn invitee_doc(ty: &str, host: &str, invitee: &str, id: &str, payload: Value) -> Value {
    let mut doc = super::room_host::build_room_task(ty, host, invitee, payload);
    doc["id"] = json!(id);
    doc
}

/// Send `doc` (signed as `invitee`) to `host` as `invitee` and read the host's answer to
/// `ty`: the payload of its `#response`, or the refusal it gave.
pub(crate) async fn exchange(
    state: &AppState,
    auth: &AuthClaims,
    ctx: &str,
    invitee: &str,
    host: &str,
    doc: &Value,
    ty: &str,
) -> Result<Value, InvitedError> {
    let reply = match super::send_as::send_as_and_wait(state, auth, ctx, invitee, host, doc).await {
        Ok(r) => r,
        Err(AppError::NoMatchingProtocol(refusal)) => {
            return Err(InvitedError::NoMatchingProtocol(format!("{refusal:?}")));
        }
        // Anything else — a host that does not resolve or answer, or a reply that is not the
        // host's — is the host out of reach: nothing believable came back.
        Err(e) => return Err(InvitedError::HostUnreachable(e.to_string())),
    };
    // The host was looked up and has answered. An answer not kept for this is asked for
    // again by the request sent again, as one lost on the way is.
    crate::auth::standing::recheck(auth).await?;
    let reply_type = reply
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if reply_type.starts_with(TRUST_TASK_ERROR_PREFIX) {
        let p = reply.get("payload").cloned().unwrap_or(Value::Null);
        let field = |k: &str| p.get(k).and_then(Value::as_str).map(str::to_string);
        return Err(InvitedError::HostRefused {
            code: field("code").unwrap_or_else(|| "unspecified".into()),
            message: field("message")
                .or_else(|| field("reason"))
                .unwrap_or_else(|| "no reason given".into()),
        });
    }
    if reply_type != format!("{ty}#response") {
        return Err(InvitedError::HostUnreachable(format!(
            "the host answered `{reply_type}` where `{ty}#response` was expected"
        )));
    }
    Ok(reply)
}

/// Mark an invitation opened (VTI-PEV-033): the first time a party with authority asked.
async fn mark_opened(
    state: &AppState,
    ctx: &str,
    host: &str,
    event_id: &str,
) -> Result<(), AppError> {
    let key = open_key(ctx, host, event_id);
    if state.calendar_ks.get_raw(key.clone()).await?.is_none() {
        state
            .calendar_ks
            .insert_raw(key, stamp(crate::clock::now()).into_bytes())
            .await?;
    }
    Ok(())
}

/// What the host showed of the event, and the invitee's registration there.
pub struct Shown {
    pub event: Value,
    pub registration: Option<Value>,
}

/// `vta/events/invited/show`: read the event from its host, as the invited identifier
/// (VTI-PEV-033, VTI-PEV-034). Marks the invitation opened.
///
/// # Errors
/// See [`InvitedError`].
pub async fn show(
    state: &AppState,
    auth: &AuthClaims,
    ctx: &str,
    host: &str,
    event_id: &str,
) -> Result<Shown, InvitedError> {
    let now = crate::clock::now();
    let invitee = actionable(state, ctx, host, event_id, now).await?;
    let shown = show_as(state, auth, ctx, host, &invitee, event_id).await?;
    mark_opened(state, ctx, host, event_id).await?;
    Ok(shown)
}

async fn show_as(
    state: &AppState,
    auth: &AuthClaims,
    ctx: &str,
    host: &str,
    invitee: &str,
    event_id: &str,
) -> Result<Shown, InvitedError> {
    let doc = invitee_doc(
        INVITEE_SHOW_TYPE,
        host,
        invitee,
        &format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        json!({ "eventId": event_id }),
    );
    let signed = super::room_act::sign_as(state, auth, invitee, doc).await?;
    let reply = exchange(state, auth, ctx, invitee, host, &signed, INVITEE_SHOW_TYPE).await?;
    let p = reply.get("payload").cloned().unwrap_or(Value::Null);
    let typed: vti_specs::vta::events::invitee::show::v0_1::Response =
        serde_json::from_value(p.clone()).map_err(|e| {
            InvitedError::HostUnreachable(format!("the host's answer does not parse: {e}"))
        })?;
    let _ = typed;
    Ok(Shown {
        event: p.get("event").cloned().unwrap_or(Value::Null),
        registration: p.get("registration").cloned(),
    })
}

/// An answer to an invitation (`vta/events/invited/respond` `answer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Going,
    Maybe,
    Withdraw,
}

impl Answer {
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "going" => Self::Going,
            "maybe" => Self::Maybe,
            "withdraw" => Self::Withdraw,
            _ => return None,
        })
    }
}

/// The signed document a `respond` request sent, kept under the request's `id` so a retry
/// sends the same document again (VTI-PEV-034).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Outgoing {
    pub host: String,
    pub event_id: String,
    pub document: Value,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    /// The host's verified reply, once one came: a retry after it is answered from here and
    /// sends nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<Value>,
    /// The event view the first attempt read, laid under the reply's fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<Value>,
}

/// What `respond` answers: the registration and event as the host's reply states them, and
/// the reply itself as kept.
pub struct Responded {
    pub registration: Value,
    pub event: Value,
    pub receipt: Value,
}

/// `vta/events/invited/respond`: register (`going`, `maybe`) or withdraw, as the invited
/// identifier (VTI-PEV-034), keep the host's reply as a receipt (VTI-PEV-035). `request_id` is
/// the request's own `id`: a retry carrying it sends the same signed document again.
///
/// The host's reply to `register` and `withdraw` states the event as a receipt does (its
/// `EventRef`); the answer states it as the invitee sees it (`VtaEventInviteeView`). So the
/// event is read from the host first, as `show` reads it, and the reply's fields — status,
/// title, time, sequence — are laid over that view.
///
/// # Errors
/// See [`InvitedError`].
#[allow(clippy::too_many_arguments)]
pub async fn respond(
    state: &AppState,
    auth: &AuthClaims,
    ctx: &str,
    host: &str,
    event_id: &str,
    answer: Answer,
    passthrough: &Value,
    request_id: &str,
) -> Result<Responded, InvitedError> {
    let now = crate::clock::now();
    let ty = match answer {
        Answer::Withdraw => INVITEE_WITHDRAW_TYPE,
        Answer::Going | Answer::Maybe => INVITEE_REGISTER_TYPE,
    };
    let key = out_key(ctx, request_id);
    let prior = state.calendar_ks.get::<Outgoing>(key.clone()).await?;
    if let Some(o) = &prior
        && (identity(&o.host) != identity(host)
            || o.event_id != event_id
            || o.document.get("type").and_then(Value::as_str) != Some(ty))
    {
        return Err(InvitedError::Store(AppError::Validation(
            "this request id was used for another answer; send a new request".into(),
        )));
    }
    // A retry of a request the host already answered: answered from what was kept, sending
    // nothing (VTI-PEV-034).
    if let Some(Outgoing {
        reply: Some(reply),
        view,
        ..
    }) = &prior
    {
        return finish(
            state,
            auth,
            ctx,
            reply,
            view.clone().unwrap_or(Value::Null),
            now,
        )
        .await;
    }
    let invitee = match &prior {
        Some(o) => o
            .document
            .get("issuer")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or(InvitedError::NotFound)?,
        None => actionable(state, ctx, host, event_id, now).await?,
    };
    let view = match prior.as_ref().and_then(|o| o.view.clone()) {
        Some(v) => v,
        None => {
            show_as(state, auth, ctx, host, &invitee, event_id)
                .await?
                .event
        }
    };
    mark_opened(state, ctx, host, event_id).await?;
    let signed = match prior {
        // A retry: the same document, so the host sees one request, not two (VTI-PEV-034).
        Some(o) => o.document,
        None => {
            let mut payload = json!({ "eventId": event_id });
            if let Answer::Going | Answer::Maybe = answer {
                payload["status"] = json!(if answer == Answer::Going {
                    "going"
                } else {
                    "maybe"
                });
                for k in [
                    "answers",
                    "guests",
                    "displayName",
                    "codeOfConductAcknowledged",
                ] {
                    if let Some(v) = passthrough.get(k) {
                        payload[k] = v.clone();
                    }
                }
            }
            let id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
            let doc = invitee_doc(ty, host, &invitee, &id, payload);
            let signed = super::room_act::sign_as(state, auth, &invitee, doc).await?;
            // Kept before it is sent: a retry finds it whatever happens next.
            state
                .calendar_ks
                .insert(
                    key.clone(),
                    &Outgoing {
                        host: host.to_string(),
                        event_id: event_id.to_string(),
                        document: signed.clone(),
                        created_at: now,
                        reply: None,
                        view: Some(view.clone()),
                    },
                )
                .await?;
            signed
        }
    };
    let reply = exchange(state, auth, ctx, &invitee, host, &signed, ty).await?;
    let mut kept = state
        .calendar_ks
        .get::<Outgoing>(key.clone())
        .await?
        .ok_or_else(|| AppError::Internal("the outgoing record vanished".into()))?;
    kept.reply = Some(reply.clone());
    state.calendar_ks.insert(key, &kept).await?;
    finish(state, auth, ctx, &reply, view, now).await
}

/// Keep the host's reply as a receipt and state the registration and event from it, laid over
/// the invitee's view of the event.
async fn finish(
    state: &AppState,
    auth: &AuthClaims,
    ctx: &str,
    reply: &Value,
    view: Value,
    now: SystemTime,
) -> Result<Responded, InvitedError> {
    let (receipt, _) = super::calendar::deposit_host_receipt(state, auth, ctx, reply, now)
        .await
        .map_err(|e| match e {
            super::calendar::ReceiptError::Store(e) => InvitedError::Store(e),
            e => InvitedError::HostUnreachable(format!("the host's reply cannot be kept: {e:?}")),
        })?;
    let p = reply.get("payload").cloned().unwrap_or(Value::Null);
    let registration = p.get("registration").cloned().unwrap_or(Value::Null);
    let mut event = view;
    if let (Some(e), Some(r)) = (
        event.as_object_mut(),
        p.get("event").and_then(Value::as_object),
    ) {
        for k in ["status", "title", "when", "sequence"] {
            if let Some(v) = r.get(k) {
                e.insert(k.to_string(), v.clone());
            }
        }
    }
    Ok(Responded {
        registration,
        event,
        receipt: receipt.document,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outgoing_chrono_form_round_trips() {
        crate::clock::assert_chrono_forms_round_trip::<Outgoing>(
            r#"{"host":"did:example:h","eventId":"pev_1","document":{"id":"d"},"createdAt":"{T}"}"#,
        );
    }
}
