//! Finding a time with contacts across communities (`vta/findtime/*`, VTI-PEV-050 – 063): a
//! scheduling poll a person holds.
//!
//! # The host's side (VTI-PEV-050 – 057)
//!
//! A request ([`FindTime`]) is held in the trust context of the persona that holds it, with
//! 2 – 30 candidate times, at most 64 invitees and a voters setting fixed when it is made. Each
//! invitee carries the `findTime` notification that tells them of it ([`Notice`]), written
//! **before** anything is sent; [`settle`] is the only sender — a withdrawal when the request
//! closes — sending each revision not yet sent **as the host** (`operations::send_as`,
//! VTI-TRN-023), signed with the host's `authentication` key (VTI-NTF-006). The calendar
//! sweeper runs [`settle_all`] every minute; every change runs [`settle`] at once.
//!
//! A request past its `closesAt` is closed by [`settle`], and a closed request's answers are
//! deleted [`ANSWER_RETENTION_DAYS`] after it closed, keeping only the count of each answer for
//! each time (VTI-PEV-057). The notification states no period and carries nothing of the request
//! but where to read it (VTI-NTF-078).
//!
//! # The invitee's side (VTI-PEV-060 – 063)
//!
//! The invitee's VTA learns of a request only from a held `findTime` notification. Where the
//! principal chose to let it answer for that host ([`Setting`]), [`settle_invitee`] reads the
//! request with `vta/findtime/invitee/show`, computes each time's answer from the calendar as a
//! community's poll is answered (VTI-CAL-064, [`super::poll_answering::answers_for`]), and sends
//! `invitee/answer` stated as the agent's — signed as the invited identifier. It stops for good
//! ([`Run`]) once the principal answered themselves, the request closed, or the host no longer
//! shows it.
//!
//! # Store layout ([`crate::keyspaces::CALENDAR`])
//!
//! | Key | Value |
//! |---|---|
//! | `ftreq:<ctx>\0<requestId>` | [`FindTime`] (host) |
//! | `ftset:<ctx>\0<host>` | [`Setting`] (invitee) |
//! | `ftrun:<ctx>\0<host>\0<requestId>` | [`Run`] (invitee) |
//! | `ftout:<ctx>\0<key>` | [`super::invited_events::Outgoing`]: a principal's answer kept for a resend |

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::SystemTime;
use vta_sdk::notifications::{FIND_TIME_OPEN_WITH, KIND_FIND_TIME, identity};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::calendar as cal;
use super::invited_events::{InvitedError, Outgoing};
use crate::auth::AuthClaims;
use crate::server::AppState;

/// How long a closed request's answers are kept before only their counts remain (VTI-PEV-057).
pub const ANSWER_RETENTION_DAYS: i64 = 30;

/// The audit actor of a notification sent for a request: this agent, carrying on a request a
/// party with standing made.
const ACTOR: &str = "vta:findtime";

/// The type an invitee reads a request with (VTI-PEV-061).
pub const INVITEE_SHOW_TYPE: &str = vta_sdk::trust_tasks::TASK_VTA_FINDTIME_INVITEE_SHOW_0_1;
/// The type an invitee answers a request with (VTI-PEV-062, 063).
pub const INVITEE_ANSWER_TYPE: &str = vta_sdk::trust_tasks::TASK_VTA_FINDTIME_INVITEE_ANSWER_0_1;

fn stamp(t: SystemTime) -> String {
    crate::clock::rfc3339_secs(t)
}

fn new_request_id() -> String {
    use base64::Engine as _;
    let mut bytes = [0u8; 16];
    rand::fill(&mut bytes);
    format!(
        "ftr_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

fn req_prefix(ctx: &str) -> String {
    format!("ftreq:{ctx}\0")
}
fn req_key(ctx: &str, id: &str) -> String {
    format!("ftreq:{ctx}\0{id}")
}
fn set_prefix(ctx: &str) -> String {
    format!("ftset:{ctx}\0")
}
fn set_key(ctx: &str, host: &str) -> String {
    format!("ftset:{ctx}\0{}", identity(host))
}
fn run_prefix(ctx: &str) -> String {
    format!("ftrun:{ctx}\0")
}
fn run_key(ctx: &str, host: &str, id: &str) -> String {
    format!("ftrun:{ctx}\0{}\0{id}", identity(host))
}
fn out_key(ctx: &str, key: &str) -> String {
    format!("ftout:{ctx}\0{key}")
}

/// The prefixes this module keeps per context, for the context's purge.
#[must_use]
pub fn context_prefixes(ctx: &str) -> [String; 4] {
    [
        req_prefix(ctx),
        set_prefix(ctx),
        run_prefix(ctx),
        format!("ftout:{ctx}\0"),
    ]
}

/// One process-wide lock over the requests' read-modify-write.
pub async fn lock() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    LOCK.lock().await
}

// ─── records ─────────────────────────────────────────────────────────────

/// The `findTime` notification an invitee holds, and how far it has been sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Notice {
    pub notification_id: String,
    pub revision: u64,
    pub withdrawn: bool,
    /// The highest revision the first hop accepted; 0 for none.
    pub sent_revision: u64,
}

impl Notice {
    fn new() -> Self {
        Self {
            notification_id: format!("ntf-{}", uuid::Uuid::new_v4().simple()),
            revision: 1,
            withdrawn: false,
            sent_revision: 0,
        }
    }

    /// Withdraw it (VTI-PEV-051): a new revision, once. `true` when it changed.
    fn withdraw(&mut self) -> bool {
        if self.withdrawn {
            return false;
        }
        self.revision += 1;
        self.withdrawn = true;
        true
    }
}

/// One invitee of a request, their answers and who gave them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Invitee {
    pub invitee: String,
    /// The name they answered with, shown to other invitees under `visible` (VTI-PEV-053).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// `slotId` → `yes` | `ifNeedBe` | `no`.
    #[serde(default)]
    pub answers: BTreeMap<String, String>,
    /// `invitee` or `agent`, once answered (VTI-PEV-054): told to this invitee alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered_by: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "affinidi_time::serde_rfc3339_option"
    )]
    pub answered_at: Option<SystemTime>,
    pub notice: Notice,
}

impl Invitee {
    fn answered(&self) -> bool {
        !self.answers.is_empty()
    }
}

/// The count of each answer for one candidate time.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Count {
    pub yes: u64,
    pub if_need_be: u64,
    pub no: u64,
}

impl Count {
    fn add(&mut self, choice: &str) {
        match choice {
            "yes" => self.yes += 1,
            "ifNeedBe" => self.if_need_be += 1,
            "no" => self.no += 1,
            _ => {}
        }
    }
}

/// One request to find a time, held by the host's VTA (`VtaFindTimeRequest`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindTime {
    pub request_id: String,
    pub context_id: String,
    pub host: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// `VtaFindTimeSlot`s, as given.
    pub slots: Vec<Value>,
    /// `visible`, `hostsOnly` or `hidden`, fixed when made (VTI-PEV-050).
    pub voters: String,
    pub invitees: Vec<Invitee>,
    /// `open` or `closed`.
    pub state: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "affinidi_time::serde_rfc3339_option"
    )]
    pub closes_at: Option<SystemTime>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "affinidi_time::serde_rfc3339_option"
    )]
    pub closed_at: Option<SystemTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen_slot_id: Option<String>,
    /// The draft event made of the chosen time (VTI-PEV-056).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    /// The counts kept once the answers were deleted (VTI-PEV-057).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept: Option<BTreeMap<String, Count>>,
}

impl FindTime {
    #[must_use]
    pub fn open(&self) -> bool {
        self.state == "open"
    }

    fn slot_ids(&self) -> Vec<String> {
        self.slots
            .iter()
            .filter_map(|s| s.get("slotId").and_then(Value::as_str))
            .map(str::to_string)
            .collect()
    }

    /// The invitee named `who`, in whatever form it is given.
    #[must_use]
    pub fn invitee(&self, who: &str) -> Option<&Invitee> {
        let who = identity(who);
        self.invitees.iter().find(|i| identity(&i.invitee) == who)
    }

    fn invitee_mut(&mut self, who: &str) -> Option<&mut Invitee> {
        let who = identity(who);
        self.invitees
            .iter_mut()
            .find(|i| identity(&i.invitee) == who)
    }

    /// The counts of each answer for each time: from the answers, or those kept once the
    /// answers were deleted (VTI-PEV-057).
    fn counts(&self) -> BTreeMap<String, Count> {
        if let Some(k) = &self.kept {
            return k.clone();
        }
        let mut out: BTreeMap<String, Count> = self
            .slot_ids()
            .into_iter()
            .map(|id| (id, Count::default()))
            .collect();
        for i in &self.invitees {
            for (slot, choice) in &i.answers {
                if let Some(c) = out.get_mut(slot) {
                    c.add(choice);
                }
            }
        }
        out
    }

    /// One `VtaFindTimeTally` per time; `answers` built by `each` where it gives any.
    fn tallies(&self, each: impl Fn(&Invitee, &str) -> Option<Value>) -> Vec<Value> {
        let counts = self.counts();
        self.slot_ids()
            .into_iter()
            .map(|slot| {
                let c = counts.get(&slot).cloned().unwrap_or_default();
                let mut t = json!({
                    "slotId": slot,
                    "yes": c.yes,
                    "ifNeedBe": c.if_need_be,
                    "no": c.no,
                });
                if self.kept.is_none() {
                    let answers: Vec<Value> = self
                        .invitees
                        .iter()
                        .filter_map(|i| i.answers.get(&slot).and_then(|ch| each(i, ch)))
                        .collect();
                    if !answers.is_empty() {
                        t["answers"] = json!(answers);
                    }
                }
                t
            })
            .collect()
    }

    /// As the host reads it (`VtaFindTimeRequest`, VTI-PEV-055): every invitee's answers under
    /// `visible` and `hostsOnly`, counts only under `hidden`, and never who gave an answer.
    #[must_use]
    pub fn host_view(&self) -> Value {
        let named = self.voters != "hidden";
        let tallies = self.tallies(|i, choice| {
            named.then(|| {
                let mut a = json!({ "choice": choice, "invitee": i.invitee });
                if let Some(n) = &i.display_name {
                    a["displayName"] = json!(n);
                }
                a
            })
        });
        let mut v = json!({
            "requestId": self.request_id,
            "contextId": self.context_id,
            "host": self.host,
            "title": self.title,
            "slots": self.slots,
            "voters": self.voters,
            "invitees": self.invitees.iter().map(|i| json!({
                "invitee": i.invitee,
                "answered": i.answered(),
            })).collect::<Vec<_>>(),
            "state": self.state,
            "createdAt": stamp(self.created_at),
            "tallies": tallies,
        });
        self.common(&mut v);
        if let Some(t) = self.closed_at {
            v["closedAt"] = json!(stamp(t));
        }
        if let Some(e) = &self.event_id {
            v["eventId"] = json!(e);
        }
        v
    }

    /// As an invitee reads it (`VtaFindTimeInviteeView`, VTI-PEV-053): the counts; the other
    /// invitees' answers only under `visible`, by the name they answered with, never by an
    /// identifier; the reader's own answers and who gave them.
    #[must_use]
    pub fn invitee_view(&self, reader: &str) -> Value {
        let visible = self.voters == "visible";
        let me = identity(reader).to_string();
        let tallies = self.tallies(|i, choice| {
            (visible && identity(&i.invitee) != me).then(|| {
                let mut a = json!({ "choice": choice });
                if let Some(n) = &i.display_name {
                    a["displayName"] = json!(n);
                }
                a
            })
        });
        let mut v = json!({
            "requestId": self.request_id,
            "host": self.host,
            "title": self.title,
            "slots": self.slots,
            "voters": self.voters,
            "state": self.state,
            "tallies": tallies,
        });
        self.common(&mut v);
        if let Some(i) = self.invitee(reader)
            && i.answered()
            && self.kept.is_none()
        {
            v["myAnswers"] = answers_wire(&i.answers);
            if let Some(by) = &i.answered_by {
                v["myAnswersBy"] = json!(by);
            }
        }
        v
    }

    fn common(&self, v: &mut Value) {
        if let Some(d) = &self.description {
            v["description"] = json!(d);
        }
        if let Some(t) = self.closes_at {
            v["closesAt"] = json!(stamp(t));
        }
        if let Some(s) = &self.chosen_slot_id {
            v["chosenSlotId"] = json!(s);
        }
    }
}

/// `slotId → choice` as `VtaFindTimeAnswers`.
#[must_use]
pub fn answers_wire(a: &BTreeMap<String, String>) -> Value {
    json!(
        a.iter()
            .map(|(slot, choice)| json!({ "slotId": slot, "choice": choice }))
            .collect::<Vec<_>>()
    )
}

/// `VtaFindTimeAnswers` as `slotId → choice`; `None` where a time repeats.
#[must_use]
pub fn answers_of(v: &Value) -> Option<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for a in v.as_array()? {
        let slot = a.get("slotId").and_then(Value::as_str)?;
        let choice = a.get("choice").and_then(Value::as_str)?;
        if out.insert(slot.to_string(), choice.to_string()).is_some() {
            return None;
        }
    }
    Some(out)
}

// ─── storage (host) ──────────────────────────────────────────────────────

/// The request `id` held in `ctx`.
///
/// # Errors
/// A store failure.
pub async fn get(ks: &KeyspaceHandle, ctx: &str, id: &str) -> Result<Option<FindTime>, AppError> {
    ks.get(req_key(ctx, id)).await
}

/// Store `r`.
///
/// # Errors
/// A store failure.
pub async fn put(ks: &KeyspaceHandle, r: &FindTime) -> Result<(), AppError> {
    ks.insert(req_key(&r.context_id, &r.request_id), r).await
}

/// Remove `r` and everything it holds.
///
/// # Errors
/// A store failure.
pub async fn remove(ks: &KeyspaceHandle, r: &FindTime) -> Result<(), AppError> {
    ks.remove(req_key(&r.context_id, &r.request_id)).await
}

/// Every request held in `ctx`, newest first.
///
/// # Errors
/// A store failure.
pub async fn in_context(ks: &KeyspaceHandle, ctx: &str) -> Result<Vec<FindTime>, AppError> {
    let mut out: Vec<FindTime> = ks
        .prefix_iter_raw(req_prefix(ctx))
        .await?
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_slice(&v).ok())
        .collect();
    out.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.request_id.cmp(&b.request_id))
    });
    Ok(out)
}

// ─── making one ──────────────────────────────────────────────────────────

/// Why `create` makes nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CreateRefusal {
    /// A time that does not resolve, or a repeated key (`slotsInvalid`).
    Slots(String),
    /// The host invited, or an invitee named twice (`inviteeInvalid`).
    Invitee(String),
}

/// Check `create`'s candidate times and invitees (create/0.1 item 3).
///
/// # Errors
/// The refusal the task declares.
pub fn check_new(slots: &[Value], host: &str, invitees: &[String]) -> Result<(), CreateRefusal> {
    if !(2..=30).contains(&slots.len()) {
        return Err(CreateRefusal::Slots("between 2 and 30 times".into()));
    }
    let mut seen = std::collections::BTreeSet::new();
    for s in slots {
        let id = s.get("slotId").and_then(Value::as_str).unwrap_or_default();
        if !seen.insert(id.to_string()) {
            return Err(CreateRefusal::Slots(format!("time `{id}` is named twice")));
        }
        let when = s.get("when").cloned().unwrap_or(Value::Null);
        if super::hosted_events::check_when(&when, &Value::Null).is_err() {
            return Err(CreateRefusal::Slots(format!(
                "time `{id}` does not resolve to a period"
            )));
        }
    }
    let mut who = std::collections::BTreeSet::new();
    for i in invitees {
        if identity(i) == identity(host) {
            return Err(CreateRefusal::Invitee(
                "the host is not its own invitee".into(),
            ));
        }
        if !who.insert(identity(i).to_string()) {
            return Err(CreateRefusal::Invitee(format!("`{i}` is named twice")));
        }
    }
    Ok(())
}

/// A new request from `create`'s payload, already checked.
#[must_use]
pub fn new_request(payload: &Value, now: SystemTime) -> FindTime {
    let s = |k: &str| payload.get(k).and_then(Value::as_str).map(str::to_string);
    let invitees = payload
        .get("invitees")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(|i| Invitee {
                    invitee: i.to_string(),
                    display_name: None,
                    answers: BTreeMap::new(),
                    answered_by: None,
                    answered_at: None,
                    notice: Notice::new(),
                })
                .collect()
        })
        .unwrap_or_default();
    FindTime {
        request_id: new_request_id(),
        context_id: s("contextId").unwrap_or_default(),
        host: s("host").unwrap_or_default(),
        title: s("title").unwrap_or_default(),
        description: s("description"),
        slots: payload
            .get("slots")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        voters: s("voters").unwrap_or_else(|| "hostsOnly".into()),
        invitees,
        state: "open".into(),
        closes_at: s("closesAt").and_then(|t| crate::clock::parse(&t)),
        created_at: now,
        closed_at: None,
        chosen_slot_id: None,
        event_id: None,
        kept: None,
    }
}

// ─── answering one (host) ────────────────────────────────────────────────

/// Why an invitee's answer is not taken (invitee/answer/0.1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AnswerRefusal {
    /// The request takes no answer (`closed`).
    Closed,
    /// A time not held, or named twice (`slotUnknown`).
    SlotUnknown,
    /// Stated as the agent's after the invitee answered themselves (`inviteeAnswered`).
    InviteeAnswered,
}

/// Take `answers` from `who` (VTI-PEV-054): stated as the agent's, refused once the invitee
/// answered themselves; either way the earlier answers are replaced.
///
/// # Errors
/// The refusal the task declares.
pub fn take_answer(
    r: &mut FindTime,
    who: &str,
    answers: Option<BTreeMap<String, String>>,
    by: &str,
    display_name: Option<String>,
    now: SystemTime,
) -> Result<(), AnswerRefusal> {
    if !r.open() {
        return Err(AnswerRefusal::Closed);
    }
    let held = r.slot_ids();
    let Some(answers) = answers.filter(|a| a.keys().all(|k| held.contains(k))) else {
        return Err(AnswerRefusal::SlotUnknown);
    };
    let Some(i) = r.invitee_mut(who) else {
        return Err(AnswerRefusal::Closed);
    };
    if by == "agent" && i.answered_by.as_deref() == Some("invitee") {
        return Err(AnswerRefusal::InviteeAnswered);
    }
    i.answers = answers;
    i.answered_by = Some(by.to_string());
    i.answered_at = Some(now);
    if display_name.is_some() {
        i.display_name = display_name;
    }
    Ok(())
}

// ─── closing, retention ──────────────────────────────────────────────────

/// Close `r` (VTI-PEV-056): it takes no further answer, and every invitee's notification is
/// withdrawn by the next [`settle`].
pub fn close(r: &mut FindTime, chosen: Option<&str>, now: SystemTime) {
    r.state = "closed".into();
    r.closed_at = Some(now);
    r.chosen_slot_id = chosen.map(str::to_string);
    for i in &mut r.invitees {
        i.notice.withdraw();
    }
}

/// The draft event a chosen time makes (VTI-PEV-056): held by the host, of that time, the
/// request's title and description; nobody invited. It takes registrations openly — only those
/// the host goes on to invite can reach it (VTI-PEV-020) — under a `hidden` roster, the most
/// private setting, which the host may change before publishing.
#[must_use]
pub fn draft_of(r: &FindTime, slot: &Value, now: SystemTime) -> super::hosted_events::HostedEvent {
    let mut payload = json!({
        "contextId": r.context_id,
        "host": r.host,
        "kind": "meeting",
        "title": r.title,
        "when": slot.get("when").cloned().unwrap_or(Value::Null),
        "registration": { "mode": "open" },
        "roster": "hidden",
    });
    if let Some(d) = &r.description {
        payload["description"] = json!(d);
    }
    super::hosted_events::draft_from(&payload, now)
}

/// Delete a closed request's answers [`ANSWER_RETENTION_DAYS`] after it closed, keeping only the
/// count of each answer for each time (VTI-PEV-057). `true` when it changed.
pub fn retain(r: &mut FindTime, now: SystemTime) -> bool {
    let Some(closed) = r.closed_at else {
        return false;
    };
    if r.kept.is_some() || now < crate::clock::add_secs(closed, ANSWER_RETENTION_DAYS * 86_400) {
        return false;
    }
    r.kept = Some(r.counts());
    for i in &mut r.invitees {
        i.answers.clear();
        i.display_name = None;
        i.answered_by = None;
    }
    true
}

// ─── the notification ────────────────────────────────────────────────────

/// The `notifications/notify` payload for `i` (VTI-NTF-078): the host as the thing's holder,
/// the request's identifier, the task that opens it and the invitee as the audience — no period,
/// and nothing else of the request.
#[must_use]
pub fn notify_payload(r: &FindTime, i: &Invitee) -> Value {
    json!({ "notification": {
        "notificationId": i.notice.notification_id,
        "revision": i.notice.revision,
        "kind": KIND_FIND_TIME,
        "subject": {
            "heldBy": r.host,
            "id": r.request_id,
            "openWith": FIND_TIME_OPEN_WITH,
        },
        "audience": i.invitee,
        "status": if i.notice.withdrawn { "withdrawn" } else { "available" },
        "relayable": false,
    }})
}

async fn send_revision(state: &AppState, r: &FindTime, i: &Invitee) -> Result<(), AppError> {
    let doc = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": vta_sdk::trust_tasks::TASK_NOTIFICATIONS_NOTIFY_0_1,
        "issuer": r.host,
        "recipient": i.invitee,
        "issuedAt": stamp(crate::clock::now()),
        "payload": notify_payload(r, i),
    });
    // VTI-NTF-006 / VTI-NTF-021: signed as the host. The authority is an administrator of
    // exactly the request's context, carrying on a request a party with standing there made.
    let auth = crate::operations::internal_authority::claims_in(ACTOR, &r.context_id);
    let doc = super::room_act::sign_as(state, &auth, &r.host, doc).await?;
    super::send_as::send_as(state, &auth, &r.context_id, &r.host, &i.invitee, &doc).await?;
    Ok(())
}

/// Bring request `id` in step — closed at `closesAt`, its answers deleted at the end of their
/// retention — and send every notification revision not yet sent (VTI-PEV-051, 057). A failed
/// send is left for the next pass. Returns how many revisions were sent.
///
/// # Errors
/// A store failure.
pub async fn settle(state: &AppState, ctx: &str, id: &str) -> Result<usize, AppError> {
    let now = crate::clock::now();
    let _g = lock().await;
    let Some(mut r) = get(&state.calendar_ks, ctx, id).await? else {
        return Ok(0);
    };
    let mut changed = false;
    if r.open() && r.closes_at.is_some_and(|t| t <= now) {
        let at = r.closes_at.unwrap_or(now);
        close(&mut r, None, at);
        changed = true;
    }
    changed |= retain(&mut r, now);
    if changed {
        put(&state.calendar_ks, &r).await?;
    }
    let mut sent = 0;
    for idx in 0..r.invitees.len() {
        let i = r.invitees[idx].clone();
        if i.notice.sent_revision >= i.notice.revision {
            continue;
        }
        // A withdrawal is owed only for a notification that was ever sent.
        if i.notice.withdrawn && i.notice.sent_revision == 0 {
            r.invitees[idx].notice.sent_revision = i.notice.revision;
            put(&state.calendar_ks, &r).await?;
            continue;
        }
        match send_revision(state, &r, &i).await {
            Ok(()) => {
                r.invitees[idx].notice.sent_revision = i.notice.revision;
                put(&state.calendar_ks, &r).await?;
                sent += 1;
            }
            Err(e) => {
                tracing::warn!(request = %r.request_id, error = %e,
                    "a request's notification was not sent; the next pass tries again");
            }
        }
    }
    Ok(sent)
}

/// [`settle`] every request of every context, and answer every held request the principal let
/// the VTA answer — the sweeper's pass.
///
/// # Errors
/// A store failure listing contexts.
pub async fn settle_all(state: &AppState) -> Result<usize, AppError> {
    let mut sent = 0;
    for ctx in vta_support::contexts::list_contexts(&state.contexts_ks).await? {
        for r in in_context(&state.calendar_ks, &ctx.id).await? {
            match settle(state, &ctx.id, &r.request_id).await {
                Ok(n) => sent += n,
                Err(e) => tracing::warn!(request = %r.request_id, error = %e,
                    "a request could not be settled; the next pass tries again"),
            }
        }
    }
    Ok(sent)
}

// ─── the invitee's side ──────────────────────────────────────────────────

/// The principal's choice to let the VTA answer one host's requests (`VtaFindTimeSetting`,
/// VTI-PEV-060).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Setting {
    pub context_id: String,
    pub host: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also_count: Vec<String>,
    pub updated_by: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub updated_at: SystemTime,
}

impl Setting {
    #[must_use]
    pub fn to_wire(&self) -> Value {
        let mut v = json!({
            "contextId": self.context_id,
            "host": self.host,
            "enabled": self.enabled,
            "updatedAt": stamp(self.updated_at),
        });
        if !self.also_count.is_empty() {
            v["alsoCount"] = json!(self.also_count);
        }
        v
    }
}

/// Every choice recorded in `ctx`.
///
/// # Errors
/// A store failure.
pub async fn settings(ks: &KeyspaceHandle, ctx: &str) -> Result<Vec<Setting>, AppError> {
    Ok(ks
        .prefix_iter_raw(set_prefix(ctx))
        .await?
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_slice(&v).ok())
        .collect())
}

/// Record `s` (VTI-PEV-060).
///
/// # Errors
/// A store failure.
pub async fn set_setting(ks: &KeyspaceHandle, s: &Setting) -> Result<(), AppError> {
    ks.insert(set_key(&s.context_id, &s.host), s).await
}

/// Where the VTA stands with one held request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Run {
    pub context_id: String,
    pub host: String,
    pub request_id: String,
    /// `invitee` once the principal answered (the agent stops, VTI-PEV-062); `agent` while
    /// only the agent did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered_by: Option<String>,
    /// Why the VTA no longer answers it: `inviteeAnswered`, `closed` or `notFound`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<String>,
    /// The answers last taken.
    #[serde(default)]
    pub sent: BTreeMap<String, String>,
}

async fn run(ks: &KeyspaceHandle, ctx: &str, host: &str, id: &str) -> Result<Run, AppError> {
    Ok(ks.get(run_key(ctx, host, id)).await?.unwrap_or(Run {
        context_id: ctx.to_string(),
        host: host.to_string(),
        request_id: id.to_string(),
        answered_by: None,
        stopped: None,
        sent: BTreeMap::new(),
    }))
}

async fn put_run(ks: &KeyspaceHandle, r: &Run) -> Result<(), AppError> {
    ks.insert(run_key(&r.context_id, &r.host, &r.request_id), r)
        .await
}

/// One request the VTA holds a `findTime` notification for (`VtaFindTimeHeld`).
#[derive(Debug, Clone)]
pub struct Held {
    pub context_id: String,
    pub host: String,
    pub request_id: String,
    /// The identifier the host invited.
    pub invited: String,
    /// `open`, or `closed` once the notification was withdrawn.
    pub status: &'static str,
    pub received_at: SystemTime,
    /// `none`, `invitee` or `agent`.
    pub answered_by: String,
}

impl Held {
    #[must_use]
    pub fn to_wire(&self) -> Value {
        json!({
            "contextId": self.context_id,
            "host": self.host,
            "requestId": self.request_id,
            "invited": self.invited,
            "status": self.status,
            "receivedAt": stamp(self.received_at),
            "answeredBy": self.answered_by,
        })
    }
}

/// Every request a `findTime` notification held in `ctx` names, one per host and request at
/// its latest revision, most recently received first — read from the notifications alone,
/// sending nothing (VTI-PEV-061, VTI-PEV-063).
///
/// # Errors
/// A store failure.
pub async fn held(state: &AppState, ctx: &str) -> Result<Vec<Held>, AppError> {
    let mut latest: BTreeMap<(String, String), super::notifications::HeldRecord> = BTreeMap::new();
    for (_, raw) in state
        .notifications_ks
        .prefix_iter_raw(format!("held:{ctx}\0"))
        .await?
    {
        let Ok(rec) = serde_json::from_slice::<super::notifications::HeldRecord>(&raw) else {
            continue;
        };
        if rec.context_id != ctx || rec.kind != KIND_FIND_TIME {
            continue;
        }
        let Some(id) = rec
            .notification
            .pointer("/subject/id")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            continue;
        };
        let key = (identity(&rec.held_by).to_string(), id);
        match latest.get(&key) {
            Some(prev) if prev.revision >= rec.revision => {}
            _ => {
                latest.insert(key, rec);
            }
        }
    }
    let mut out = Vec::with_capacity(latest.len());
    for ((_, id), rec) in latest {
        let r = run(&state.calendar_ks, ctx, &rec.held_by, &id).await?;
        out.push(Held {
            context_id: ctx.to_string(),
            host: rec.held_by.clone(),
            request_id: id,
            invited: rec.addressee.clone(),
            status: if rec.withdrawn { "closed" } else { "open" },
            received_at: rec.received_at,
            answered_by: r.answered_by.unwrap_or_else(|| "none".into()),
        });
    }
    out.sort_by(|a, b| {
        b.received_at
            .cmp(&a.received_at)
            .then_with(|| a.request_id.cmp(&b.request_id))
    });
    Ok(out)
}

/// The held request from `host` named `id`, or `NotFound` (invited/show, invited/answer item 2).
async fn held_one(state: &AppState, ctx: &str, host: &str, id: &str) -> Result<Held, InvitedError> {
    held(state, ctx)
        .await?
        .into_iter()
        .find(|h| identity(&h.host) == identity(host) && h.request_id == id)
        .ok_or(InvitedError::NotFound)
}

/// Read a request from its host as `invited` (`invitee/show`): the invitee's view.
async fn read_as(
    state: &AppState,
    auth: &AuthClaims,
    ctx: &str,
    host: &str,
    invited: &str,
    id: &str,
) -> Result<Value, InvitedError> {
    let doc = super::invited_events::invitee_doc(
        INVITEE_SHOW_TYPE,
        host,
        invited,
        &format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        json!({ "requestId": id }),
    );
    let signed = super::room_act::sign_as(state, auth, invited, doc).await?;
    let reply = super::invited_events::exchange(
        state,
        auth,
        ctx,
        invited,
        host,
        &signed,
        INVITEE_SHOW_TYPE,
    )
    .await?;
    view_of(&reply, INVITEE_SHOW_TYPE)
}

fn view_of(reply: &Value, ty: &str) -> Result<Value, InvitedError> {
    let p = reply.get("payload").cloned().unwrap_or(Value::Null);
    let parsed = if ty == INVITEE_SHOW_TYPE {
        serde_json::from_value::<vti_specs::vta::findtime::invitee::show::v0_1::Response>(p.clone())
            .map(|_| ())
    } else {
        serde_json::from_value::<vti_specs::vta::findtime::invitee::answer::v0_1::Response>(
            p.clone(),
        )
        .map(|_| ())
    };
    parsed.map_err(|e| {
        InvitedError::HostUnreachable(format!("the host's answer does not parse: {e}"))
    })?;
    Ok(p.get("request").cloned().unwrap_or(Value::Null))
}

/// `vta/findtime/invited/show`: read a held request from its host, as the invited identifier
/// (VTI-PEV-061, VTI-PEV-063).
///
/// # Errors
/// See [`InvitedError`].
pub async fn show(
    state: &AppState,
    auth: &AuthClaims,
    ctx: &str,
    host: &str,
    id: &str,
) -> Result<Value, InvitedError> {
    let h = held_one(state, ctx, host, id).await?;
    read_as(state, auth, ctx, &h.host, &h.invited, id).await
}

/// `vta/findtime/invited/answer`: send the principal's answers as the invited identifier, stated
/// as the principal's, the same document on a resend (VTI-PEV-063, VTI-PEV-034); from then on the
/// agent answers that request no more (VTI-PEV-062).
///
/// # Errors
/// See [`InvitedError`].
#[allow(clippy::too_many_arguments)]
pub async fn answer(
    state: &AppState,
    auth: &AuthClaims,
    ctx: &str,
    host: &str,
    id: &str,
    answers: &Value,
    display_name: Option<&str>,
    request_key: &str,
) -> Result<Value, InvitedError> {
    let now = crate::clock::now();
    let key = out_key(ctx, request_key);
    let prior = state.calendar_ks.get::<Outgoing>(key.clone()).await?;
    if let Some(o) = &prior
        && (identity(&o.host) != identity(host) || o.event_id != id)
    {
        return Err(InvitedError::Store(AppError::Validation(
            "this request id was used for another answer; send a new request".into(),
        )));
    }
    if let Some(Outgoing {
        reply: Some(reply), ..
    }) = &prior
    {
        return view_of(reply, INVITEE_ANSWER_TYPE);
    }
    let h = held_one(state, ctx, host, id).await?;
    // The host is looked up before anything is recorded, so that a request refused because its
    // caller's access changed meanwhile leaves the agent answering. One that does not resolve
    // is reported by the send.
    if let Some(resolver) = &state.did_resolver {
        let _ = resolver.resolve(&h.host).await;
    }
    crate::auth::standing::recheck(auth).await?;
    let signed = match prior {
        Some(o) => o.document,
        None => {
            let mut payload = json!({
                "requestId": id,
                "answers": answers,
                "answeredBy": "invitee",
            });
            if let Some(n) = display_name {
                payload["displayName"] = json!(n);
            }
            let doc = super::invited_events::invitee_doc(
                INVITEE_ANSWER_TYPE,
                &h.host,
                &h.invited,
                &format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                payload,
            );
            let signed = super::room_act::sign_as(state, auth, &h.invited, doc).await?;
            state
                .calendar_ks
                .insert(
                    key.clone(),
                    &Outgoing {
                        host: h.host.clone(),
                        event_id: id.to_string(),
                        document: signed.clone(),
                        created_at: now,
                        reply: None,
                        view: None,
                    },
                )
                .await?;
            signed
        }
    };
    // VTI-PEV-062: the principal answered — the agent stops, whatever the host says next.
    let mut r = run(&state.calendar_ks, ctx, &h.host, id).await?;
    r.answered_by = Some("invitee".into());
    r.stopped = Some("inviteeAnswered".into());
    put_run(&state.calendar_ks, &r).await?;
    let reply = super::invited_events::exchange(
        state,
        auth,
        ctx,
        &h.invited,
        &h.host,
        &signed,
        INVITEE_ANSWER_TYPE,
    )
    .await?;
    if let Some(mut kept) = state.calendar_ks.get::<Outgoing>(key.clone()).await? {
        kept.reply = Some(reply.clone());
        state.calendar_ks.insert(key, &kept).await?;
    }
    view_of(&reply, INVITEE_ANSWER_TYPE)
}

/// One pass of the agent over `ctx` (VTI-PEV-060 – 062): every held, open request from a host
/// the principal let it answer for, answered from the calendar as the invited identifier.
/// Returns the requests answered. A host that does not answer is tried again on the next pass.
///
/// # Errors
/// A store failure.
pub async fn settle_invitee(
    state: &AppState,
    ctx: &str,
    now: SystemTime,
) -> Result<usize, AppError> {
    let ks = &state.calendar_ks;
    let enabled: BTreeSet<String> = settings(ks, ctx)
        .await?
        .into_iter()
        .filter(|s| s.enabled)
        .map(|s| identity(&s.host).to_string())
        .collect();
    if enabled.is_empty() || !cal::settings(ks, ctx).await?.sync {
        return Ok(0);
    }
    let auth = super::poll_answering::acting_as(ctx);
    let mut answered = 0;
    for h in held(state, ctx).await? {
        if !enabled.contains(&identity(&h.host)) {
            continue;
        }
        if h.status != "open" {
            continue;
        }
        let mut r = run(ks, ctx, &h.host, &h.request_id).await?;
        if r.stopped.is_some() {
            continue;
        }
        let view = match read_as(state, &auth, ctx, &h.host, &h.invited, &h.request_id).await {
            Ok(v) => v,
            Err(InvitedError::HostRefused { code, .. }) => {
                if code.ends_with(":notFound") {
                    r.stopped = Some("notFound".into());
                    put_run(ks, &r).await?;
                }
                continue;
            }
            Err(e) => {
                tracing::debug!(request = %h.request_id, error = %e,
                    "a request could not be read; the next pass tries again");
                continue;
            }
        };
        // The host was read. By now the principal may have answered, or no longer want this
        // host answered (VTI-PEV-060, VTI-PEV-062).
        r = run(ks, ctx, &h.host, &h.request_id).await?;
        let chosen = settings(ks, ctx).await?;
        let Some(choice) = chosen
            .iter()
            .find(|s| s.enabled && identity(&s.host) == identity(&h.host))
        else {
            continue;
        };
        if r.stopped.is_some() {
            continue;
        }
        if view.get("myAnswersBy").and_then(Value::as_str) == Some("invitee") {
            r.answered_by = Some("invitee".into());
            r.stopped = Some("inviteeAnswered".into());
            put_run(ks, &r).await?;
            continue;
        }
        if view.get("state").and_then(Value::as_str) != Some("open") {
            r.stopped = Some("closed".into());
            put_run(ks, &r).await?;
            continue;
        }
        let slots = view
            .get("slots")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut held_entries = Vec::new();
        let mut hosted = Vec::new();
        let mut counted = vec![ctx.to_string()];
        counted.extend(choice.also_count.iter().cloned());
        counted.sort();
        counted.dedup();
        for c in &counted {
            held_entries.extend(cal::entries(ks, c).await?);
            hosted.extend(super::poll_answering::hosting(state, c).await?);
        }
        let answers = super::poll_answering::answers_for(&slots, &held_entries, &hosted);
        if answers.is_empty() {
            continue;
        }
        let already = view
            .get("myAnswers")
            .and_then(answers_of)
            .unwrap_or_default();
        if already == answers && r.sent == answers {
            continue;
        }
        let doc = super::invited_events::invitee_doc(
            INVITEE_ANSWER_TYPE,
            &h.host,
            &h.invited,
            &format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            json!({
                "requestId": h.request_id,
                "answers": answers_wire(&answers),
                "answeredBy": "agent",
            }),
        );
        let signed = match super::room_act::sign_as(state, &auth, &h.invited, doc).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(request = %h.request_id, error = %e, "an answer could not be signed");
                continue;
            }
        };
        let sent = super::invited_events::exchange(
            state,
            &auth,
            ctx,
            &h.invited,
            &h.host,
            &signed,
            INVITEE_ANSWER_TYPE,
        )
        .await;
        // What the principal did while the host answered stands.
        r = run(ks, ctx, &h.host, &h.request_id).await?;
        match sent {
            Ok(_) => {
                r.sent = answers;
                if r.stopped.is_none() {
                    r.answered_by = Some("agent".into());
                }
                put_run(ks, &r).await?;
                answered += 1;
            }
            Err(InvitedError::HostRefused { code, .. }) => {
                // The principal answered themselves, it closed, or it is gone: stop for good.
                for (suffix, why) in [
                    (":inviteeAnswered", "inviteeAnswered"),
                    (":closed", "closed"),
                    (":notFound", "notFound"),
                ] {
                    if code.ends_with(suffix) {
                        r.stopped = Some(why.into());
                        if why == "inviteeAnswered" {
                            r.answered_by = Some("invitee".into());
                        }
                        put_run(ks, &r).await?;
                    }
                }
                tracing::info!(request = %h.request_id, code, "a host refused the agent's answers");
            }
            Err(e) => {
                tracing::debug!(request = %h.request_id, error = %e,
                    "answers could not be sent; the next pass tries again");
            }
        }
    }
    let _ = now;
    Ok(answered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_time_chrono_form_round_trips() {
        crate::clock::assert_chrono_forms_round_trip::<FindTime>(
            r#"{"requestId":"ft_1","contextId":"ctx","host":"did:example:h","title":"T","slots":[{"slotId":"s1"}],"voters":"visible","invitees":[{"invitee":"did:example:i","answers":{"s1":"yes"},"answeredBy":"invitee","answeredAt":"{T}","notice":{"notificationId":"ntf-1","revision":1,"withdrawn":false,"sentRevision":0}}],"state":"closed","closesAt":"{T}","createdAt":"{T}","closedAt":"{T}"}"#,
        );
    }

    #[test]
    fn setting_chrono_form_round_trips() {
        crate::clock::assert_chrono_forms_round_trip::<Setting>(
            r#"{"contextId":"ctx","host":"did:example:h","enabled":true,"updatedBy":"did:example:me","updatedAt":"{T}"}"#,
        );
    }

    fn slot(id: &str, start: &str) -> Value {
        json!({ "slotId": id, "when": {
            "start": start, "timeZone": "Europe/London", "duration": "PT1H" } })
    }

    fn request(voters: &str) -> FindTime {
        let p = json!({
            "contextId": "personal",
            "host": "did:example:host",
            "title": "Coffee",
            "voters": voters,
            "slots": [slot("a", "2026-12-05T10:00:00"), slot("b", "2026-12-06T15:00:00")],
            "invitees": ["did:example:bob", "did:example:cy"],
        });
        new_request(&p, crate::clock::now())
    }

    fn ans(pairs: &[(&str, &str)]) -> Option<BTreeMap<String, String>> {
        Some(
            pairs
                .iter()
                .map(|(a, b)| ((*a).to_string(), (*b).to_string()))
                .collect(),
        )
    }

    /// VTI-PEV-050: 2 – 30 times, each resolving, none repeated; no invitee twice, and never the
    /// host.
    #[test]
    fn vti_pev_050_times_and_invitees_checked() {
        let host = "did:example:host";
        let two = [
            slot("a", "2026-12-05T10:00:00"),
            slot("b", "2026-12-06T10:00:00"),
        ];
        assert!(check_new(&two, host, &["did:example:bob".into()]).is_ok());
        assert!(matches!(
            check_new(&two[..1], host, &[]),
            Err(CreateRefusal::Slots(_))
        ));
        let dup = [
            slot("a", "2026-12-05T10:00:00"),
            slot("a", "2026-12-06T10:00:00"),
        ];
        assert!(matches!(
            check_new(&dup, host, &[]),
            Err(CreateRefusal::Slots(_))
        ));
        let bad = [
            slot("a", "2026-12-05T10:00:00"),
            json!({ "slotId": "b", "when": { "start": "x", "timeZone": "Nowhere/Here", "duration": "PT1H" } }),
        ];
        assert!(matches!(
            check_new(&bad, host, &[]),
            Err(CreateRefusal::Slots(_))
        ));
        assert!(matches!(
            check_new(&two, host, &[host.into()]),
            Err(CreateRefusal::Invitee(_))
        ));
        assert!(matches!(
            check_new(
                &two,
                host,
                &["did:example:bob".into(), "did:example:bob".into()]
            ),
            Err(CreateRefusal::Invitee(_))
        ));
    }

    /// VTI-PEV-054: once the invitee answered themselves, an answer stated as the agent's is
    /// refused; an agent's answer replaces the agent's; times not held are refused.
    #[test]
    fn vti_pev_054_the_invitee_always_wins() {
        let mut r = request("hostsOnly");
        let now = crate::clock::now();
        take_answer(
            &mut r,
            "did:example:bob",
            ans(&[("a", "yes")]),
            "agent",
            None,
            now,
        )
        .unwrap();
        take_answer(
            &mut r,
            "did:example:bob",
            ans(&[("a", "no")]),
            "agent",
            None,
            now,
        )
        .unwrap();
        assert_eq!(r.invitee("did:example:bob").unwrap().answers["a"], "no");
        take_answer(
            &mut r,
            "did:example:bob",
            ans(&[("b", "yes")]),
            "invitee",
            None,
            now,
        )
        .unwrap();
        assert_eq!(
            take_answer(
                &mut r,
                "did:example:bob",
                ans(&[("a", "yes")]),
                "agent",
                None,
                now
            ),
            Err(AnswerRefusal::InviteeAnswered)
        );
        assert_eq!(
            take_answer(
                &mut r,
                "did:example:bob",
                ans(&[("zz", "yes")]),
                "invitee",
                None,
                now
            ),
            Err(AnswerRefusal::SlotUnknown)
        );
        assert_eq!(
            take_answer(&mut r, "did:example:bob", None, "invitee", None, now),
            Err(AnswerRefusal::SlotUnknown)
        );
        close(&mut r, None, now);
        assert_eq!(
            take_answer(
                &mut r,
                "did:example:bob",
                ans(&[("a", "yes")]),
                "invitee",
                None,
                now
            ),
            Err(AnswerRefusal::Closed)
        );
    }

    /// VTI-PEV-055: the host sees every invitee's answers under `visible` and `hostsOnly`, only
    /// counts under `hidden`, and never who gave an answer.
    #[test]
    fn vti_pev_055_what_the_host_sees() {
        let now = crate::clock::now();
        for voters in ["visible", "hostsOnly", "hidden"] {
            let mut r = request(voters);
            take_answer(
                &mut r,
                "did:example:bob",
                ans(&[("a", "yes")]),
                "agent",
                None,
                now,
            )
            .unwrap();
            let v = r.host_view();
            let t = &v["tallies"][0];
            assert_eq!(t["yes"], 1, "{voters}");
            assert_eq!(t.get("answers").is_some(), voters != "hidden", "{voters}");
            assert!(!v.to_string().contains("agent"), "never who gave it");
            assert!(
                serde_json::from_value::<vti_specs::vta::findtime::show::v0_1::Response>(
                    json!({ "request": v })
                )
                .is_ok(),
                "{voters}"
            );
        }
    }

    /// VTI-PEV-053: an invitee sees the counts and their own answers and who gave them; others'
    /// answers only under `visible`, by display name, never by an identifier.
    #[test]
    fn vti_pev_053_what_an_invitee_sees() {
        let now = crate::clock::now();
        for voters in ["visible", "hostsOnly", "hidden"] {
            let mut r = request(voters);
            take_answer(
                &mut r,
                "did:example:bob",
                ans(&[("a", "yes")]),
                "agent",
                None,
                now,
            )
            .unwrap();
            take_answer(
                &mut r,
                "did:example:cy",
                ans(&[("a", "no")]),
                "invitee",
                Some("Cy".into()),
                now,
            )
            .unwrap();
            let v = r.invitee_view("did:example:bob");
            assert_eq!(v["myAnswersBy"], "agent");
            assert_eq!(v["myAnswers"][0]["choice"], "yes");
            assert_eq!(v["tallies"][0]["no"], 1);
            let others = v["tallies"][0].get("answers");
            assert_eq!(others.is_some(), voters == "visible", "{voters}");
            assert!(
                !v.to_string().contains("did:example:cy"),
                "never another's identifier"
            );
            if voters == "visible" {
                assert_eq!(others.unwrap()[0]["displayName"], "Cy");
            }
            assert!(
                serde_json::from_value::<vti_specs::vta::findtime::invitee::show::v0_1::Response>(
                    json!({ "request": v })
                )
                .is_ok(),
                "{voters}"
            );
        }
    }

    /// VTI-PEV-057: a closed request's answers go after the retention period; the counts stay.
    #[test]
    fn vti_pev_057_answers_deleted_counts_kept() {
        let now = crate::clock::now();
        let mut r = request("visible");
        take_answer(
            &mut r,
            "did:example:bob",
            ans(&[("a", "yes")]),
            "invitee",
            Some("B".into()),
            now,
        )
        .unwrap();
        close(&mut r, Some("a"), now);
        assert!(!retain(
            &mut r,
            crate::clock::add_secs(now, (ANSWER_RETENTION_DAYS - 1) * 86_400)
        ));
        assert!(retain(
            &mut r,
            crate::clock::add_secs(now, ANSWER_RETENTION_DAYS * 86_400)
        ));
        assert!(r.invitees.iter().all(|i| i.answers.is_empty()));
        let v = r.host_view();
        assert_eq!(v["tallies"][0]["yes"], 1);
        assert!(v["tallies"][0].get("answers").is_none());
        assert!(!v.to_string().contains("\"B\""));
    }

    /// VTI-NTF-078: the notification names the host, the request and the task that opens it, the
    /// invitee as audience — no period, nothing else; closing withdraws it once.
    #[test]
    fn vti_ntf_078_the_notification_carries_nothing_else() {
        let mut r = request("hidden");
        let n = notify_payload(&r, &r.invitees[0]);
        let n = &n["notification"];
        assert_eq!(n["kind"], "findTime");
        assert_eq!(n["subject"]["openWith"], FIND_TIME_OPEN_WITH);
        assert_eq!(n["audience"], "did:example:bob");
        assert!(n.get("validFrom").is_none() && n.get("validUntil").is_none());
        assert!(!n.to_string().contains("Coffee"));
        close(&mut r, None, crate::clock::now());
        assert!(
            r.invitees
                .iter()
                .all(|i| i.notice.withdrawn && i.notice.revision == 2)
        );
        let mut again = r.invitees[0].notice.clone();
        assert!(!again.withdraw(), "withdrawn once");
    }
}
