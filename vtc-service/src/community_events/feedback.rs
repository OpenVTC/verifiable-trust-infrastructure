//! Feedback forms after an event (`vtc/events/feedback/*`, VTI-EVT-290 – 299, VTI-NTF-076).
//!
//! An event's hosts make a form; it opens when its event (or one occurrence of a series) ends,
//! and closes when its hosts close it or at its `closesAt`, at most 30 days later (VTI-EVT-293).
//! Its respondents are the parties with a recorded check-in for what it is for (VTI-EVT-291) —
//! a member by their directory entry, a persona, a guest or a partner's member by the identifier
//! they registered as, and on an `anonymous` event the registration's tag. A form confers
//! nothing (VTI-EVT-002).
//!
//! # Modes (VTI-EVT-292), fixed when the form is made
//!
//! - `identified`: the hosts see each answer with its respondent.
//! - `hostsOnly`: the hosts see answers without respondents. The respondent's key is held only
//!   as the key of their one answer, so they can change or withdraw it; it is never shown,
//!   audited or answered.
//! - `anonymous`: each answer is held by the tag of an attestation to the form's own identity
//!   under the form's class (VTI-EVT-295); the community cannot link it to anyone. It opens only
//!   with at least the community's floor of check-ins (VTI-EVT-296).
//!
//! # Records (`events` keyspace)
//!
//! | Key | Value |
//! |---|---|
//! | `fbform:<formId>` | [`Form`] |
//! | `fbans:<formId>:<respondent>` | [`Answer`]: one respondent's answer, replaced whole |
//! | `fbiss:<formId>:<respondent>` | when the form's class credential was issued to them (VTI-EVT-295) |
//! | `fbnote:<formId>:<respondent>` | [`Notice`]: the `eventFeedback` notification (VTI-NTF-076) |
//!
//! `<respondent>` is a [`Respondent`] key: `e:<entryId>`, `d:<did>` or `t:<tag>`. Every record
//! but the form is deleted on the retention schedule after the form closes, and the counts kept
//! (VTI-EVT-298).

use crate::clock;
use std::collections::BTreeMap;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use vta_sdk::notifications::{EVENT_FEEDBACK_OPEN_WITH, KIND_EVENT_FEEDBACK};
use vta_sdk::trust_tasks::TASK_NOTIFICATIONS_NOTIFY_0_1;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::{EventRecord, Registration, Roster};
use crate::server::AppState;

/// The longest a form stays open after its event ends (VTI-EVT-293).
pub const MAX_OPEN_DAYS: i64 = 30;

/// How long a form stays open when its hosts state no `closesAt`.
pub const DEFAULT_OPEN_DAYS: i64 = 7;

/// The most questions a form holds (VTI-EVT-290).
pub const MAX_QUESTIONS: usize = 20;

/// The key prefix of an anonymous registration (`anonymity::ANON_PREFIX`): its tag, never a
/// member. Spelled here because that module is built only with `vetting-pcs`.
const ANON_TAG_PREFIX: &str = "tag:";

/// Who can link an answer to its respondent (`FeedbackMode`, VTI-EVT-292).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Mode {
    Identified,
    HostsOnly,
    Anonymous,
}

impl Mode {
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "identified" => Some(Self::Identified),
            "hostsOnly" => Some(Self::HostsOnly),
            "anonymous" => Some(Self::Anonymous),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Identified => "identified",
            Self::HostsOnly => "hostsOnly",
            Self::Anonymous => "anonymous",
        }
    }
}

/// `FeedbackState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Waiting,
    Open,
    BelowFloor,
    Closed,
}

impl State {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Open => "open",
            Self::BelowFloor => "belowFloor",
            Self::Closed => "closed",
        }
    }
}

/// A feedback form.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Form {
    pub form_id: String,
    pub event_id: String,
    /// The occurrence of a series it is for, by original start (VTI-EVT-191). `None`: the whole
    /// event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurrence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// `FeedbackQuestion`s, as received and checked, in the hosts' order.
    pub questions: Vec<Value>,
    /// Fixed for the form's life (VTI-EVT-292).
    pub mode: Mode,
    /// The end of its event or occurrence (VTI-EVT-293).
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub opens_at: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub closes_at: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    /// The host who made it.
    pub created_by: String,
    /// When it opened, with enough check-ins (VTI-EVT-296).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub opened_at: Option<SystemTime>,
    /// An `anonymous` form whose event had fewer check-ins than the floor: never opened.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub below_floor: bool,
    /// How many parties had a recorded check-in when it opened, or was held below the floor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_in: Option<u64>,
    /// When its hosts closed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub closed_at: Option<SystemTime>,
    /// The form's identity in the PCS, for an `anonymous` form (VTI-EVT-295).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcs_identity: Option<String>,
    /// The floor it was made under (VTI-EVT-296).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub floor: Option<u32>,
    /// The answers were deleted on the retention schedule (VTI-EVT-298): these counts remain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept: Option<Kept>,
    /// How many of its class credentials were issued, frozen when the records of whom they were
    /// issued to were deleted (VTI-EVT-298), so the floor still decides whether its results are
    /// shown (VTI-EVT-296). `None` while those records stand: [`issued_count`] reads them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued: Option<u64>,
}

/// What a form keeps once its answers are deleted (VTI-EVT-298): counts, never text or
/// respondents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Kept {
    pub answers: u64,
    /// `questionId → (answered, counts by answer)`.
    pub questions: BTreeMap<String, (u64, BTreeMap<String, u64>)>,
}

impl Form {
    /// When it stopped, or stops, taking answers.
    #[must_use]
    pub fn closed_when(&self) -> SystemTime {
        self.closed_at.unwrap_or(self.closes_at)
    }

    /// Its state at `now`. A form past its opening that [`ensure_opened`] has not yet looked at
    /// reads `waiting`: every reader opens it first.
    #[must_use]
    pub fn state(&self, now: SystemTime) -> State {
        if self.closed_at.is_some() || now >= self.closes_at {
            State::Closed
        } else if self.below_floor {
            State::BelowFloor
        } else if self.opened_at.is_some() {
            State::Open
        } else {
            State::Waiting
        }
    }

    /// The question `id` names.
    #[must_use]
    pub fn question(&self, id: &str) -> Option<&Value> {
        self.questions
            .iter()
            .find(|q| q.get("questionId").and_then(Value::as_str) == Some(id))
    }

    /// The form's class label, for an `anonymous` form (VTI-EVT-295).
    #[must_use]
    pub fn class_label(&self) -> String {
        format!("feedback/{}", self.form_id)
    }
}

/// Who answered: a member by directory entry, a persona, guest or partner's member by the
/// identifier they registered as, or an anonymous registrant by tag (VTI-EVT-291).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Respondent {
    Entry(String),
    Did(String),
    Tag(String),
}

impl Respondent {
    /// Its key in the form's records.
    #[must_use]
    pub fn key(&self) -> String {
        match self {
            Self::Entry(e) => format!("e:{e}"),
            Self::Did(d) => format!("d:{d}"),
            Self::Tag(t) => format!("t:{t}"),
        }
    }

    /// Read a key back.
    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        let (kind, rest) = key.split_once(':')?;
        match kind {
            "e" => Some(Self::Entry(rest.to_string())),
            "d" => Some(Self::Did(rest.to_string())),
            "t" => Some(Self::Tag(rest.to_string())),
            _ => None,
        }
    }

    /// `FeedbackRespondent`, as an `identified` form's results show it.
    #[must_use]
    pub fn wire(&self) -> Option<Value> {
        match self {
            Self::Entry(e) => Some(json!({ "entryId": e })),
            Self::Did(d) => Some(json!({ "did": d })),
            Self::Tag(_) => None,
        }
    }
}

/// Who registration `reg` is as a respondent.
#[must_use]
pub fn respondent_of(reg: &Registration) -> Respondent {
    if let Some(tag) = reg.entry_id.strip_prefix(ANON_TAG_PREFIX) {
        return Respondent::Tag(tag.to_string());
    }
    match &reg.registrant_did {
        Some(d) => Respondent::Did(d.clone()),
        None => Respondent::Entry(reg.entry_id.clone()),
    }
}

/// Whether `reg` has a recorded check-in for what `form` is for (VTI-EVT-291).
#[must_use]
pub fn checked_in(form: &Form, reg: &Registration) -> bool {
    match form.occurrence.as_deref() {
        Some(o) => match reg.occurrence.as_deref() {
            Some(own) => own == o && reg.checked_in.is_some(),
            None => reg.occurrence_check_ins.contains_key(o),
        },
        None => reg.checked_in.is_some() || !reg.occurrence_check_ins.is_empty(),
    }
}

/// Every respondent of `form`, from its event's registrations (VTI-EVT-291).
///
/// # Errors
/// A store failure.
pub async fn respondents(ks: &KeyspaceHandle, form: &Form) -> Result<Vec<Respondent>, AppError> {
    let mut out: Vec<Respondent> = super::registrations_of(ks, &form.event_id)
        .await?
        .iter()
        .filter(|r| checked_in(form, r))
        .map(respondent_of)
        .collect();
    out.sort();
    out.dedup();
    Ok(out)
}

/// One respondent's answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Answer {
    pub form_id: String,
    pub respondent: String,
    /// `questionId → FeedbackAnswerValue`.
    pub answers: Map<String, Value>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub answered_at: SystemTime,
}

/// The `eventFeedback` notification to one respondent (VTI-NTF-076).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Notice {
    pub form_id: String,
    pub respondent: String,
    /// The identifier the check-in was recorded under, as addressed.
    pub did: String,
    pub notification_id: String,
    pub revision: u64,
    pub withdrawn: bool,
    /// The highest revision queued for delivery; 0 for none.
    pub queued_revision: u64,
}

fn form_key(id: &str) -> String {
    format!("fbform:{id}")
}
fn answer_key(form: &str, respondent: &str) -> String {
    format!("fbans:{form}:{respondent}")
}
fn issued_key(form: &str, respondent: &str) -> String {
    format!("fbiss:{form}:{respondent}")
}
fn notice_key(form: &str, respondent: &str) -> String {
    format!("fbnote:{form}:{respondent}")
}

#[must_use]
pub fn new_form_id() -> String {
    super::new_id_with("fbk")
}

/// # Errors
/// A store failure.
pub async fn get(ks: &KeyspaceHandle, id: &str) -> Result<Option<Form>, AppError> {
    ks.get(form_key(id)).await
}

/// # Errors
/// A store failure.
pub async fn put(ks: &KeyspaceHandle, form: &Form) -> Result<(), AppError> {
    ks.insert(form_key(&form.form_id), form).await
}

/// # Errors
/// A store failure.
pub async fn all(ks: &KeyspaceHandle) -> Result<Vec<Form>, AppError> {
    super::values(ks, "fbform:").await
}

/// The forms of `event`, newest first.
///
/// # Errors
/// A store failure.
pub async fn of_event(ks: &KeyspaceHandle, event: &str) -> Result<Vec<Form>, AppError> {
    let mut out: Vec<Form> = all(ks)
        .await?
        .into_iter()
        .filter(|f| f.event_id == event)
        .collect();
    out.sort_by_key(|f| std::cmp::Reverse(f.created_at));
    Ok(out)
}

/// Every answer `form` holds.
///
/// # Errors
/// A store failure.
pub async fn answers_of(ks: &KeyspaceHandle, form: &str) -> Result<Vec<Answer>, AppError> {
    super::values(ks, &format!("fbans:{form}:")).await
}

/// `respondent`'s answer to `form`, where they answered.
///
/// # Errors
/// A store failure.
pub async fn answer_by(
    ks: &KeyspaceHandle,
    form: &str,
    respondent: &Respondent,
) -> Result<Option<Answer>, AppError> {
    ks.get(answer_key(form, &respondent.key())).await
}

/// Hold `a`, replacing the respondent's earlier answer (VTI-EVT-291), and lapse their
/// notification (VTI-NTF-076).
///
/// # Errors
/// A store failure.
pub async fn put_answer(ks: &KeyspaceHandle, a: &Answer) -> Result<(), AppError> {
    ks.insert(answer_key(&a.form_id, &a.respondent), a).await?;
    lapse(ks, &a.form_id, &a.respondent).await
}

/// Delete `respondent`'s answer; `false` if they held none.
///
/// # Errors
/// A store failure.
pub async fn remove_answer(
    ks: &KeyspaceHandle,
    form: &str,
    respondent: &Respondent,
) -> Result<bool, AppError> {
    let key = answer_key(form, &respondent.key());
    if ks.get::<Answer>(key.clone()).await?.is_none() {
        return Ok(false);
    }
    ks.remove(key).await?;
    Ok(true)
}

/// Whether `respondent` was issued `form`'s class credential (VTI-EVT-295).
///
/// # Errors
/// A store failure.
pub async fn issued(
    ks: &KeyspaceHandle,
    form: &str,
    respondent: &Respondent,
) -> Result<bool, AppError> {
    Ok(ks
        .get::<String>(issued_key(form, &respondent.key()))
        .await?
        .is_some())
}

/// Record that `respondent` was issued `form`'s class credential; `false` if they already were.
///
/// # Errors
/// A store failure.
pub async fn record_issued(
    ks: &KeyspaceHandle,
    form: &str,
    respondent: &Respondent,
    at: SystemTime,
) -> Result<bool, AppError> {
    ks.insert_if_absent(
        issued_key(form, &respondent.key()),
        &clock::rfc3339_offset(at),
    )
    .await
}

/// How many class credentials `form` has issued (VTI-EVT-295): an answer is hidden only among
/// these respondents, not among those who checked in (VTI-EVT-296).
///
/// # Errors
/// A store failure.
pub async fn issued_count(ks: &KeyspaceHandle, form: &Form) -> Result<u64, AppError> {
    if let Some(n) = form.issued {
        return Ok(n);
    }
    let prefix = format!("fbiss:{}:", form.form_id);
    Ok(ks.prefix_keys(prefix.into_bytes()).await?.len() as u64)
}

/// Whether `form` is `anonymous` with fewer class credentials issued than its floor
/// (VTI-EVT-296, VTI-CRD-053): it takes no answer, and once closed shows no results.
///
/// # Errors
/// A store failure.
pub async fn below_issued_floor(ks: &KeyspaceHandle, form: &Form) -> Result<bool, AppError> {
    if form.mode != Mode::Anonymous {
        return Ok(false);
    }
    let floor = u64::from(form.floor.unwrap_or(super::MIN_ANONYMITY_FLOOR));
    Ok(issued_count(ks, form).await? < floor)
}

/// Open `form` if its event has ended (VTI-EVT-293): with at least the floor of check-ins for an
/// `anonymous` form, else held below the floor (VTI-EVT-296). Notifies each respondent it can
/// address (VTI-NTF-076), never on an `anonymous` event. Returns whether the form changed. The
/// caller holds the events write lock.
///
/// # Errors
/// A store failure.
pub async fn ensure_opened(
    state: &AppState,
    form: &mut Form,
    now: SystemTime,
) -> Result<bool, AppError> {
    if form.state(now) != State::Waiting || now < form.opens_at {
        return Ok(false);
    }
    let ks = &state.events_ks;
    let who = respondents(ks, form).await?;
    let count = who.len() as u64;
    form.checked_in = Some(count);
    let floor = u64::from(form.floor.unwrap_or(super::MIN_ANONYMITY_FLOOR));
    if form.mode == Mode::Anonymous && count < floor {
        form.below_floor = true;
        put(ks, form).await?;
        return Ok(true);
    }
    form.opened_at = Some(now);
    put(ks, form).await?;
    let anonymous_event = super::get_event(ks, &form.event_id)
        .await?
        .is_some_and(|e| e.roster == Roster::Anonymous);
    if !anonymous_event {
        for r in &who {
            if let Some(did) = address(state, r).await? {
                ks.insert(
                    notice_key(&form.form_id, &r.key()),
                    &Notice {
                        form_id: form.form_id.clone(),
                        respondent: r.key(),
                        did,
                        notification_id: format!("ntf-{}", uuid::Uuid::new_v4().simple()),
                        revision: 1,
                        withdrawn: false,
                        queued_revision: 0,
                    },
                )
                .await?;
            }
        }
        super::kick();
    }
    Ok(true)
}

/// The identifier a respondent's notification goes to: the one their check-in was recorded
/// under — a member's current membership identifier, while they are active; a persona's, a
/// guest's or a partner's member's own. A tag has none.
async fn address(state: &AppState, r: &Respondent) -> Result<Option<String>, AppError> {
    Ok(match r {
        Respondent::Entry(e) => crate::directory::read::subject_by_entry(state, e)
            .await?
            .filter(|s| s.active)
            .map(|s| s.card.did),
        Respondent::Did(d) => Some(d.clone()),
        Respondent::Tag(_) => None,
    })
}

/// The respondent answered: their notification lapses, nothing withdrawn (VTI-NTF-076).
async fn lapse(ks: &KeyspaceHandle, form: &str, respondent: &str) -> Result<(), AppError> {
    ks.remove(notice_key(form, respondent)).await
}

/// The hosts closed `form`: withdraw every notification it sent that has not lapsed
/// (`feedback/close` item 2). [`settle`] sends the withdrawal.
///
/// # Errors
/// A store failure.
pub async fn withdraw_all(ks: &KeyspaceHandle, form: &str) -> Result<(), AppError> {
    for mut n in notices(ks, &format!("fbnote:{form}:")).await? {
        if n.withdrawn {
            continue;
        }
        n.revision += 1;
        n.withdrawn = true;
        ks.insert(notice_key(&n.form_id, &n.respondent), &n).await?;
    }
    super::kick();
    Ok(())
}

async fn notices(ks: &KeyspaceHandle, prefix: &str) -> Result<Vec<Notice>, AppError> {
    super::values(ks, prefix).await
}

/// The `notifications/notify/0.1` payload for `n` (VTI-NTF-076): the community as holder, the
/// form's identifier, `vtc/events/feedback/show/0.2` to open it (the version that carries what
/// an agent enrols under, VTI-EVT-313), the respondent as audience — no period, never
/// relayable, and nothing else of the form: not its event, questions or mode.
#[must_use]
pub fn notice_payload(community: &str, n: &Notice) -> Value {
    json!({
        "notification": {
            "notificationId": n.notification_id,
            "revision": n.revision,
            "kind": KIND_EVENT_FEEDBACK,
            "subject": {
                "heldBy": community,
                "id": n.form_id,
                "openWith": EVENT_FEEDBACK_OPEN_WITH,
            },
            "audience": n.did,
            "status": if n.withdrawn { "withdrawn" } else { "available" },
            "relayable": false,
        }
    })
}

/// One pass of the one sender of `eventFeedback` (VTI-NTF-076), run by the events sweeper: open
/// forms whose event ended, then queue each notification revision owed. A notification lapses
/// when its respondent answers or its form reaches `closesAt`; it is withdrawn when the hosts
/// close the form or the respondent's check-in is removed before they answer (VTI-EVT-293). A
/// withdrawal of what was never queued is dropped: nothing was told.
///
/// # Errors
/// A store failure.
pub async fn settle(state: &AppState) -> Result<(), AppError> {
    let ks = &state.events_ks;
    let now = SystemTime::now();
    {
        let _guard = super::WRITE_LOCK.lock().await;
        for mut form in all(ks).await? {
            ensure_opened(state, &mut form, now).await?;
        }
    }
    let Some(community) = crate::notifications::own_did(state).await else {
        return Ok(());
    };
    for mut n in notices(ks, "fbnote:").await? {
        let k = notice_key(&n.form_id, &n.respondent);
        let Some(form) = get(ks, &n.form_id).await? else {
            ks.remove(k).await?;
            continue;
        };
        if !n.withdrawn {
            if form.closed_at.is_none() && now >= form.closes_at {
                // Reached `closesAt`: lapsed.
                ks.remove(k).await?;
                continue;
            }
            let still = match Respondent::from_key(&n.respondent) {
                Some(r) => respondents(ks, &form).await?.contains(&r),
                None => false,
            };
            if !still {
                n.revision += 1;
                n.withdrawn = true;
                ks.insert(k.clone(), &n).await?;
            }
        }
        if n.withdrawn && n.queued_revision == 0 {
            ks.remove(k).await?;
            continue;
        }
        if n.queued_revision >= n.revision {
            if n.withdrawn {
                ks.remove(k).await?;
            }
            continue;
        }
        if let Err(e) = crate::notifications::push_signed(
            state,
            &n.did,
            TASK_NOTIFICATIONS_NOTIFY_0_1,
            notice_payload(&community, &n),
            std::time::Duration::from_secs(24 * 3600),
        )
        .await
        {
            tracing::warn!(form = %n.form_id, error = %e, "a feedback notification could not be queued; the next pass tries again");
            continue;
        }
        n.queued_revision = n.revision;
        if n.withdrawn {
            ks.remove(k).await?;
        } else {
            ks.insert(k, &n).await?;
        }
    }
    Ok(())
}

/// Whether `answers` answer `form` (`answerInvalid`): every key one of its questions, every
/// value of its question's kind, every required question answered. `Err` says why.
///
/// # Errors
/// What is wrong, in words.
pub fn check_answers(form: &Form, answers: &Map<String, Value>) -> Result<(), String> {
    if answers.is_empty() {
        return Err("no question is answered".into());
    }
    for (id, v) in answers {
        let Some(q) = form.question(id) else {
            return Err(format!("{id} is not one of this form's questions"));
        };
        let ok = match q.get("kind").and_then(Value::as_str) {
            Some("text") => v
                .as_str()
                .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= 2000),
            Some("choice") => v.as_str().is_some_and(|s| {
                q.get("choices")
                    .and_then(Value::as_array)
                    .is_some_and(|c| c.iter().any(|c| c.as_str() == Some(s)))
            }),
            Some("boolean") => v.is_boolean(),
            Some("rating") => {
                let scale = q.get("scale").and_then(Value::as_u64).unwrap_or(0);
                v.as_u64().is_some_and(|n| (1..=scale).contains(&n))
            }
            _ => false,
        };
        if !ok {
            return Err(format!("the answer to {id} is not of its question's kind"));
        }
    }
    for q in &form.questions {
        let id = q
            .get("questionId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if q.get("required").and_then(Value::as_bool).unwrap_or(false) && !answers.contains_key(id)
        {
            return Err(format!("{id} must be answered"));
        }
    }
    Ok(())
}

/// Whether `questions` are a form's questions (`questionsInvalid`, VTI-EVT-290). `Err` says why.
///
/// # Errors
/// What is wrong, in words.
pub fn check_questions(questions: &[Value]) -> Result<(), String> {
    if questions.is_empty() || questions.len() > MAX_QUESTIONS {
        return Err(format!("a form has 1 to {MAX_QUESTIONS} questions"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for q in questions {
        let id = q
            .get("questionId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !seen.insert(id.to_string()) {
            return Err(format!("{id} is named twice"));
        }
        let kind = q.get("kind").and_then(Value::as_str).unwrap_or_default();
        let choices = q.get("choices").and_then(Value::as_array);
        let scale = q.get("scale").and_then(Value::as_u64);
        match kind {
            "choice" if choices.is_none_or(|c| c.len() < 2) => {
                return Err(format!("{id} is a choice with fewer than two choices"));
            }
            "rating" if scale.is_none_or(|s| !(2..=10).contains(&s)) => {
                return Err(format!("{id} is a rating without a scale of 2 to 10"));
            }
            "choice" | "rating" | "text" | "boolean" => {}
            _ => return Err(format!("{id} has a kind this form does not take")),
        }
        if kind != "choice" && choices.is_some() {
            return Err(format!("{id} has choices but is not a choice"));
        }
        if kind != "rating" && scale.is_some() {
            return Err(format!("{id} has a scale but is not a rating"));
        }
    }
    Ok(())
}

/// The key a non-identified text answer is ordered by: a digest, so the order follows neither
/// arrival nor respondent (VTI-EVT-297).
fn shuffle_key(form: &str, answer: &Answer, text: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(form.as_bytes());
    h.update([0]);
    h.update(answer.respondent.as_bytes());
    h.update([0]);
    h.update(text.as_bytes());
    h.finalize().into()
}

/// The answer as a count's key: `true`/`false`, a rating as a number, a choice as itself.
fn count_key(v: &Value) -> Option<String> {
    match v {
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

/// `FeedbackResults` (VTI-EVT-297, 298): each question's counts, and text answers with their
/// respondent only on an `identified` form, ordered by arrival only there.
#[must_use]
pub fn results(
    form: &Form,
    answers: &[Answer],
    respondents: Option<u64>,
    now: SystemTime,
) -> Value {
    let mut questions = Vec::new();
    for q in &form.questions {
        let id = q
            .get("questionId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let text = q.get("kind").and_then(Value::as_str) == Some("text");
        let mut r = json!({ "questionId": id });
        if let Some(kept) = &form.kept {
            let (answered, counts) = kept.questions.get(id).cloned().unwrap_or_default();
            r["answered"] = json!(answered);
            if !text {
                r["counts"] = json!(counts);
            }
            questions.push(r);
            continue;
        }
        let mut answered = 0u64;
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut texts: Vec<(Vec<u8>, Value)> = Vec::new();
        let mut ordered: Vec<&Answer> = answers.iter().collect();
        ordered.sort_by_key(|a| a.answered_at);
        for a in ordered {
            let Some(v) = a.answers.get(id) else {
                continue;
            };
            answered += 1;
            if text {
                let s = v.as_str().unwrap_or_default();
                let mut t = json!({ "text": s });
                let order = if form.mode == Mode::Identified {
                    if let Some(w) = Respondent::from_key(&a.respondent).and_then(|r| r.wire()) {
                        t["respondent"] = w;
                    }
                    (texts.len() as u64).to_be_bytes().to_vec()
                } else {
                    shuffle_key(&form.form_id, a, s).to_vec()
                };
                texts.push((order, t));
            } else if let Some(k) = count_key(v) {
                *counts.entry(k).or_default() += 1;
            }
        }
        r["answered"] = json!(answered);
        if text {
            texts.sort_by(|a, b| a.0.cmp(&b.0));
            r["texts"] = json!(texts.into_iter().map(|(_, t)| t).collect::<Vec<_>>());
        } else {
            r["counts"] = json!(counts);
        }
        questions.push(r);
    }
    let mut out = json!({
        "formId": form.form_id,
        "state": form.state(now).as_str(),
        "answers": form.kept.as_ref().map_or(answers.len() as u64, |k| k.answers),
        "questions": questions,
    });
    if let Some(n) = respondents {
        out["respondents"] = json!(n);
    }
    if form.kept.is_some() {
        out["answersDeleted"] = json!(true);
    }
    out
}

/// What a reader is to a form, for [`wire`].
#[derive(Debug, Clone, Default)]
pub struct Reader {
    /// A host of its event: sees `respondents`, `answers` and `anonymity.checkedIn`.
    pub host: bool,
    /// A respondent of an `identified` or `hostsOnly` form: sees `answered`, and while it is
    /// open, `myAnswers`.
    pub own: Option<Option<Answer>>,
    pub respondents: Option<u64>,
    pub answers: Option<u64>,
    /// `feedback/show/0.2` (VTI-EVT-313): the community's verification key for class
    /// credentials and its deployment label, shown in an `anonymous` form's `anonymity` to
    /// every reader — what a respondent's agent enrols for the form's class and attests under.
    /// `None` answers 0.1, which carries neither.
    pub class_key: Option<(String, String)>,
}

/// `FeedbackForm` as `reader` is shown it (VTI-EVT-294).
#[must_use]
pub fn wire(form: &Form, reader: &Reader, suite: Option<&str>, now: SystemTime) -> Value {
    let state = form.state(now);
    let mut o = Map::new();
    o.insert("formId".into(), json!(form.form_id));
    o.insert("eventId".into(), json!(form.event_id));
    if let Some(occ) = &form.occurrence {
        o.insert("occurrence".into(), json!(occ));
    }
    if let Some(t) = &form.title {
        o.insert("title".into(), json!(t));
    }
    o.insert("questions".into(), json!(form.questions));
    o.insert("mode".into(), json!(form.mode.as_str()));
    o.insert("state".into(), json!(state.as_str()));
    o.insert("opensAt".into(), json!(stamp(form.opens_at)));
    o.insert("closesAt".into(), json!(stamp(form.closes_at)));
    if form.mode == Mode::Anonymous {
        let mut a = json!({
            "suite": suite.unwrap_or("pcs"),
            "pcsIdentity": form.pcs_identity.clone().unwrap_or_default(),
            "classLabel": form.class_label(),
            "floor": form.floor.unwrap_or(super::MIN_ANONYMITY_FLOOR),
        });
        if let Some((key, deployment)) = &reader.class_key {
            a["verificationKey"] = json!(key);
            a["deployment"] = json!(deployment);
        }
        if reader.host
            && let Some(n) = form.checked_in
        {
            a["checkedIn"] = json!(n);
        }
        o.insert("anonymity".into(), a);
    }
    if reader.host {
        if let Some(n) = reader.respondents {
            o.insert("respondents".into(), json!(n));
        }
        if let Some(n) = reader.answers {
            o.insert("answers".into(), json!(n));
        }
    }
    if form.mode != Mode::Anonymous
        && let Some(own) = &reader.own
    {
        o.insert("answered".into(), json!(own.is_some()));
        if state == State::Open
            && let Some(a) = own
        {
            o.insert("myAnswers".into(), Value::Object(a.answers.clone()));
        }
    }
    Value::Object(o)
}

fn stamp(t: SystemTime) -> String {
    clock::secs(t)
}

/// The end of `ev`, or of its occurrence `occ`: when a form for it opens (VTI-EVT-293). A series
/// as a whole ends with its last occurrence.
///
/// # Errors
/// [`AppError::Validation`] for a time that does not read.
pub fn end_of(
    ev: &EventRecord,
    occ: Option<&super::series::Occurrence>,
) -> Result<SystemTime, AppError> {
    if let Some(o) = occ {
        return Ok(o.end);
    }
    let (_, end) = ev
        .interval()
        .map_err(|e| AppError::Validation(format!("the event's time does not read: {e:?}")))?;
    if ev.recurrence.is_some()
        && let Ok(all) = super::series::all(ev)
        && let Some(last) = all.iter().map(|o| o.end).max()
    {
        return Ok(last.max(end));
    }
    Ok(end)
}

/// One retention pass (VTI-EVT-298): `retention_days` after a form closed, its answers, the
/// records of who was issued its class credential and its notifications are deleted, and its
/// counts kept. Returns the forms cleared.
///
/// # Errors
/// A store failure.
pub async fn sweep(state: &AppState, retention_days: u32) -> Result<usize, AppError> {
    let ks = &state.events_ks;
    let now = SystemTime::now();
    let mut cleared = 0;
    for form in all(ks).await? {
        if form.kept.is_some() || form.state(now) != State::Closed {
            continue;
        }
        if form.closed_when() + clock::days(i64::from(retention_days)) > now {
            continue;
        }
        let _guard = super::WRITE_LOCK.lock().await;
        let Some(mut fresh) = get(ks, &form.form_id).await? else {
            continue;
        };
        let answers = answers_of(ks, &fresh.form_id).await?;
        let r = results(&fresh, &answers, None, now);
        let mut kept = Kept {
            answers: answers.len() as u64,
            questions: BTreeMap::new(),
        };
        for q in r["questions"].as_array().into_iter().flatten() {
            let id = q["questionId"].as_str().unwrap_or_default().to_string();
            let counts: BTreeMap<String, u64> = q
                .get("counts")
                .and_then(Value::as_object)
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| (k.clone(), v.as_u64().unwrap_or(0)))
                        .collect()
                })
                .unwrap_or_default();
            kept.questions
                .insert(id, (q["answered"].as_u64().unwrap_or(0), counts));
        }
        fresh.issued = Some(issued_count(ks, &fresh).await?);
        fresh.kept = Some(kept);
        put(ks, &fresh).await?;
        for prefix in ["fbans", "fbiss", "fbnote"] {
            let p = format!("{prefix}:{}:", fresh.form_id);
            for (k, _) in ks.prefix_iter_raw(p.into_bytes()).await? {
                ks.remove(k).await?;
            }
        }
        cleared += 1;
    }
    Ok(cleared)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(mode: Mode) -> Form {
        let now = SystemTime::now();
        Form {
            form_id: "fbk_BuildNightDec10Form01".into(),
            event_id: "evt_x".into(),
            occurrence: None,
            title: None,
            questions: vec![
                json!({"questionId": "overall", "label": "Overall", "kind": "rating", "scale": 5, "required": true}),
                json!({"questionId": "again", "label": "Again?", "kind": "boolean"}),
                json!({"questionId": "best", "label": "Best part", "kind": "text"}),
                json!({"questionId": "track", "label": "Track", "kind": "choice", "choices": ["a", "b"]}),
            ],
            mode,
            opens_at: now - clock::hours(1),
            closes_at: now + clock::days(7),
            created_at: now,
            created_by: "did:example:host".into(),
            opened_at: Some(now),
            below_floor: false,
            issued: None,
            checked_in: Some(12),
            closed_at: None,
            pcs_identity: None,
            floor: Some(10),
            kept: None,
        }
    }

    fn answer(r: &str, overall: u64, best: &str, at: i64) -> Answer {
        let mut m = Map::new();
        m.insert("overall".into(), json!(overall));
        m.insert("best".into(), json!(best));
        Answer {
            form_id: "fbk_BuildNightDec10Form01".into(),
            respondent: r.into(),
            answers: m,
            answered_at: clock::add_secs(SystemTime::now(), at),
        }
    }

    #[test]
    fn vti_evt_290_questions_are_checked() {
        let f = form(Mode::Identified);
        check_questions(&f.questions).unwrap();
        assert!(check_questions(&[]).is_err());
        assert!(check_questions(&[json!({"questionId": "a", "kind": "rating"})]).is_err());
        assert!(
            check_questions(&[json!({"questionId": "a", "kind": "choice", "choices": ["x"]})])
                .is_err()
        );
        assert!(
            check_questions(&[
                json!({"questionId": "a", "kind": "text"}),
                json!({"questionId": "a", "kind": "boolean"})
            ])
            .is_err()
        );
    }

    #[test]
    fn vti_evt_291_answers_are_checked_against_the_questions() {
        let f = form(Mode::HostsOnly);
        let ok: Map<String, Value> =
            serde_json::from_value(json!({"overall": 4, "track": "a", "again": true})).unwrap();
        check_answers(&f, &ok).unwrap();
        for bad in [
            json!({"overall": 6}),
            json!({"overall": 0}),
            json!({"again": true}),
            json!({"overall": 3, "track": "c"}),
            json!({"overall": 3, "nope": "x"}),
            json!({"overall": 3, "best": ""}),
        ] {
            let m: Map<String, Value> = serde_json::from_value(bad.clone()).unwrap();
            assert!(check_answers(&f, &m).is_err(), "{bad}");
        }
    }

    #[test]
    fn vti_evt_297_text_answers_name_their_respondent_only_when_identified() {
        let a = [
            answer("e:dir_a", 5, "the talks", 0),
            answer("d:did:key:zGuest", 3, "the food", 1),
        ];
        let id = results(&form(Mode::Identified), &a, Some(12), SystemTime::now());
        let texts = id["questions"][2]["texts"].as_array().unwrap();
        assert_eq!(texts[0]["respondent"]["entryId"], "dir_a", "arrival order");
        assert_eq!(texts[1]["respondent"]["did"], "did:key:zGuest");
        assert_eq!(id["questions"][0]["counts"]["5"], 1);
        assert_eq!(id["questions"][0]["answered"], 2);
        assert_eq!(id["respondents"], 12);
        for mode in [Mode::HostsOnly, Mode::Anonymous] {
            let r = results(&form(mode), &a, None, SystemTime::now());
            for t in r["questions"][2]["texts"].as_array().unwrap() {
                assert!(t.get("respondent").is_none(), "{mode:?}");
            }
        }
    }

    #[test]
    fn vti_evt_298_kept_counts_stand_in_for_deleted_answers() {
        let mut f = form(Mode::HostsOnly);
        f.kept = Some(Kept {
            answers: 4,
            questions: [(
                "overall".to_string(),
                (4, [("5".to_string(), 4)].into_iter().collect()),
            )]
            .into_iter()
            .collect(),
        });
        let r = results(&f, &[], None, SystemTime::now());
        assert_eq!(r["answersDeleted"], true);
        assert_eq!(r["answers"], 4);
        assert_eq!(r["questions"][0]["counts"]["5"], 4);
        assert!(r["questions"][2].get("texts").is_none(), "no text kept");
    }

    #[test]
    fn vti_evt_293_state_follows_the_clock_and_the_hosts() {
        let now = SystemTime::now();
        let mut f = form(Mode::Anonymous);
        assert_eq!(f.state(now), State::Open);
        f.opened_at = None;
        assert_eq!(f.state(now), State::Waiting);
        f.below_floor = true;
        assert_eq!(f.state(now), State::BelowFloor);
        f.closed_at = Some(now);
        assert_eq!(f.state(now), State::Closed);
        let mut g = form(Mode::Identified);
        g.closes_at = now - clock::seconds(1);
        assert_eq!(g.state(now), State::Closed);
    }

    #[test]
    fn vti_evt_294_a_respondent_sees_only_their_own_and_only_while_open() {
        let f = form(Mode::HostsOnly);
        let mine = answer("e:dir_a", 4, "x", 0);
        let w = wire(
            &f,
            &Reader {
                own: Some(Some(mine.clone())),
                ..Reader::default()
            },
            None,
            SystemTime::now(),
        );
        assert_eq!(w["answered"], true);
        assert_eq!(w["myAnswers"]["overall"], 4);
        assert!(w.get("answers").is_none() && w.get("respondents").is_none());
        let mut closed = f.clone();
        closed.closed_at = Some(SystemTime::now());
        let w = wire(
            &closed,
            &Reader {
                own: Some(Some(mine)),
                ..Reader::default()
            },
            None,
            SystemTime::now(),
        );
        assert!(w.get("myAnswers").is_none());
        let anon = wire(
            &form(Mode::Anonymous),
            &Reader {
                own: Some(None),
                ..Reader::default()
            },
            None,
            SystemTime::now(),
        );
        assert!(
            anon.get("answered").is_none(),
            "an anonymous form cannot tell"
        );
        assert_eq!(
            anon["anonymity"]["classLabel"],
            "feedback/fbk_BuildNightDec10Form01"
        );
        assert!(anon["anonymity"].get("checkedIn").is_none(), "hosts only");
    }

    /// VTI-NTF-076: the notification names the community, the form and the task that opens it,
    /// the respondent as audience — no period, never relayable, nothing else of the form.
    #[test]
    fn vti_ntf_076_the_payload_carries_only_the_reference() {
        let n = Notice {
            form_id: "fbk_A".into(),
            respondent: "e:dir_a".into(),
            did: "did:key:zSam".into(),
            notification_id: "ntf-1".into(),
            revision: 1,
            withdrawn: false,
            queued_revision: 0,
        };
        let v = notice_payload("did:web:community.example", &n);
        let note = &v["notification"];
        assert_eq!(note["kind"], "eventFeedback");
        assert_eq!(note["subject"]["id"], "fbk_A");
        assert_eq!(
            note["subject"]["openWith"],
            "https://trusttasks.org/spec/vtc/events/feedback/show/0.2"
        );
        assert_eq!(note["audience"], "did:key:zSam");
        assert_eq!(note["relayable"], false);
        assert_eq!(
            note.as_object().unwrap().len(),
            7,
            "nothing else of the form"
        );
        assert!(!vta_sdk::notifications::kind_may_be_relayed(
            KIND_EVENT_FEEDBACK
        ));
        assert!(vta_sdk::notifications::is_recognised_kind(
            KIND_EVENT_FEEDBACK
        ));
    }

    #[test]
    fn respondent_keys_round_trip() {
        for r in [
            Respondent::Entry("dir_a".into()),
            Respondent::Did("did:key:z6Mk:x".into()),
            Respondent::Tag("zTag".into()),
        ] {
            assert_eq!(Respondent::from_key(&r.key()), Some(r));
        }
    }
}
