//! Scheduling polls (`vtc/events/polls/*`, VTI-EVT-270 – 273): candidate times put to an
//! audience, each answered `yes`, `ifNeedBe` or `no`, closed later — into a draft event at the
//! time chosen, where its closer asks for one.
//!
//! A poll confers nothing (VTI-EVT-002). Who sees who answered what is fixed when it is created
//! (VTI-EVT-271): an answer given under one promise of privacy is never shown under another.
//! The answers are deleted on the community's retention schedule once the poll closes, and the
//! counts kept (VTI-EVT-273).
//!
//! # Records (`events` keyspace)
//!
//! | Key | Value |
//! |---|---|
//! | `epoll:<pollId>` | [`Poll`] |
//! | `epans:<pollId>:<entryId>` | [`PollAnswers`]: one member's answers, replaced whole, with who gave them |
//! | `pnote:<pollId>:<entryId>:<notificationId>` | [`super::poll_notices::PollNotice`]: the `schedulingPoll` notification told one member |
//!
//! A member's answers may be their own or their agent's, computed from their calendar
//! (VTI-EVT-275): which is held beside them and told to that member alone; the counts and the
//! `voters` setting treat both alike. Once the member answers themselves, the agent's answers are
//! refused for good (VTI-EVT-276).

use crate::clock;
use std::collections::BTreeMap;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::server::AppState;

/// Who sees who answered what (`EventPollVoters`, VTI-EVT-271).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Voters {
    /// Everyone who may see the poll.
    Visible,
    /// Its creator and the parties with authority over its calendar.
    HostsOnly,
    /// Nobody, its creator included: counts only.
    Hidden,
}

impl Voters {
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "visible" => Some(Self::Visible),
            "hostsOnly" => Some(Self::HostsOnly),
            "hidden" => Some(Self::Hidden),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Visible => "visible",
            Self::HostsOnly => "hostsOnly",
            Self::Hidden => "hidden",
        }
    }
}

/// A choice for one candidate time (`EventPollChoice`).
pub const CHOICES: [&str; 3] = ["yes", "ifNeedBe", "no"];

/// A scheduling poll.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Poll {
    pub poll_id: String,
    pub calendar_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// `EventPollSlot`s, as received and checked, in the creator's order.
    pub slots: Vec<Value>,
    /// `EventAudience`: who may see it and answer (VTI-EVT-270).
    pub audience: Value,
    /// Fixed for the poll's life (VTI-EVT-271).
    pub voters: Voters,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub closes_at: Option<SystemTime>,
    pub closed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen_slot_id: Option<String>,
    /// The draft made from it on closing (VTI-EVT-272).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    /// The DID of the party who opened it: its creator sees it and may close it.
    pub created_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub closed_at: Option<SystemTime>,
    /// The counts, kept once the answers were deleted (VTI-EVT-273): `slotId → [yes, ifNeedBe,
    /// no]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_counts: Option<BTreeMap<String, [u32; 3]>>,
}

impl Poll {
    /// The keys of its candidate times, in order.
    #[must_use]
    pub fn slot_ids(&self) -> Vec<String> {
        self.slots
            .iter()
            .filter_map(|s| s.get("slotId").and_then(Value::as_str).map(str::to_string))
            .collect()
    }

    /// The candidate time `slot_id` names.
    #[must_use]
    pub fn slot(&self, slot_id: &str) -> Option<&Value> {
        self.slots
            .iter()
            .find(|s| s.get("slotId").and_then(Value::as_str) == Some(slot_id))
    }

    /// Takes answers: not closed, and not past `closesAt`.
    #[must_use]
    pub fn takes_answers(&self, now: SystemTime) -> bool {
        !self.closed && self.closes_at.is_none_or(|t| now < t)
    }

    /// `EventPoll` as the wire states it.
    #[must_use]
    pub fn wire(&self, now: SystemTime) -> Value {
        let mut o = Map::new();
        o.insert("pollId".into(), json!(self.poll_id));
        o.insert("calendarId".into(), json!(self.calendar_id));
        if let Some(k) = &self.kind {
            o.insert("kind".into(), json!(k));
        }
        o.insert("title".into(), json!(self.title));
        if let Some(d) = &self.description {
            o.insert("description".into(), json!(d));
        }
        o.insert("slots".into(), json!(self.slots));
        o.insert("audience".into(), self.audience.clone());
        o.insert("voters".into(), json!(self.voters.as_str()));
        if let Some(t) = self.closes_at {
            o.insert("closesAt".into(), json!(stamp(t)));
        }
        let state = if self.takes_answers(now) {
            "open"
        } else {
            "closed"
        };
        o.insert("state".into(), json!(state));
        if let Some(s) = &self.chosen_slot_id {
            o.insert("chosenSlotId".into(), json!(s));
        }
        if let Some(e) = &self.event_id {
            o.insert("eventId".into(), json!(e));
        }
        o.insert("createdAt".into(), json!(stamp(self.created_at)));
        Value::Object(o)
    }
}

/// Who gave a member's answers (`answeredBy`, VTI-EVT-275).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum AnsweredBy {
    /// The member themselves — what an answer that does not say otherwise is.
    #[default]
    Member,
    /// The member's agent, from the member's calendar (VTI-CAL-062 – 066).
    Agent,
}

impl AnsweredBy {
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "member" => Some(Self::Member),
            "agent" => Some(Self::Agent),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Agent => "agent",
        }
    }
}

/// One member's answers to a poll, keyed by candidate time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PollAnswers {
    pub poll_id: String,
    pub entry_id: String,
    pub answers: BTreeMap<String, String>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub updated_at: SystemTime,
    /// Who gave them (VTI-EVT-275). Answers held before agents could answer were the member's.
    #[serde(default)]
    pub answered_by: AnsweredBy,
}

/// Why an answer may not replace what is held (VTI-EVT-276).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replace {
    /// It replaces what is held.
    Yes,
    /// The agent's answer, after the member answered themselves: refused.
    MemberAnswered,
}

/// Whether an answer given `by` may replace `held` (VTI-EVT-276): a member's replaces every
/// earlier answer; an agent's replaces only the agent's own, never the member's.
#[must_use]
pub fn may_replace(held: Option<&PollAnswers>, by: AnsweredBy) -> Replace {
    match (by, held.map(|h| h.answered_by)) {
        (AnsweredBy::Agent, Some(AnsweredBy::Member)) => Replace::MemberAnswered,
        _ => Replace::Yes,
    }
}

fn stamp(t: SystemTime) -> String {
    clock::secs(t)
}

fn poll_key(id: &str) -> String {
    format!("epoll:{id}")
}
fn answers_key(poll: &str, entry: &str) -> String {
    format!("epans:{poll}:{entry}")
}

#[must_use]
pub fn new_poll_id() -> String {
    super::new_id_with("pol")
}

/// # Errors
/// A store failure.
pub async fn get(ks: &KeyspaceHandle, id: &str) -> Result<Option<Poll>, AppError> {
    ks.get(poll_key(id)).await
}

/// # Errors
/// A store failure.
pub async fn put(ks: &KeyspaceHandle, poll: &Poll) -> Result<(), AppError> {
    ks.insert(poll_key(&poll.poll_id), poll).await
}

/// # Errors
/// A store failure.
pub async fn all(ks: &KeyspaceHandle) -> Result<Vec<Poll>, AppError> {
    super::values(ks, "epoll:").await
}

/// Every member's answers to `poll`.
///
/// # Errors
/// A store failure.
pub async fn answers_of(ks: &KeyspaceHandle, poll: &str) -> Result<Vec<PollAnswers>, AppError> {
    super::values(ks, &format!("epans:{poll}:")).await
}

/// `entry`'s answers to `poll`, where they answered.
///
/// # Errors
/// A store failure.
pub async fn answers_by(
    ks: &KeyspaceHandle,
    poll: &str,
    entry: &str,
) -> Result<Option<PollAnswers>, AppError> {
    ks.get(answers_key(poll, entry)).await
}

/// Replace `entry`'s answers with these (VTI-EVT-270).
///
/// # Errors
/// A store failure.
pub async fn put_answers(ks: &KeyspaceHandle, a: &PollAnswers) -> Result<(), AppError> {
    ks.insert(answers_key(&a.poll_id, &a.entry_id), a).await
}

/// Each candidate time's counts, in the poll's order, with who answered what only where
/// `with_voters` (VTI-EVT-271). Once the answers are deleted, the kept counts (VTI-EVT-273).
#[must_use]
pub fn tallies(poll: &Poll, answers: &[PollAnswers], with_voters: bool) -> Vec<Value> {
    poll.slot_ids()
        .into_iter()
        .map(|slot| {
            let mut counts = [0u32; 3];
            let mut voters = Map::new();
            if let Some(kept) = poll.kept_counts.as_ref().and_then(|k| k.get(&slot)) {
                counts = *kept;
            } else {
                for a in answers {
                    if let Some(choice) = a.answers.get(&slot)
                        && let Some(i) = CHOICES.iter().position(|c| c == choice)
                    {
                        counts[i] += 1;
                        voters.insert(a.entry_id.clone(), json!(choice));
                    }
                }
            }
            let mut t = json!({
                "slotId": slot,
                "yes": counts[0],
                "ifNeedBe": counts[1],
                "no": counts[2],
            });
            if with_voters && poll.kept_counts.is_none() {
                t["voters"] = Value::Object(voters);
            }
            t
        })
        .collect()
}

/// One retention pass (VTI-EVT-273): a closed poll's answers are deleted `retention_days` after
/// it closed, and its counts kept. Returns the polls whose answers were deleted.
///
/// # Errors
/// A store failure.
pub async fn sweep_answers(state: &AppState, retention_days: u32) -> Result<usize, AppError> {
    let ks = &state.events_ks;
    let now = SystemTime::now();
    let mut cleared = 0;
    for poll in all(ks).await? {
        if poll.kept_counts.is_some() {
            continue;
        }
        // A poll past `closesAt` and never closed has closed all the same.
        let closed_at = match (poll.closed_at, poll.closes_at) {
            (Some(t), _) => t,
            (None, Some(t)) if t <= now => t,
            _ => continue,
        };
        if closed_at + clock::days(i64::from(retention_days)) > now {
            continue;
        }
        let _guard = super::WRITE_LOCK.lock().await;
        let Some(mut fresh) = get(ks, &poll.poll_id).await? else {
            continue;
        };
        let answers = answers_of(ks, &fresh.poll_id).await?;
        let mut kept = BTreeMap::new();
        for t in tallies(&fresh, &answers, false) {
            let n = |k: &str| u32::try_from(t[k].as_u64().unwrap_or(0)).unwrap_or(u32::MAX);
            if let Some(slot) = t["slotId"].as_str() {
                kept.insert(slot.to_string(), [n("yes"), n("ifNeedBe"), n("no")]);
            }
        }
        fresh.kept_counts = Some(kept);
        put(ks, &fresh).await?;
        for a in answers {
            ks.remove(answers_key(&a.poll_id, &a.entry_id)).await?;
        }
        cleared += 1;
    }
    Ok(cleared)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn poll(voters: Voters) -> Poll {
        Poll {
            poll_id: "pol_AGM2026TimesPoll01".into(),
            calendar_id: "cal_x".into(),
            kind: None,
            title: "AGM".into(),
            description: None,
            slots: vec![
                json!({"slotId": "sat-5", "when": {}}),
                json!({"slotId": "sun-6", "when": {}}),
            ],
            audience: json!({"scope": "members"}),
            voters,
            closes_at: None,
            closed: false,
            chosen_slot_id: None,
            event_id: None,
            created_at: SystemTime::now(),
            created_by: "did:example:mary".into(),
            closed_at: None,
            kept_counts: None,
        }
    }

    fn answer(entry: &str, sat: &str, sun: &str) -> PollAnswers {
        PollAnswers {
            poll_id: "pol_AGM2026TimesPoll01".into(),
            entry_id: entry.into(),
            answers: [
                ("sat-5".to_string(), sat.to_string()),
                ("sun-6".to_string(), sun.to_string()),
            ]
            .into_iter()
            .collect(),
            updated_at: SystemTime::now(),
            answered_by: AnsweredBy::Member,
        }
    }

    /// VTI-EVT-276: a member's answer replaces anything; an agent's replaces only the agent's,
    /// and is refused once the member has answered themselves.
    #[test]
    fn vti_evt_276_the_members_answer_wins_for_good() {
        let mut held = answer("dir_a", "yes", "no");
        assert_eq!(may_replace(None, AnsweredBy::Agent), Replace::Yes);
        assert_eq!(may_replace(None, AnsweredBy::Member), Replace::Yes);
        assert_eq!(
            may_replace(Some(&held), AnsweredBy::Agent),
            Replace::MemberAnswered
        );
        assert_eq!(may_replace(Some(&held), AnsweredBy::Member), Replace::Yes);
        held.answered_by = AnsweredBy::Agent;
        assert_eq!(may_replace(Some(&held), AnsweredBy::Agent), Replace::Yes);
        assert_eq!(may_replace(Some(&held), AnsweredBy::Member), Replace::Yes);
    }

    /// VTI-EVT-275: the counts treat the member's and the agent's answers alike.
    #[test]
    fn vti_evt_275_counts_treat_both_alike() {
        let p = poll(Voters::Visible);
        let mut by_agent = answer("dir_b", "yes", "no");
        by_agent.answered_by = AnsweredBy::Agent;
        let t = tallies(&p, &[answer("dir_a", "yes", "no"), by_agent], true);
        assert_eq!(t[0]["yes"], 2);
        assert_eq!(t[0]["voters"]["dir_b"], "yes", "no mark of who gave it");
    }

    /// Answers held before agents could answer read as the member's.
    #[test]
    fn answers_held_before_read_as_the_members() {
        let v = json!({
            "pollId": "pol_x", "entryId": "dir_a", "answers": {}, "updatedAt": "2026-11-29T10:00:00Z"
        });
        let a: PollAnswers = serde_json::from_value(v).unwrap();
        assert_eq!(a.answered_by, AnsweredBy::Member);
    }

    #[test]
    fn vti_evt_271_counts_always_voters_only_where_admitted() {
        let p = poll(Voters::Hidden);
        let a = [
            answer("dir_a", "yes", "no"),
            answer("dir_b", "ifNeedBe", "no"),
        ];
        let t = tallies(&p, &a, false);
        assert_eq!(t[0]["yes"], 1);
        assert_eq!(t[0]["ifNeedBe"], 1);
        assert_eq!(t[1]["no"], 2);
        assert!(t[0].get("voters").is_none());
        let t = tallies(&p, &a, true);
        assert_eq!(t[0]["voters"]["dir_a"], "yes");
    }

    #[test]
    fn vti_evt_273_kept_counts_stand_in_for_deleted_answers() {
        let mut p = poll(Voters::Visible);
        p.kept_counts = Some([("sat-5".to_string(), [3, 1, 0])].into_iter().collect());
        let t = tallies(&p, &[], true);
        assert_eq!(t[0]["yes"], 3);
        assert!(
            t[0].get("voters").is_none(),
            "no one is named once the answers are gone"
        );
        assert_eq!(t[1]["yes"], 0);
    }

    #[test]
    fn a_poll_past_closes_at_takes_no_answers() {
        let mut p = poll(Voters::Visible);
        let now = SystemTime::now();
        assert!(p.takes_answers(now));
        p.closes_at = Some(now - clock::minutes(1));
        assert!(!p.takes_answers(now));
        assert_eq!(p.wire(now)["state"], "closed");
    }
}
