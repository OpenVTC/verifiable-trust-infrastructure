//! Find-a-time: the VTA answering a community's scheduling polls for its principal, from the
//! principal's calendar (VTI-CAL-062 – 066, VTI-EVT-274 – 276; `vta/calendar/polls/settings/*`).
//!
//! - **The choice** ([`PollChoice`], `pollans:<ctx>\0<community>` in the `calendar` keyspace):
//!   per community, in the context the principal holds their membership of it in, off until the
//!   principal turns it on, naming any other contexts whose entries count as busy (VTI-CAL-062).
//!   Withdrawing it stops the VTA at once and leaves answers already given as they stand.
//! - **Learning of a poll**: only from a held `schedulingPoll` notification addressed to the
//!   membership identifier (VTI-CAL-063, VTI-NTF-075) — never by asking the community to list
//!   polls. The poll is read with `vtc/events/polls/show/0.2`, signed as that identifier.
//! - **The answer** ([`answers_for`]): per candidate time, `no` where it overlaps an entry the
//!   principal is `going` to, hosts or has booked; otherwise `ifNeedBe` where it overlaps one they
//!   are `maybe`, `pending` or waitlisted for; otherwise `yes`. Only the entries of the
//!   membership's context and of the contexts the choice names count; a notified-only entry, a
//!   cancelled one and an action item never do (VTI-CAL-064).
//! - **Sending** it with `vtc/events/polls/answer/0.2`, `answeredBy: agent`, signed as the
//!   membership identifier — one answer per time and nothing else (VTI-CAL-065, 066) — again when
//!   the calendar changes, while the poll is open and the choice stands. A poll is given up for
//!   good ([`PollRun`], `pollrun:<ctx>\0<community>\0<pollId>`) once the principal answered it
//!   themselves (`myAnswersBy: member`, or `memberAnswered`), it closed, or the community no
//!   longer shows it.
//!
//! [`settle`] runs after each calendar sync pass — the one retry owner — and when the choice is
//! turned on.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::SystemTime;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::calendar::{self as cal, Entry, Membership};
use crate::auth::AuthClaims;
use crate::server::AppState;

/// The type a VTA reads a notified poll with (VTI-CAL-063).
pub const POLL_SHOW_TYPE: &str =
    <vti_specs::vtc::events::polls::show::v0_2::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// The type a VTA answers a poll with (VTI-CAL-065).
pub const POLL_ANSWER_TYPE: &str =
    <vti_specs::vtc::events::polls::answer::v0_2::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// The principal's choice to let the VTA answer one community's scheduling polls
/// (`VtaCalendarPollAnswering`, VTI-CAL-062).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PollChoice {
    pub context_id: String,
    pub community: String,
    pub enabled: bool,
    /// Other contexts whose entries count as busy (VTI-CAL-064).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also_count: Vec<String>,
    pub updated_by: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub updated_at: SystemTime,
}

impl PollChoice {
    #[must_use]
    pub fn to_wire(&self) -> Value {
        let mut v = json!({
            "contextId": self.context_id,
            "community": self.community,
            "enabled": self.enabled,
            "updatedAt": crate::clock::rfc3339_secs(self.updated_at),
        });
        if !self.also_count.is_empty() {
            v["alsoCount"] = json!(self.also_count);
        }
        v
    }
}

/// Where the VTA stands with one notified poll.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PollRun {
    pub context_id: String,
    pub community: String,
    pub poll_id: String,
    /// Why the VTA no longer answers it, once it does not: `memberAnswered`, `closed` or
    /// `notFound`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<String>,
    /// The answers last taken by the community.
    #[serde(default)]
    pub sent: BTreeMap<String, String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "affinidi_time::serde_rfc3339_option"
    )]
    pub answered_at: Option<SystemTime>,
}

fn choice_prefix(ctx: &str) -> String {
    format!("pollans:{ctx}\0")
}
fn choice_key(ctx: &str, community: &str) -> String {
    format!("pollans:{ctx}\0{community}")
}
fn run_prefix(ctx: &str) -> String {
    format!("pollrun:{ctx}\0")
}
fn run_key(ctx: &str, community: &str, poll: &str) -> String {
    format!("pollrun:{ctx}\0{community}\0{poll}")
}

/// The prefixes this module keeps per context, for the context's purge.
#[must_use]
pub fn context_prefixes(ctx: &str) -> [String; 2] {
    [choice_prefix(ctx), run_prefix(ctx)]
}

async fn values<T: serde::de::DeserializeOwned>(
    ks: &KeyspaceHandle,
    prefix: String,
) -> Result<Vec<T>, AppError> {
    Ok(ks
        .prefix_iter_raw(prefix)
        .await?
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_slice(&v).ok())
        .collect())
}

/// The choices recorded in `ctx`, enabled or not.
///
/// # Errors
/// A store failure.
pub async fn choices(ks: &KeyspaceHandle, ctx: &str) -> Result<Vec<PollChoice>, AppError> {
    values(ks, choice_prefix(ctx)).await
}

/// The choice for `community` in `ctx`.
///
/// # Errors
/// A store failure.
pub async fn choice(
    ks: &KeyspaceHandle,
    ctx: &str,
    community: &str,
) -> Result<Option<PollChoice>, AppError> {
    ks.get(choice_key(ctx, community)).await
}

/// Record `c` (VTI-CAL-062).
///
/// # Errors
/// A store failure.
pub async fn set_choice(ks: &KeyspaceHandle, c: &PollChoice) -> Result<(), AppError> {
    ks.insert(choice_key(&c.context_id, &c.community), c).await
}

/// Where the VTA stands with `poll`.
///
/// # Errors
/// A store failure.
pub async fn run(
    ks: &KeyspaceHandle,
    ctx: &str,
    community: &str,
    poll: &str,
) -> Result<Option<PollRun>, AppError> {
    ks.get(run_key(ctx, community, poll)).await
}

async fn put_run(ks: &KeyspaceHandle, r: &PollRun) -> Result<(), AppError> {
    ks.insert(run_key(&r.context_id, &r.community, &r.poll_id), r)
        .await
}

/// What one held entry makes of a time it overlaps (VTI-CAL-064), most binding first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Busy {
    /// `ifNeedBe`: the principal may go, or waits on a place.
    Tentative,
    /// `no`: the principal is going, hosts it, or booked it.
    Taken,
}

fn busy_of(e: &Entry) -> Option<Busy> {
    if e.cancelled() {
        return None;
    }
    match e.status() {
        "going" => Some(Busy::Taken),
        "maybe" | "pending" | "waitlisted" => Some(Busy::Tentative),
        _ => None,
    }
}

/// The periods the principal's calendar is busy for a poll: each entry they hold (not notified,
/// not an action item, not cancelled) and each published event they host, with how busy it makes
/// a time (VTI-CAL-064).
#[must_use]
fn busy_periods(
    entries: &[Entry],
    hosting: &[(SystemTime, SystemTime)],
) -> Vec<(SystemTime, SystemTime, Busy)> {
    let mut out: Vec<_> = entries
        .iter()
        .filter_map(|e| {
            let b = busy_of(e)?;
            let (s, end) = e.period()?;
            Some((s, end, b))
        })
        .collect();
    out.extend(hosting.iter().map(|(s, e)| (*s, *e, Busy::Taken)));
    out
}

/// Each candidate time's answer (VTI-CAL-064): `no` where it overlaps a time the principal is
/// taken, otherwise `ifNeedBe` where it overlaps a tentative one, otherwise `yes`. A candidate
/// whose time does not read is left unanswered.
#[must_use]
pub fn answers_for(
    slots: &[Value],
    entries: &[Entry],
    hosting: &[(SystemTime, SystemTime)],
) -> BTreeMap<String, String> {
    let busy = busy_periods(entries, hosting);
    let mut out = BTreeMap::new();
    for slot in slots {
        let (Some(id), Some((s, e))) = (
            slot.get("slotId").and_then(Value::as_str),
            slot.get("when").and_then(cal::period_of),
        ) else {
            continue;
        };
        let worst = busy
            .iter()
            .filter(|(bs, be, _)| *bs < e && s < *be)
            .map(|(_, _, b)| *b)
            .max();
        let answer = match worst {
            Some(Busy::Taken) => "no",
            Some(Busy::Tentative) => "ifNeedBe",
            None => "yes",
        };
        out.insert(id.to_string(), answer.to_string());
    }
    out
}

/// The authority a background answer acts under: an administrator of exactly the context the
/// membership identifier's key lives in, as the calendar's background read does.
pub(crate) fn acting_as(ctx: &str) -> AuthClaims {
    crate::operations::internal_authority::claims_in("internal:calendar-polls", ctx)
}

/// One Trust Task to `m.community`, signed as `m.identifier`. `Ok(Err(code))`: the community
/// refused it; `Ok(Ok(payload))`: its response payload; `Err`: nothing came back.
async fn ask(
    state: &AppState,
    auth: &AuthClaims,
    m: &Membership,
    ty: &str,
    payload: Value,
) -> Result<Result<Value, String>, String> {
    let Some(resolver) = state.did_resolver.as_ref() else {
        return Err("this VTA has no DID resolver".into());
    };
    let out = crate::operations::outbound::Outbound::from_app_state(state, resolver, auth);
    let doc =
        crate::operations::room_host::build_room_task(ty, &m.community, &m.identifier, payload);
    let signed = crate::operations::room_act::sign_as(state, auth, &m.identifier, doc)
        .await
        .map_err(|e| e.to_string())?;
    let reply = out
        .send(
            &m.community,
            signed,
            crate::operations::outbound::ReplyTrust::SignedByRecipient,
        )
        .await
        .map_err(|e| e.to_string())?;
    if reply.get("type").and_then(Value::as_str) != Some(&format!("{ty}#response")) {
        let code = reply
            .pointer("/payload/code")
            .and_then(Value::as_str)
            .unwrap_or("refused")
            .to_string();
        return Ok(Err(code));
    }
    Ok(Ok(reply.get("payload").cloned().unwrap_or(Value::Null)))
}

/// The polls `ctx`'s principal was notified of, still offered: (community, poll, addressee).
async fn notified_polls(
    state: &AppState,
    ctx: &str,
) -> Result<Vec<(String, String, String)>, AppError> {
    let mut out = Vec::new();
    for (_, raw) in state
        .notifications_ks
        .prefix_iter_raw(format!("held:{ctx}\0"))
        .await?
    {
        let Ok(rec) = serde_json::from_slice::<crate::operations::notifications::HeldRecord>(&raw)
        else {
            continue;
        };
        if rec.context_id != ctx
            || rec.kind != vta_sdk::notifications::KIND_SCHEDULING_POLL
            || rec.withdrawn
        {
            continue;
        }
        let n = &rec.notification;
        if let (Some(community), Some(poll)) = (
            n.pointer("/subject/heldBy").and_then(Value::as_str),
            n.pointer("/subject/id").and_then(Value::as_str),
        ) {
            out.push((
                community.to_string(),
                poll.to_string(),
                rec.addressee.clone(),
            ));
        }
    }
    Ok(out)
}

/// The published events the principal hosts in `ctx`, as periods (VTI-CAL-025), and the busy
/// time a calendar connector read back that counts in `ctx` — which counts as an entry the
/// principal is `going` to (VTI-CAL-113).
pub(crate) async fn hosting(
    state: &AppState,
    ctx: &str,
) -> Result<Vec<(SystemTime, SystemTime)>, AppError> {
    let mut out: Vec<_> = crate::operations::hosted_events::in_context(&state.calendar_ks, ctx)
        .await?
        .into_iter()
        .filter(|ev| ev.status == "published")
        .filter_map(|ev| ev.period())
        .collect();
    out.extend(crate::operations::calendar_connectors::busy_counted(state, ctx).await?);
    Ok(out)
}

/// One pass over `ctx` (module docs). Returns the polls answered. A community that does not
/// answer is tried again on the next pass.
///
/// # Errors
/// A store failure.
pub async fn settle(state: &AppState, ctx: &str, now: SystemTime) -> Result<usize, AppError> {
    let ks = &state.calendar_ks;
    let enabled: BTreeSet<String> = choices(ks, ctx)
        .await?
        .into_iter()
        .filter(|c| c.enabled)
        .map(|c| c.community)
        .collect();
    if enabled.is_empty() {
        return Ok(0);
    }
    // The answers come from the synced calendar (VTI-CAL-010).
    if !cal::settings(ks, ctx).await?.sync {
        return Ok(0);
    }
    let notified = notified_polls(state, ctx).await?;
    if notified.is_empty() {
        return Ok(0);
    }
    let members = cal::memberships(state, ctx).await?;
    let auth = acting_as(ctx);
    let mut answered = 0;
    for (community, poll_id, addressee) in notified {
        if !enabled.contains(&community) {
            continue;
        }
        // Only a notification to the identifier the membership is held under (VTI-CAL-063).
        let Some(m) = members
            .iter()
            .find(|m| m.community == community && m.identifier == addressee)
        else {
            continue;
        };
        let mut r = run(ks, ctx, &community, &poll_id)
            .await?
            .unwrap_or_else(|| PollRun {
                context_id: ctx.to_string(),
                community: community.clone(),
                poll_id: poll_id.clone(),
                stopped: None,
                sent: BTreeMap::new(),
                answered_at: None,
            });
        if r.stopped.is_some() {
            continue;
        }
        let shown = match ask(
            state,
            &auth,
            m,
            POLL_SHOW_TYPE,
            json!({ "pollId": poll_id }),
        )
        .await
        {
            Ok(Ok(p)) => p,
            Ok(Err(code)) => {
                if code.ends_with(":notFound") || code == "notFound" {
                    r.stopped = Some("notFound".into());
                    put_run(ks, &r).await?;
                }
                continue;
            }
            Err(e) => {
                tracing::debug!(community = %community, error = %e, "a poll could not be read; the next pass tries again");
                continue;
            }
        };
        if shown.get("myAnswersBy").and_then(Value::as_str) == Some("member") {
            r.stopped = Some("memberAnswered".into());
            put_run(ks, &r).await?;
            continue;
        }
        if shown.pointer("/poll/state").and_then(Value::as_str) != Some("open") {
            r.stopped = Some("closed".into());
            put_run(ks, &r).await?;
            continue;
        }
        // The community was asked; the principal may have chosen otherwise since (VTI-CAL-062).
        let Some(choice) = self::choice(ks, ctx, &community)
            .await?
            .filter(|c| c.enabled)
        else {
            continue;
        };
        let slots = shown
            .pointer("/poll/slots")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        // The membership's context, and any the principal named (VTI-CAL-064).
        let mut held = Vec::new();
        let mut hosted = Vec::new();
        let mut counted = vec![ctx.to_string()];
        counted.extend(choice.also_count.iter().cloned());
        counted.sort();
        counted.dedup();
        for c in &counted {
            held.extend(cal::entries(ks, c).await?);
            hosted.extend(hosting(state, c).await?);
        }
        let answers = answers_for(&slots, &held, &hosted);
        if answers.is_empty() {
            continue;
        }
        let already: BTreeMap<String, String> = shown
            .get("myAnswers")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        if already == answers && r.sent == answers {
            continue;
        }
        let payload = json!({ "pollId": poll_id, "answers": answers, "answeredBy": "agent" });
        match ask(state, &auth, m, POLL_ANSWER_TYPE, payload).await {
            Ok(Ok(_)) => {
                r.sent = answers;
                r.answered_at = Some(now);
                put_run(ks, &r).await?;
                answered += 1;
            }
            Ok(Err(code)) => {
                // The principal answered themselves, it closed, or it is gone: stop for good.
                for (suffix, why) in [
                    (":memberAnswered", "memberAnswered"),
                    (":pollClosed", "closed"),
                    (":notFound", "notFound"),
                ] {
                    if code.ends_with(suffix) {
                        r.stopped = Some(why.into());
                        put_run(ks, &r).await?;
                    }
                }
                tracing::info!(community = %community, code, "a community refused the agent's poll answers");
            }
            Err(e) => {
                tracing::debug!(community = %community, error = %e, "poll answers could not be sent; the next pass tries again");
            }
        }
    }
    Ok(answered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_choice_chrono_form_round_trips() {
        crate::clock::assert_chrono_forms_round_trip::<PollChoice>(
            r#"{"contextId":"ctx","community":"did:example:c","enabled":true,"updatedBy":"did:example:me","updatedAt":"{T}"}"#,
        );
    }

    #[test]
    fn poll_run_chrono_form_round_trips() {
        crate::clock::assert_chrono_forms_round_trip::<PollRun>(
            r#"{"contextId":"ctx","community":"did:example:c","pollId":"p1","sent":{"s1":"no"},"answeredAt":"{T}"}"#,
        );
    }
    use crate::clock::add_secs;
    use crate::operations::calendar_tz;

    const DAY: i64 = 86_400;

    fn when(start: SystemTime, hours: i64) -> Value {
        json!({
            "start": calendar_tz::local_text(calendar_tz::utc_local(start)),
            "timeZone": "Etc/UTC",
            "duration": format!("PT{hours}H"),
        })
    }

    fn entry(id: &str, start: SystemTime, status: &str, cancelled: bool) -> Entry {
        Entry {
            context_id: "ctx".into(),
            community: "did:example:c".into(),
            identifier: "did:example:me".into(),
            event_id: id.into(),
            event: json!({
                "eventId": id,
                "when": when(start, 2),
                "status": if cancelled { "cancelled" } else { "published" },
            }),
            registration: json!({ "status": status }),
            read_at: crate::clock::now(),
            host_held: false,
            fired_sequence: 0,
            fired: Vec::new(),
        }
    }

    fn base() -> SystemTime {
        crate::clock::parse("2026-12-05T10:00:00Z").unwrap()
    }

    /// VTI-CAL-064: going, hosting or booked → `no`; maybe, pending or waitlisted → `ifNeedBe`;
    /// otherwise `yes`. A cancelled entry, or a declined one, never counts.
    #[test]
    fn vti_cal_064_each_time_answered_from_the_calendar() {
        let t = base();
        let slots = vec![
            json!({ "slotId": "a", "when": when(t, 1) }),
            json!({ "slotId": "b", "when": when(add_secs(t, DAY), 1) }),
            json!({ "slotId": "c", "when": when(add_secs(t, 2 * DAY), 1) }),
            json!({ "slotId": "d", "when": when(add_secs(t, 3 * DAY), 1) }),
            json!({ "slotId": "e", "when": when(add_secs(t, 4 * DAY), 1) }),
            json!({ "slotId": "f", "when": when(add_secs(t, 5 * DAY), 1) }),
        ];
        let held = vec![
            entry("evt_going", t, "going", false),
            entry("evt_maybe", add_secs(t, DAY), "maybe", false),
            entry("evt_wait", add_secs(t, 2 * DAY), "waitlisted", false),
            entry("evt_cancelled", add_secs(t, 3 * DAY), "going", true),
            entry("evt_declined", add_secs(t, 4 * DAY), "declined", false),
            // A tentative and a taken entry over one time: taken wins.
            entry("evt_pending", t, "pending", false),
        ];
        let hosting = vec![(add_secs(t, 5 * DAY), add_secs(t, 5 * DAY + 3600))];
        let a = answers_for(&slots, &held, &hosting);
        assert_eq!(a["a"], "no");
        assert_eq!(a["b"], "ifNeedBe");
        assert_eq!(a["c"], "ifNeedBe");
        assert_eq!(a["d"], "yes", "a cancelled event never counts");
        assert_eq!(a["e"], "yes", "a declined registration is not busy");
        assert_eq!(a["f"], "no", "an event the principal hosts");
    }

    /// VTI-CAL-066: one answer per candidate time and nothing else; a time that does not read is
    /// left unanswered rather than guessed.
    #[test]
    fn vti_cal_066_only_an_answer_per_time() {
        let t = base();
        let slots = vec![
            json!({ "slotId": "a", "when": when(t, 1) }),
            json!({ "slotId": "bad", "when": { "start": "not a time" } }),
        ];
        let a = answers_for(&slots, &[], &[]);
        assert_eq!(a.len(), 1);
        assert_eq!(a["a"], "yes");
        let payload = json!({ "pollId": "pol_x", "answers": a, "answeredBy": "agent" });
        let keys: Vec<&String> = payload.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["answeredBy", "answers", "pollId"]);
    }

    /// The choice's wire form: `alsoCount` only where it names contexts.
    #[test]
    fn vti_cal_062_the_choice_as_answered() {
        let mut c = PollChoice {
            context_id: "personal".into(),
            community: "did:example:c".into(),
            enabled: true,
            also_count: Vec::new(),
            updated_by: "did:key:zClient".into(),
            updated_at: base(),
        };
        let v = c.to_wire();
        assert!(v.get("alsoCount").is_none());
        assert_eq!(v["updatedAt"], "2026-12-05T10:00:00Z");
        c.also_count = vec!["work".into()];
        assert_eq!(c.to_wire()["alsoCount"], json!(["work"]));
        assert!(
            serde_json::from_value::<vti_specs::vta::calendar::polls::settings::set::v0_1::Response>(
                json!({ "choice": c.to_wire() })
            )
            .is_ok()
        );
    }
}
