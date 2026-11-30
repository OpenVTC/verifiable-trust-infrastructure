//! The `schedulingPoll` notification to each member a poll's audience admits (VTI-EVT-274,
//! VTI-NTF-075), so that a member's agent can find a poll it may answer for them (VTI-CAL-063)
//! without asking the community to list polls.
//!
//! # Remote first, one sender
//!
//! Each member told is a row (`pnote:<pollId>:<entryId>:<notificationId>` in the events
//! keyspace) holding the `notificationId`, the revision the member should hold, whether it is
//! withdrawn and the revision last queued. The row is written **before** anything is sent;
//! [`settle`], run by the events sweeper every minute and kicked on every change, is the only
//! sender, queuing on the durable member push (VTI-NTF-020). A crash between the push and
//! recording it queues the same revision again, which the member holds as one notification
//! (VTI-NTF-021, VTI-NTF-022).
//!
//! - **Told**: while a poll takes answers, each active member its audience admits who holds no
//!   row gets one at revision 1, `available` (VTI-EVT-274).
//! - **Withdrawn**: the poll closes (by its closer or by passing `closesAt`), or the member is no
//!   longer in its audience — a higher revision, `withdrawn`, to the same party (VTI-EVT-274,
//!   VTI-NTF-024). A withdrawal of a revision never queued is dropped: nothing was told.
//!
//! The notification carries only the reference — the community, the poll's identifier and the
//! task that opens it, with the member as audience and addressee — never the poll's title,
//! times, creator or audience (VTI-NTF-003). It states no period and is never relayed: a poll's
//! answers come only from the community's own members (VTI-NTF-075).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vta_sdk::notifications::{KIND_SCHEDULING_POLL, SCHEDULING_POLL_OPEN_WITH};
use vta_sdk::trust_tasks::TASK_NOTIFICATIONS_NOTIFY_0_1;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::polls::{self, Poll};
use crate::server::AppState;

const PREFIX: &str = "pnote:";

/// What the community told one member about one poll.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PollNotice {
    pub poll_id: String,
    /// The member's directory entry.
    pub entry_id: String,
    /// The membership identifier the latest revision went, or goes, to. An offering revision is
    /// re-addressed to the member's current identifier when sent; a withdrawal goes to the party
    /// an earlier revision went to.
    pub did: String,
    /// Unguessable and not descriptive.
    pub notification_id: String,
    /// The revision the member should hold.
    pub revision: u64,
    pub withdrawn: bool,
    /// The highest revision queued for delivery; 0 for none.
    pub queued_revision: u64,
}

fn key(poll: &str, entry: &str, nid: &str) -> String {
    format!("{PREFIX}{poll}:{entry}:{nid}")
}

async fn rows(ks: &KeyspaceHandle, prefix: &str) -> Result<Vec<PollNotice>, AppError> {
    let mut out = Vec::new();
    for (_, raw) in ks.prefix_iter_raw(prefix.as_bytes().to_vec()).await? {
        match serde_json::from_slice(&raw) {
            Ok(n) => out.push(n),
            Err(e) => tracing::warn!(error = %e, "a poll notice could not be read; skipped"),
        }
    }
    Ok(out)
}

async fn put(ks: &KeyspaceHandle, n: &PollNotice) -> Result<(), AppError> {
    ks.insert(key(&n.poll_id, &n.entry_id, &n.notification_id), n)
        .await
}

/// The notices sent for `poll`, for tests and the console.
///
/// # Errors
/// A store failure.
pub async fn notices_of(ks: &KeyspaceHandle, poll: &str) -> Result<Vec<PollNotice>, AppError> {
    rows(ks, &format!("{PREFIX}{poll}:")).await
}

/// The `notifications/notify/0.1` payload for `n` (VTI-NTF-075): the community as holder, the
/// poll's identifier, `vtc/events/polls/show/0.2` to open it, the member as audience — no
/// period, never relayable, and nothing else of the poll.
#[must_use]
pub fn payload(community: &str, n: &PollNotice) -> Value {
    json!({
        "notification": {
            "notificationId": n.notification_id,
            "revision": n.revision,
            "kind": KIND_SCHEDULING_POLL,
            "subject": {
                "heldBy": community,
                "id": n.poll_id,
                "openWith": SCHEDULING_POLL_OPEN_WITH,
            },
            "audience": n.did,
            "status": if n.withdrawn { "withdrawn" } else { "available" },
            "relayable": false,
        }
    })
}

/// Bring `notices` (the rows held for `poll`) into step with the members its audience admits
/// now (`admitted`: entry → membership identifier): new members are told while it takes
/// answers; members no longer admitted, and everyone once it closes, are withdrawn. Returns the
/// rows as they should now stand — new ones included — for [`settle`] to send and store.
#[must_use]
pub fn reconcile(
    poll: &Poll,
    now: DateTime<Utc>,
    notices: Vec<PollNotice>,
    admitted: &[(String, String)],
) -> Vec<PollNotice> {
    let open = poll.takes_answers(now);
    let mut out = Vec::with_capacity(notices.len());
    let mut told = std::collections::BTreeSet::new();
    for mut n in notices {
        if !n.withdrawn {
            told.insert(n.entry_id.clone());
            match admitted.iter().find(|(e, _)| *e == n.entry_id) {
                // Still admitted while it takes answers: offer it to their identifier now.
                Some((_, did)) if open => {
                    if n.did != *did && n.queued_revision < n.revision {
                        n.did.clone_from(did);
                    }
                }
                // Closed, or no longer in its audience: withdrawn (VTI-EVT-274).
                _ => {
                    n.revision += 1;
                    n.withdrawn = true;
                }
            }
        }
        out.push(n);
    }
    if open {
        for (entry, did) in admitted {
            if told.contains(entry) {
                continue;
            }
            out.push(PollNotice {
                poll_id: poll.poll_id.clone(),
                entry_id: entry.clone(),
                did: did.clone(),
                notification_id: format!("ntf-{}", uuid::Uuid::new_v4().simple()),
                revision: 1,
                withdrawn: false,
                queued_revision: 0,
            });
        }
    }
    out
}

/// One pass of the one sender (module docs). A revision that could not be queued is logged and
/// tried again on the next pass.
///
/// # Errors
/// A store failure.
pub async fn settle(state: &AppState, now: DateTime<Utc>) -> Result<(), AppError> {
    let Some(community) = crate::notifications::own_did(state).await else {
        return Ok(());
    };
    let ks = &state.events_ks;
    let schema = crate::directory::fields::schema(state.directory.ks()).await?;
    let mut subjects = None;
    for poll in polls::all(ks).await? {
        let held = notices_of(ks, &poll.poll_id).await?;
        let open = poll.takes_answers(now);
        if !open && held.is_empty() {
            continue;
        }
        let admitted: Vec<(String, String)> = if open {
            if subjects.is_none() {
                subjects = Some(crate::directory::read::subjects(state).await?);
            }
            subjects
                .as_deref()
                .unwrap_or_default()
                .iter()
                .filter(|s| s.active && super::audience_admits(&poll.audience, s, &schema))
                .map(|s| (s.card.entry_id.clone(), s.card.did.clone()))
                .collect()
        } else {
            Vec::new()
        };
        let before: std::collections::BTreeMap<String, PollNotice> = held
            .iter()
            .map(|n| (n.notification_id.clone(), n.clone()))
            .collect();
        for mut n in reconcile(&poll, now, held, &admitted) {
            let k = key(&n.poll_id, &n.entry_id, &n.notification_id);
            // A withdrawal of what was never queued: nothing was told, so nothing is sent.
            if n.withdrawn && n.queued_revision == 0 {
                ks.remove(k).await?;
                continue;
            }
            if n.queued_revision >= n.revision {
                if n.withdrawn {
                    // A withdrawal queued is the last this row sends.
                    ks.remove(k).await?;
                } else if before.get(&n.notification_id) != Some(&n) {
                    put(ks, &n).await?;
                }
                continue;
            }
            // Recorded before it is sent (remote first).
            if before.get(&n.notification_id) != Some(&n) {
                put(ks, &n).await?;
            }
            if let Err(e) = crate::notifications::push_signed(
                state,
                &n.did,
                TASK_NOTIFICATIONS_NOTIFY_0_1,
                payload(&community, &n),
                // An offer is worth delivering until the poll closes; a withdrawal for an hour.
                if n.withdrawn {
                    std::time::Duration::from_secs(3600)
                } else {
                    crate::notifications::deliver_by(
                        poll.closes_at,
                        now,
                        std::time::Duration::from_secs(24 * 3600),
                    )
                },
            )
            .await
            {
                tracing::warn!(poll = %n.poll_id, error = %e, "a scheduling poll notification could not be queued; the next pass tries again");
                continue;
            }
            n.queued_revision = n.revision;
            if n.withdrawn {
                ks.remove(k).await?;
            } else {
                put(ks, &n).await?;
            }
            tracing::info!(
                poll = %n.poll_id,
                revision = n.revision,
                withdrawn = n.withdrawn,
                "scheduling poll notification queued for a member"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::community_events::polls::Voters;
    use chrono::Duration;

    fn poll() -> Poll {
        Poll {
            poll_id: "pol_AGM2026TimesPoll01".into(),
            calendar_id: "cal_x".into(),
            kind: None,
            title: "AGM".into(),
            description: None,
            slots: vec![json!({"slotId": "sat-5", "when": {}})],
            audience: json!({"scope": "members"}),
            voters: Voters::Hidden,
            closes_at: None,
            closed: false,
            chosen_slot_id: None,
            event_id: None,
            created_at: Utc::now(),
            created_by: "did:example:mary".into(),
            closed_at: None,
            kept_counts: None,
        }
    }

    fn admitted(entries: &[&str]) -> Vec<(String, String)> {
        entries
            .iter()
            .map(|e| ((*e).to_string(), format!("did:key:z{e}")))
            .collect()
    }

    /// VTI-NTF-075: the notification names the community, the poll and the task that opens it,
    /// the member as audience — no period, never relayable, nothing else of the poll
    /// (VTI-NTF-003).
    #[test]
    fn vti_ntf_075_the_payload_carries_only_the_reference() {
        let n = PollNotice {
            poll_id: "pol_AGM2026TimesPoll01".into(),
            entry_id: "dir_b".into(),
            did: "did:key:zMember".into(),
            notification_id: "ntf-1".into(),
            revision: 1,
            withdrawn: false,
            queued_revision: 0,
        };
        let v = payload("did:web:community.example", &n);
        let note = &v["notification"];
        assert_eq!(note["kind"], "schedulingPoll");
        assert_eq!(note["subject"]["heldBy"], "did:web:community.example");
        assert_eq!(note["subject"]["id"], "pol_AGM2026TimesPoll01");
        assert_eq!(
            note["subject"]["openWith"],
            "https://trusttasks.org/spec/vtc/events/polls/show/0.2"
        );
        assert_eq!(note["audience"], "did:key:zMember");
        assert_eq!(note["relayable"], false);
        assert!(note.get("validFrom").is_none() && note.get("validUntil").is_none());
        let keys: Vec<&String> = note.as_object().unwrap().keys().collect();
        assert_eq!(keys.len(), 7, "nothing else of the poll: {keys:?}");
        assert!(!vta_sdk::notifications::kind_may_be_relayed(
            KIND_SCHEDULING_POLL
        ));
        assert!(vta_sdk::notifications::is_recognised_kind(
            KIND_SCHEDULING_POLL
        ));
    }

    /// VTI-EVT-274: while the poll takes answers each admitted member is told once; a member who
    /// leaves the audience is withdrawn; closing withdraws everyone.
    #[test]
    fn vti_evt_274_told_while_open_withdrawn_on_close_or_leaving() {
        let now = Utc::now();
        let p = poll();
        let first = reconcile(&p, now, Vec::new(), &admitted(&["dir_a", "dir_b"]));
        assert_eq!(first.len(), 2);
        assert!(first.iter().all(|n| n.revision == 1 && !n.withdrawn));

        // Told again: nothing new for members already told.
        let mut sent = first.clone();
        for n in &mut sent {
            n.queued_revision = n.revision;
        }
        let again = reconcile(&p, now, sent.clone(), &admitted(&["dir_a", "dir_b"]));
        assert_eq!(again, sent);

        // dir_b leaves the audience: withdrawn at a higher revision, to the same party.
        let left = reconcile(&p, now, sent.clone(), &admitted(&["dir_a"]));
        let b = left.iter().find(|n| n.entry_id == "dir_b").unwrap();
        assert!(b.withdrawn);
        assert_eq!(b.revision, 2);
        assert_eq!(b.did, "did:key:zdir_b");

        // The poll passes `closesAt`: everyone is withdrawn, nobody new is told.
        let mut closed = p.clone();
        closed.closes_at = Some(now - Duration::minutes(1));
        let after = reconcile(&closed, now, sent, &admitted(&["dir_a", "dir_b", "dir_c"]));
        assert_eq!(after.len(), 2);
        assert!(after.iter().all(|n| n.withdrawn && n.revision == 2));
    }
}
