//! The `bookingHost` notification to a team page's invitee (VTI-BKG-068, VTI-NTF-069).
//!
//! # Remote first, one sender
//!
//! Each invitation is told by a notification of its own: a row (`bknote:<pageId>:<entryId>:
//! <notificationId>` in the events keyspace, backed up with the page) holding the `notificationId`,
//! the revision the invitee should hold, whether it is withdrawn and the revision last queued.
//! The row is written **before** anything is sent; [`settle`], run by the events sweeper every
//! minute and kicked on every change, is the only sender, queuing on the durable member push
//! (VTI-NTF-020). A crash between the push and recording it queues the same revision again,
//! which the invitee holds as one notification (VTI-NTF-021, VTI-NTF-022).
//!
//! - **Invited** ([`invite`]): a page created naming the member, or the owner's `invite`, makes
//!   a row at revision 1, `available` (VTI-BKG-068).
//! - **Withdrawn** ([`withdraw`]): the owner removes an invitee who had not accepted, the page is
//!   deleted, or the invitee stops being an active member before accepting — a higher revision,
//!   `withdrawn`, to the same party (VTI-BKG-068, VTI-NTF-024). [`settle`] also withdraws one
//!   whose invitee it finds no longer active.
//! - **Lapsed** ([`lapse`]): the member accepts or leaves; nothing is withdrawn (VTI-NTF-069) —
//!   the row is dropped, so a revision not yet queued is never sent.
//!
//! The notification carries only the reference — the community, the page's identifier and the
//! task that opens it, with the invitee as audience — never the page's owner, meeting types,
//! mode or other hosts (VTI-NTF-003). It states no period and is never relayed.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vta_sdk::notifications::{BOOKING_HOST_OPEN_WITH, KIND_BOOKING_HOST};
use vta_sdk::trust_tasks::TASK_NOTIFICATIONS_NOTIFY_0_1;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::Standing;
use crate::server::AppState;

const PREFIX: &str = "bknote:";

/// What the community told one invitee about one invitation to host a page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostNotice {
    pub page_id: String,
    /// The invitee's directory entry.
    pub entry_id: String,
    /// The membership identifier the latest revision went, or goes, to. An offering revision is
    /// re-addressed to the invitee's current identifier when sent; a withdrawal goes to the
    /// party an earlier revision went to.
    pub did: String,
    /// Unguessable and not descriptive.
    pub notification_id: String,
    /// The revision the invitee should hold.
    pub revision: u64,
    pub withdrawn: bool,
    /// The highest revision queued for delivery; 0 for none.
    pub queued_revision: u64,
}

fn key(page: &str, entry: &str, nid: &str) -> String {
    format!("{PREFIX}{page}:{entry}:{nid}")
}

async fn rows(ks: &KeyspaceHandle, prefix: &str) -> Result<Vec<HostNotice>, AppError> {
    let mut out = Vec::new();
    for (_, raw) in ks.prefix_iter_raw(prefix.as_bytes().to_vec()).await? {
        match serde_json::from_slice(&raw) {
            Ok(n) => out.push(n),
            Err(e) => {
                tracing::warn!(error = %e, "a booking host notice could not be read; skipped")
            }
        }
    }
    Ok(out)
}

async fn put(ks: &KeyspaceHandle, n: &HostNotice) -> Result<(), AppError> {
    ks.insert(key(&n.page_id, &n.entry_id, &n.notification_id), n)
        .await
}

/// The notices for `entry` on `page`, for tests and the console.
///
/// # Errors
/// A store failure.
pub async fn notices_for(
    ks: &KeyspaceHandle,
    page: &str,
    entry: &str,
) -> Result<Vec<HostNotice>, AppError> {
    rows(ks, &format!("{PREFIX}{page}:{entry}:")).await
}

/// Record a notification at revision 1 for each of `invitees` (entry, membership identifier)
/// newly named on `page` (VTI-BKG-068). Sent by [`settle`].
///
/// # Errors
/// A store failure.
pub async fn invite(
    ks: &KeyspaceHandle,
    page: &str,
    invitees: &[(String, String)],
) -> Result<(), AppError> {
    for (entry, did) in invitees {
        put(
            ks,
            &HostNotice {
                page_id: page.to_string(),
                entry_id: entry.clone(),
                did: did.clone(),
                notification_id: format!("ntf-{}", uuid::Uuid::new_v4().simple()),
                revision: 1,
                withdrawn: false,
                queued_revision: 0,
            },
        )
        .await?;
    }
    crate::community_events::kick();
    Ok(())
}

/// Withdraw every notification still offering `page` to `entry` (VTI-BKG-068): a higher
/// revision, `withdrawn`. [`settle`] sends it — or, for one never queued, drops it: nothing
/// was told.
///
/// # Errors
/// A store failure.
pub async fn withdraw(ks: &KeyspaceHandle, page: &str, entry: &str) -> Result<(), AppError> {
    for mut n in notices_for(ks, page, entry).await? {
        if n.withdrawn {
            continue;
        }
        n.revision += 1;
        n.withdrawn = true;
        put(ks, &n).await?;
    }
    crate::community_events::kick();
    Ok(())
}

/// Withdraw the notifications of every invitee of `page` who has not accepted, as the page goes
/// (VTI-BKG-068).
///
/// # Errors
/// A store failure.
pub async fn withdraw_page(ks: &KeyspaceHandle, page: &super::Page) -> Result<(), AppError> {
    for h in page.team.iter().flat_map(|t| &t.hosts) {
        if h.accepted_at.is_none() {
            withdraw(ks, &page.page_id, &h.entry_id).await?;
        }
    }
    Ok(())
}

/// The invitation lapsed — the member accepted or left (VTI-NTF-069): drop every notification
/// still offering it, withdrawing nothing.
///
/// # Errors
/// A store failure.
pub async fn lapse(ks: &KeyspaceHandle, page: &str, entry: &str) -> Result<(), AppError> {
    for n in notices_for(ks, page, entry).await? {
        if !n.withdrawn {
            ks.remove(key(&n.page_id, &n.entry_id, &n.notification_id))
                .await?;
        }
    }
    Ok(())
}

/// The `notifications/notify/0.1` payload for `n` (VTI-NTF-069): the community as holder, the
/// page's identifier, `vtc/booking/pages/show/0.2` to open it, the invitee as audience — no
/// period, never relayable, and nothing else of the page.
#[must_use]
pub fn payload(community: &str, n: &HostNotice) -> Value {
    json!({
        "notification": {
            "notificationId": n.notification_id,
            "revision": n.revision,
            "kind": KIND_BOOKING_HOST,
            "subject": {
                "heldBy": community,
                "id": n.page_id,
                "openWith": BOOKING_HOST_OPEN_WITH,
            },
            "audience": n.did,
            "status": if n.withdrawn { "withdrawn" } else { "available" },
            "relayable": false,
        }
    })
}

/// The invitee's current membership identifier, when they are still an active member.
async fn active_did(state: &AppState, entry: &str) -> Result<Option<String>, AppError> {
    Ok(crate::directory::read::subject_by_entry(state, entry)
        .await?
        .filter(|s| s.active)
        .map(|s| s.card.did))
}

/// One pass of the one sender (module docs). A revision that could not be queued is logged and
/// tried again on the next pass.
///
/// # Errors
/// A store failure.
pub async fn settle(state: &AppState) -> Result<(), AppError> {
    let Some(community) = crate::notifications::own_did(state).await else {
        return Ok(());
    };
    let ks = &state.events_ks;
    for mut n in rows(ks, PREFIX).await? {
        let k = key(&n.page_id, &n.entry_id, &n.notification_id);
        if !n.withdrawn {
            let standing = super::get_page(ks, &n.page_id)
                .await?
                .and_then(|p| p.standing(&n.entry_id));
            let current = active_did(state, &n.entry_id).await?;
            match (standing, current) {
                // Still invited, still an active member: offer it to their identifier now.
                (Some(Standing::Invited), Some(did)) => {
                    if n.did != did && n.queued_revision < n.revision {
                        n.did = did;
                    }
                }
                // Accepted: the invitation lapsed (VTI-NTF-069).
                (Some(Standing::Accepted | Standing::Owner), _) => {
                    ks.remove(k).await?;
                    continue;
                }
                // The page is gone, they are no longer named, or no longer an active member
                // before accepting: withdrawn (VTI-BKG-068) — or, never told, forgotten.
                _ => {
                    n.revision += 1;
                    n.withdrawn = true;
                    put(ks, &n).await?;
                }
            }
        }
        // A withdrawal of what was never queued: nothing was told, so nothing is sent.
        if n.withdrawn && n.queued_revision == 0 {
            ks.remove(k).await?;
            continue;
        }
        if n.queued_revision >= n.revision {
            // A withdrawal queued is the last this row will send.
            if n.withdrawn {
                ks.remove(k).await?;
            }
            continue;
        }
        if let Err(e) = crate::notifications::push_signed(
            state,
            &n.did,
            TASK_NOTIFICATIONS_NOTIFY_0_1,
            payload(&community, &n),
            std::time::Duration::from_secs(24 * 3600),
        )
        .await
        {
            tracing::warn!(page = %n.page_id, error = %e, "a booking host notification could not be queued; the next pass tries again");
            continue;
        }
        n.queued_revision = n.revision;
        if n.withdrawn {
            ks.remove(k).await?;
        } else {
            put(ks, &n).await?;
        }
        tracing::info!(
            page = %n.page_id,
            revision = n.revision,
            withdrawn = n.withdrawn,
            "booking host notification queued for the invitee"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// VTI-NTF-069: the notification names the community, the page and the task that opens it,
    /// the invitee as audience — no period, never relayable, nothing else of the page
    /// (VTI-NTF-003).
    #[test]
    fn vti_ntf_069_the_payload_carries_only_the_reference() {
        let n = HostNotice {
            page_id: "bkp_A".into(),
            entry_id: "dir_b".into(),
            did: "did:key:zInvitee".into(),
            notification_id: "ntf-1".into(),
            revision: 1,
            withdrawn: false,
            queued_revision: 0,
        };
        let v = payload("did:web:community.example", &n);
        let note = &v["notification"];
        assert_eq!(note["kind"], "bookingHost");
        assert_eq!(note["subject"]["heldBy"], "did:web:community.example");
        assert_eq!(note["subject"]["id"], "bkp_A");
        assert_eq!(
            note["subject"]["openWith"],
            "https://trusttasks.org/spec/vtc/booking/pages/show/0.2"
        );
        assert_eq!(note["audience"], "did:key:zInvitee");
        assert_eq!(note["status"], "available");
        assert_eq!(note["relayable"], false);
        assert!(note.get("validFrom").is_none() && note.get("validUntil").is_none());
        let keys: Vec<&String> = note.as_object().unwrap().keys().collect();
        assert_eq!(keys.len(), 7, "nothing else of the page: {keys:?}");
        assert_eq!(
            payload(
                "c",
                &HostNotice {
                    withdrawn: true,
                    revision: 2,
                    ..n
                }
            )["notification"]["status"],
            "withdrawn"
        );
    }

    /// The registry: `bookingHost` is recognised and never relayed (VTI-NTF-069, Appendix G).
    #[test]
    fn vti_ntf_069_booking_host_is_never_relayed() {
        assert!(vta_sdk::notifications::is_recognised_kind(
            KIND_BOOKING_HOST
        ));
        assert!(!vta_sdk::notifications::kind_may_be_relayed(
            KIND_BOOKING_HOST
        ));
        assert!(vta_sdk::notifications::kind_may_be_relayed("event"));
    }
}
