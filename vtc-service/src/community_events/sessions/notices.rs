//! The `eventSpeaker` notification to a party asked to speak (VTI-EVT-306, VTI-NTF-077).
//!
//! # Remote first, one sender
//!
//! Each request is told by one notification: a row (`spknote:<speakerId>` in the events
//! keyspace) holding the `notificationId`, the addressee, the revision the party should hold,
//! whether it is withdrawn and the revision last queued. The row is written **before** anything
//! is sent; [`settle`], run by the events sweeper every minute and kicked on every change, is the
//! only sender, queuing on the durable push (VTI-NTF-020). A crash between the push and recording
//! it queues the same revision again, which the party holds as one notification.
//!
//! - **Asked** ([`ask`]): `speakers/appoint` makes a row at revision 1, `available`.
//! - **Withdrawn** ([`withdraw`]): the hosts end the request, or the session is removed, before
//!   the party answers — a higher revision, `withdrawn`, to the same party (VTI-EVT-306).
//! - **Lapsed** ([`forget`]): the party accepts or declines — their own requests — so nothing is
//!   withdrawn (VTI-NTF-077); the row is dropped, so a revision not yet queued is never sent.
//!
//! The notification carries only the reference — the community, the request's identifier and the
//! task that lists the requests made to an identifier, with the named identifier as audience —
//! never the event, the session, its title or its hosts (VTI-NTF-003). It states no period and is
//! never relayed.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vta_sdk::notifications::{EVENT_SPEAKER_OPEN_WITH, KIND_EVENT_SPEAKER};
use vta_sdk::trust_tasks::TASK_NOTIFICATIONS_NOTIFY_0_1;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::server::AppState;

const PREFIX: &str = "spknote:";

/// What the community told one party about one request to speak.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeakerNotice {
    pub speaker_id: String,
    /// The identifier the hosts named: the notification's audience and addressee.
    pub identifier: String,
    /// Unguessable and not descriptive.
    pub notification_id: String,
    /// The revision the party should hold.
    pub revision: u64,
    pub withdrawn: bool,
    /// The highest revision queued for delivery; 0 for none.
    pub queued_revision: u64,
}

fn key(speaker: &str) -> String {
    format!("{PREFIX}{speaker}")
}

/// The notice of one request, for tests and the console.
///
/// # Errors
/// A store failure.
pub async fn get(ks: &KeyspaceHandle, speaker: &str) -> Result<Option<SpeakerNotice>, AppError> {
    ks.get(key(speaker)).await
}

async fn put(ks: &KeyspaceHandle, n: &SpeakerNotice) -> Result<(), AppError> {
    ks.insert(key(&n.speaker_id), n).await
}

/// Record the notification of a new request at revision 1 (VTI-EVT-306). Sent by [`settle`].
///
/// # Errors
/// A store failure.
pub async fn ask(ks: &KeyspaceHandle, speaker: &str, identifier: &str) -> Result<(), AppError> {
    put(
        ks,
        &SpeakerNotice {
            speaker_id: speaker.to_string(),
            identifier: identifier.to_string(),
            notification_id: format!("ntf-{}", uuid::Uuid::new_v4().simple()),
            revision: 1,
            withdrawn: false,
            queued_revision: 0,
        },
    )
    .await?;
    crate::community_events::kick();
    Ok(())
}

/// Withdraw the notification of a request the party has not answered (VTI-EVT-306): a higher
/// revision, `withdrawn`. [`settle`] sends it — or, for one never queued, drops it: nothing was
/// told.
///
/// # Errors
/// A store failure.
pub async fn withdraw(ks: &KeyspaceHandle, speaker: &str) -> Result<(), AppError> {
    if let Some(mut n) = get(ks, speaker).await?
        && !n.withdrawn
    {
        n.revision += 1;
        n.withdrawn = true;
        put(ks, &n).await?;
        crate::community_events::kick();
    }
    Ok(())
}

/// The request was answered by the party — accepted or declined — so the notification lapses
/// (VTI-NTF-077): drop the row unless a withdrawal is still owed.
///
/// # Errors
/// A store failure.
pub async fn forget(ks: &KeyspaceHandle, speaker: &str) -> Result<(), AppError> {
    if let Some(n) = get(ks, speaker).await?
        && !n.withdrawn
    {
        ks.remove(key(speaker)).await?;
    }
    Ok(())
}

/// The `notifications/notify/0.1` payload for `n` (VTI-NTF-077): the community as holder, the
/// request's identifier, the task listing the requests made to an identifier to open it, the
/// named identifier as audience — no period, never relayable, nothing else of the request.
#[must_use]
pub fn payload(community: &str, n: &SpeakerNotice) -> Value {
    json!({
        "notification": {
            "notificationId": n.notification_id,
            "revision": n.revision,
            "kind": KIND_EVENT_SPEAKER,
            "subject": {
                "heldBy": community,
                "id": n.speaker_id,
                "openWith": EVENT_SPEAKER_OPEN_WITH,
            },
            "audience": n.identifier,
            "status": if n.withdrawn { "withdrawn" } else { "available" },
            "relayable": false,
        }
    })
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
    let mut all: Vec<SpeakerNotice> = Vec::new();
    for (_, raw) in ks.prefix_iter_raw(PREFIX.as_bytes().to_vec()).await? {
        match serde_json::from_slice(&raw) {
            Ok(n) => all.push(n),
            Err(e) => tracing::warn!(error = %e, "a speaker notice could not be read; skipped"),
        }
    }
    for mut n in all {
        let k = key(&n.speaker_id);
        // A withdrawal of what was never queued: nothing was told, so nothing is sent.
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
            &n.identifier,
            TASK_NOTIFICATIONS_NOTIFY_0_1,
            payload(&community, &n),
            std::time::Duration::from_secs(24 * 3600),
        )
        .await
        {
            tracing::warn!(speaker = %n.speaker_id, error = %e, "a speaker notification could not be queued; the next pass tries again");
            continue;
        }
        n.queued_revision = n.revision;
        if n.withdrawn {
            ks.remove(k).await?;
        } else {
            put(ks, &n).await?;
        }
        tracing::info!(
            speaker = %n.speaker_id,
            revision = n.revision,
            withdrawn = n.withdrawn,
            "speaker notification queued for the party"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// VTI-NTF-077: the notification names the community, the request and the task that lists
    /// an identifier's requests, the named identifier as audience — no period, never relayable,
    /// nothing else of the request (VTI-NTF-003).
    #[test]
    fn vti_ntf_077_the_payload_carries_only_the_reference() {
        let n = SpeakerNotice {
            speaker_id: "spk_AAAAAAAAAAAAAAAA".into(),
            identifier: "did:key:zSpeaker".into(),
            notification_id: "ntf-1".into(),
            revision: 1,
            withdrawn: false,
            queued_revision: 0,
        };
        let v = payload("did:web:community.example", &n);
        let note = &v["notification"];
        assert_eq!(note["kind"], "eventSpeaker");
        assert_eq!(note["subject"]["heldBy"], "did:web:community.example");
        assert_eq!(note["subject"]["id"], "spk_AAAAAAAAAAAAAAAA");
        assert_eq!(
            note["subject"]["openWith"],
            "https://trusttasks.org/spec/vtc/events/speakers/list/0.1"
        );
        assert_eq!(note["audience"], "did:key:zSpeaker");
        assert_eq!(note["status"], "available");
        assert_eq!(note["relayable"], false);
        let keys: Vec<&String> = note.as_object().unwrap().keys().collect();
        assert_eq!(keys.len(), 7, "nothing else of the request: {keys:?}");
        assert!(!vta_sdk::notifications::kind_may_be_relayed(
            KIND_EVENT_SPEAKER
        ));
        assert!(vta_sdk::notifications::is_recognised_kind(
            KIND_EVENT_SPEAKER
        ));
    }
}
