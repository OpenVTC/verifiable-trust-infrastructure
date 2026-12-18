//! Registry of **issued** Invitation Credentials (VICs) — the durable record
//! the list + revoke operator surfaces read.
//!
//! One row per VIC `id`, recording its revocation status-list slot (so a revoke
//! can flip the right bit), the invitee, the granted role, who issued it, and
//! its revocation state. Stored in the `invitations` keyspace.
//!
//! This is the issuer-side counterpart to the redeemed-VIC ledger
//! ([`super::invitation_verify::ConsumedInvitation`], `consumed_invitations`):
//! one tracks invitations we *issued*, the other tracks invitations someone
//! *redeemed*.

use serde::{Deserialize, Serialize};
use std::time::SystemTime;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

const PREFIX: &[u8] = b"invitation:";

fn key(id: &str) -> Vec<u8> {
    let mut k = PREFIX.to_vec();
    k.extend_from_slice(id.as_bytes());
    k
}

/// A persisted record of one issued VIC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InvitationRecord {
    /// The VIC `id` (`urn:uuid:…`).
    pub id: String,
    /// The invited (subject) DID.
    pub subject_did: String,
    /// Revocation status-list slot this VIC occupies — the bit a revoke flips.
    pub slot: u32,
    /// The role the invitation grants on join, if any (`member` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// The operator DID that issued it.
    pub issued_by: String,
    /// When it was issued.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub issued_at: SystemTime,
    /// The VIC's `validUntil` (RFC3339), echoed for display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    /// When it was revoked, if it has been. `None` = live.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub revoked_at: Option<SystemTime>,
    /// The signed VIC, kept so `vtc/invitations/deliver` can offer it to the
    /// invitee later. Never listed: `vtc/invitations/list` builds its rows
    /// field by field. `None` for an invitation issued before delivery
    /// existed — those can only be reissued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<serde_json::Value>,
    /// The pre-authorized code of the live delivery offer, if one is out, so a
    /// newer delivery can withdraw it: at most one offer per invitation redeems.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offer_code: Option<String>,
}

impl InvitationRecord {
    /// Whether this invitation has been revoked.
    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }
}

/// Persist (or overwrite) an invitation record.
pub async fn store_invitation(
    ks: &KeyspaceHandle,
    record: &InvitationRecord,
) -> Result<(), AppError> {
    ks.insert(key(&record.id), record).await
}

/// Fetch one invitation record by VIC `id`.
pub async fn get_invitation(
    ks: &KeyspaceHandle,
    id: &str,
) -> Result<Option<InvitationRecord>, AppError> {
    ks.get::<InvitationRecord>(key(id)).await
}

/// List every issued invitation record (newest first).
pub async fn list_invitations(ks: &KeyspaceHandle) -> Result<Vec<InvitationRecord>, AppError> {
    let raw = ks.prefix_iter_raw(PREFIX.to_vec()).await?;
    let mut out: Vec<InvitationRecord> = Vec::with_capacity(raw.len());
    for (_k, v) in raw {
        match serde_json::from_slice::<InvitationRecord>(&v) {
            Ok(r) => out.push(r),
            Err(e) => tracing::warn!(error = %e, "skipping unparseable invitation row"),
        }
    }
    out.sort_by_key(|b| std::cmp::Reverse(b.issued_at));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    async fn ks() -> (tempfile::TempDir, Store, KeyspaceHandle) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap();
        let ks = store.keyspace("invitations").unwrap();
        (dir, store, ks)
    }

    fn rec(id: &str, at: &str) -> InvitationRecord {
        InvitationRecord {
            id: id.into(),
            subject_did: "did:key:zInvitee".into(),
            slot: 7,
            role: Some("moderator".into()),
            issued_by: "did:key:zAdmin".into(),
            issued_at: vti_rooms::clock::parse_rfc3339(at).unwrap(),
            valid_until: None,
            revoked_at: None,
            credential: None,
            offer_code: None,
        }
    }

    #[tokio::test]
    async fn round_trip_and_list_newest_first() {
        let (_d, _s, ks) = ks().await;
        store_invitation(&ks, &rec("urn:uuid:a", "2026-01-01T00:00:00Z"))
            .await
            .unwrap();
        store_invitation(&ks, &rec("urn:uuid:b", "2026-02-01T00:00:00Z"))
            .await
            .unwrap();

        let got = get_invitation(&ks, "urn:uuid:a").await.unwrap().unwrap();
        assert_eq!(got.slot, 7);
        assert!(!got.is_revoked());

        let all = list_invitations(&ks).await.unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id, "urn:uuid:b", "newest first");
    }
}

#[cfg(test)]
mod chrono_fixtures {
    use super::*;

    /// Reads `json` as chrono wrote it and writes it back: it must come out unchanged.
    fn round_trips<T: serde::Serialize + serde::de::DeserializeOwned>(json: &str) {
        let parsed: T = serde_json::from_str(json).expect(json);
        assert_eq!(serde_json::to_string(&parsed).unwrap(), json);
    }

    #[test]
    fn a_stored_invitation_written_by_chrono_round_trips() {
        round_trips::<InvitationRecord>(
            r#"{"id":"inv-1","subjectDid":"did:key:zSub","slot":2,"issuedBy":"did:key:zAdmin","issuedAt":"2026-01-01T00:00:00Z","validUntil":"2026-02-01T00:00:00Z","revokedAt":"2026-01-15T10:20:30.123Z"}"#,
        );
        round_trips::<InvitationRecord>(
            r#"{"id":"inv-2","subjectDid":"did:key:zSub","slot":0,"role":"member","issuedBy":"did:key:zAdmin","issuedAt":"2026-01-01T00:00:00.123456789Z"}"#,
        );
    }
}
