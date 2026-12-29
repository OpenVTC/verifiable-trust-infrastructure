//! Whether an approver decides for itself, or for the caller that asks.
//!
//! An approver that holds the rights a change needs could make the change, and
//! its approval adds nothing to what it can do. One that was only granted
//! approve authority decides on what somebody else asks for, so it counts only
//! where the two entries are independent. They are not where
//!
//! - one of them made the other, at whatever distance, or could write it now;
//! - an entry that lacks the rights made both, at whatever distance;
//! - it is not known who made one of them: the entry named as its maker is no
//!   longer stored, or was made after it.
//!
//! The makers are followed up to the operator on the VTA's host, or to one that
//! holds the rights itself: it could make the change, so who made it decides
//! nothing more. A maker whose entry has moved to another DID is followed there.
//!
//! Where the maker was removed, the administrator recorded as the entry's writer
//! since, who took it over (VTI-ACL-075) or wrote it again, counts as its maker.

use vti_common::acl::{AclEntry, get_acl_entry};
use vti_common::auth::session::now_epoch;
use vti_common::store::KeyspaceHandle;

use super::standing_documents::same_identity;
use crate::error::AppError;

/// An entry and those that made it, directly or not.
pub(super) struct Origin {
    entries: Vec<AclEntry>,
    /// Whether all of them were found.
    known: bool,
}

impl Origin {
    pub(super) async fn of(
        acl_ks: &KeyspaceHandle,
        entry: &AclEntry,
        holds: impl Fn(&AclEntry) -> bool,
    ) -> Result<Self, AppError> {
        let all = vti_common::acl::list_acl_entries(acl_ks).await?;
        let mut origin = Self {
            entries: Vec::new(),
            known: true,
        };
        // Whether a line of makers ends where it may.
        let mut ends = false;
        let mut next = vec![entry.clone()];
        while let Some(entry) = next.pop() {
            if origin.has(&entry.did) {
                continue;
            }
            if !origin.entries.is_empty() && !entry.is_expired(now_epoch()) && holds(&entry) {
                ends = true;
                origin.entries.push(entry);
                continue;
            }
            // By the id recorded, which goes with an entry to another DID.
            let recorded = entry.writer_entry.as_deref();
            let mut writer = None;
            if let Some(id) = recorded {
                let mut writers = all.iter().filter(|e| e.entry_id.as_deref() == Some(id));
                writer = writers.next().filter(|_| writers.next().is_none());
                match writer {
                    Some(writer) => next.push(writer.clone()),
                    None => origin.known = false,
                }
            }
            let by = entry.created_by.as_str();
            if recorded.is_some() && entry.writer_subject.as_deref() == Some(by) {
                // The same entry.
            } else if !by.starts_with("did:") {
                ends = true;
            } else {
                match maker(acl_ks, by).await? {
                    // One made later is another entry than the one meant.
                    Some(maker) if maker.created_at <= entry.created_at => next.push(maker),
                    // Removed, and its writer since is known.
                    None if writer.is_some() => {}
                    _ => origin.known = false,
                }
            }
            origin.entries.push(entry);
        }
        origin.known &= ends;
        Ok(origin)
    }

    pub(super) fn has(&self, did: &str) -> bool {
        self.entries.iter().any(|e| same_identity(&e.did, did))
    }

    /// Whether every entry behind both `self` and `other` is one that `holds`
    /// the rights, and all of those behind either are known.
    pub(super) fn is_independent_of(
        &self,
        other: &Self,
        holds: impl Fn(&AclEntry) -> bool,
    ) -> bool {
        self.known && other.known && self.entries.iter().all(|e| !other.has(&e.did) || holds(e))
    }
}

/// The entry of `did`, or the one that was `did`'s and moved to another DID.
async fn maker(acl_ks: &KeyspaceHandle, did: &str) -> Result<Option<AclEntry>, AppError> {
    match get_acl_entry(acl_ks, did).await? {
        Some(entry) => Ok(Some(entry)),
        None => super::acl_move::moved_away(acl_ks, did).await,
    }
}
