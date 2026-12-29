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
//!   longer stored, or was made after it, or no line of makers leads back to
//!   the operator on the VTA's host.
//!
//! A maker whose entry has moved to another DID is followed there.

use vti_common::acl::{AclEntry, get_acl_entry};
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
    pub(super) async fn of(acl_ks: &KeyspaceHandle, entry: &AclEntry) -> Result<Self, AppError> {
        let all = vti_common::acl::list_acl_entries(acl_ks).await?;
        let mut origin = Self {
            entries: Vec::new(),
            known: true,
        };
        // Whether a line of makers ends at the host.
        let mut from_host = false;
        let mut next = vec![entry.clone()];
        while let Some(entry) = next.pop() {
            if origin.has(&entry.did) {
                continue;
            }
            // By the id recorded, which goes with an entry to another DID.
            let recorded = entry.writer_entry.as_deref();
            if let Some(id) = recorded {
                let mut writers = all.iter().filter(|e| e.entry_id.as_deref() == Some(id));
                match (writers.next(), writers.next()) {
                    (Some(writer), None) => next.push(writer.clone()),
                    _ => origin.known = false,
                }
            }
            let by = entry.created_by.as_str();
            if recorded.is_some() && entry.writer_subject.as_deref() == Some(by) {
                // The same entry.
            } else if !by.starts_with("did:") {
                from_host = true;
            } else {
                match maker(acl_ks, by).await? {
                    // One made later is another entry than the one meant.
                    Some(maker) if maker.created_at <= entry.created_at => next.push(maker),
                    _ => origin.known = false,
                }
            }
            origin.entries.push(entry);
        }
        origin.known &= from_host;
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
