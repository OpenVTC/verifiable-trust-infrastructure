//! Entry identifiers and grant-scoped `ref`s (task A4; hcp.md §6).
//!
//! Requirements: HCP 7.4 (a disclosure names its entry by a `ref` scoped to
//! the grant, never by the entry's stable `id`, so two grants cannot join
//! their copies on it); HCP 9.6 and the suite's `hcp/entries/create`
//! "Repeated requests" (a re-delivered create is answered with the original
//! `ref` and `version`).
//!
//! - [`disclosure_ref`]: the `ref` a grant's client sees for an entry, a keyed
//!   hash of (grant, entry) computed behind key custody
//!   ([`HcpKeys::disclosure_ref`](crate::HcpKeys::disclosure_ref)). The same
//!   entry under the same grant always has the same `ref`; under another grant
//!   it has another.
//! - [`entry_id_for_write`]: an entry's stable id, derived from who wrote it
//!   and the `id` of the document that wrote it, so a re-delivered document
//!   names the entry it already created. The id is never shown to a Context
//!   Client (HCP 7.4), so deriving it reveals nothing to one.

use sha2::{Digest, Sha256};

use crate::ctx::HcpCtx;
use crate::error::HcpError;
use crate::model::{EntryAuthorRecord, EntryId, GrantId};

/// The `ref` `grant`'s client sees for `entry` (HCP 7.4).
pub async fn disclosure_ref(
    ctx: &HcpCtx<'_>,
    grant: &GrantId,
    entry: &EntryId,
) -> Result<String, HcpError> {
    ctx.keys().disclosure_ref(grant, entry).await
}

/// The stable id of the entry `author` writes with the document `document_id`:
/// a `urn:uuid:` (a version-8, custom UUID) over the SHA-256 of the author's
/// identity and the document id. A write is keyed by its author as well as
/// its document, so one party cannot name, or collide with, another's entry
/// by reusing its document id.
#[must_use]
pub fn entry_id_for_write(author: &EntryAuthorRecord, document_id: &str) -> EntryId {
    let who = match author {
        EntryAuthorRecord::Person { admin } => format!("person\0{admin}"),
        EntryAuthorRecord::Client { client, .. } => format!("client\0{client}"),
    };
    let digest = Sha256::digest(format!("vti:hcp:entry\0{who}\0{document_id}"));
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    let id = uuid::Builder::from_custom_bytes(bytes).into_uuid();
    EntryId::new(format!("urn:uuid:{id}"))
}
