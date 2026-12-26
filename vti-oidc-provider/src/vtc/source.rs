//! What the provider needs from a VTC: two reads, and nothing else (note §2, §4).

use std::time::SystemTime;

/// One member, reduced to what admission uses. A roster's `label`,
/// `extensions`, credential ids and times are dropped by the source adapter
/// before they reach this type: they are never stored, logged or put in a
/// claim (note §2, §9).
#[derive(Clone, PartialEq, Eq)]
pub struct Member {
    /// The member's DID, as the VTC sent it.
    pub did: String,
    /// The community role on the wire (`member`, `moderator`, `custom:x`, ...).
    pub role: String,
    /// When the member joined. Kept by the VTC across a DID rotation (note §5).
    pub joined_at: SystemTime,
    /// The member's slot in the community status list. Kept across a rotation;
    /// `None` for a member added by hand rather than through the join flow.
    pub status_list_index: Option<u32>,
}

impl std::fmt::Debug for Member {
    /// The DID is a reference; the join time and the slot are not logged (note §9).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Member")
            .field("did", &self.did)
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

/// Why a read of the VTC failed. Every variant is "cannot tell", never "not a
/// member": only [`MemberSource::show`] answering `Ok(None)` is that (note §8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceError {
    /// The VTC refused the provider's own entry (removed, suspended, expired,
    /// or the role definition deleted). Logged as an error naming the entry.
    Denied(String),
    /// Anything else: timeout, transport error, malformed reply, no transport.
    Failed(String),
}

impl std::fmt::Display for SourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(why) => write!(f, "the VTC refused the provider's entry: {why}"),
            Self::Failed(why) => write!(f, "the VTC could not be read: {why}"),
        }
    }
}

impl std::error::Error for SourceError {}

/// The two reads. The test fake and [`crate::vtc::ClientSource`] implement it.
#[async_trait::async_trait]
pub trait MemberSource: Send + Sync {
    /// Every member, every page of the VTC's cursor followed. A walk that
    /// fails part-way is an `Err`, never a short list: the caller replaces its
    /// snapshot only with a complete one.
    async fn list(&self) -> Result<Vec<Member>, SourceError>;

    /// One member, live. `Ok(None)` is the VTC's declared `notFound`: a
    /// definite "no". Every other failure is an `Err`.
    async fn show(&self, did: &str) -> Result<Option<Member>, SourceError>;
}
