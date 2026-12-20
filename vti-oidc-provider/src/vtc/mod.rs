//! Admission from VTC membership (plan step 6; design note
//! `docs/05-design-notes/oidc-provider-vtc-admission.md`).
//!
//! The members of one community, and no one else, can sign in. The pieces:
//!
//! | Module | What |
//! |---|---|
//! | [`source`] | [`MemberSource`]: the two reads the provider needs (`members/list`, `members/show`) and what they return, reduced to what is used |
//! | [`adapter`] | [`ClientSource`]: the source over `vtc-client` (TSP, DIDComm or HTTPS, by what the VTC's DID advertises) |
//! | [`cache`] | [`MemberCache`]: the local member list that answers `known` and `standing`, and ages out |
//! | [`continuity`] | [`ContinuityStore`]: the ledger that keeps a member's `sub` across a rotation, and the operator's continuity file |
//! | [`members`] | [`VtcMembers`]: the [`Admission`](crate::admission::Admission) implementation, its refresh loop and readiness |

pub mod adapter;
pub mod cache;
pub mod continuity;
pub mod members;
pub mod source;

pub use adapter::{ClientSource, OnlineReport};
pub use cache::MemberCache;
pub use continuity::{ContinuityStore, load_continuity_file};
pub use members::{VtcMembers, VtcSettings};
pub use source::{Member, MemberSource, SourceError};

#[cfg(test)]
mod tests;
