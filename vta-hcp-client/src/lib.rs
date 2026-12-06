//! The Human Context Protocol **Context Client**: asks a person's VTA for a
//! grant, holds the access token, and reads and writes the person's context
//! under it — so nothing the client hands back carries the token (HCP 10.5;
//! `docs/05-design-notes/hcp.md` §4.2, §9.4).
//!
//! The provider side is `vta-hcp`; this is the other end. Shared by `vta-mcp`
//! (its `hcp_*` tools) and by hosts outside the workspace, such as the
//! `vta-agent-memory` Claude Code plugin, so each does not keep a copy.
//!
//! It started from `vta-mcp`'s HCP client and the one Brendan A. Miller and
//! Alberto Leon wrote for that plugin (OpenVTC/vta-agent-memory#72); see the
//! README's "Origin".
//!
//! # The token
//!
//! An HCP request under a grant carries the client's `accessToken`, a bearer
//! secret. This crate builds, signs and sends each `hcp/*` document itself,
//! keeps the token in the process, and gives its caller a **grant handle** in
//! its place.
//!
//! - The token is never in a return value: a grant response is stored and
//!   answered without its `accessToken`, and every answer is scrubbed of the
//!   member and of the token's text ([`scrub`]). Neither [`HcpEvent`] nor
//!   [`HcpError`] has anywhere to put one.
//! - The token is never logged: it has no `Debug` that prints it, and the
//!   copy this crate keeps is zeroed when dropped. The bytes the transport
//!   received and parsed it from are the SDK's and are not.
//! - The token never leaves for anywhere but the VTA: the only documents that
//!   carry it are the requests under a grant this crate signs and sends
//!   (`hcp/entries/{query,get,revise,withdraw}`, `hcp/shares/report`,
//!   `hcp/grants/{read-own,relinquish}`). A request that names its own token
//!   is refused before anything is sent.
//!
//! # Transport
//!
//! The client runs under an identity of its own ([`ClientSecrets`]: handed in,
//! or kept in a `vta-sdk` session store under `hcp:<vta_did>`), which holds no
//! ACL entry at the VTA (hcp.md §4.3). It opens one `vta-sdk` mediator session
//! and sends on the leg the VTA's DID document chooses by service `type`:
//! TSP > DIDComm ([`choose_leg`]). `hcp/*` is refused over REST, so a VTA
//! advertising neither is [`vta_sdk::error::VtaError::NoMatchingProtocol`],
//! never a downgrade. TSP rides the session's one socket; no second session is
//! opened for the DID. Reconnection is the session's.
//!
//! # Holds, and the one retry owner
//!
//! A first `hcp/grants/request` is held while the person decides: the VTA
//! answers `trust-task-next-step` with `continuation: resubmit` and
//! `hint.retryAfter`, read by `vta-sdk`'s [`NextStep`](vta_sdk::next_step::NextStep).
//! The client keeps the request's `threadId` and exact payload (the VTA matches
//! a resubmission on both) and resubmits on demand
//! ([`HcpClient::access_status`]) or by following the hold
//! ([`HcpClient::wait_for_grant`]) — never before `retryAfter`. Resubmission is
//! not a retry: it answers a reply that arrived. A transport failure is
//! returned ([`HcpError::NoAnswer`]), never resent: retry has one owner per
//! failure domain, and it is not here.
//!
//! # Persistent grants
//!
//! A persistent grant's token is short-lived (HCP 13.4): when it is about to
//! run out, the next request under the grant renews it first with
//! `hcp/grants/renew`, signed by the client's key and presenting no token
//! (HCP 13.6). A refused renewal ends the handle; every renewal refusal is
//! final.
//!
//! # Revocation notices
//!
//! The VTA pushes a signed `hcp/grants/revoked` to the client when the person
//! revokes a grant, and repeats it until acknowledged (hcp.md §8). The client's
//! listener verifies it came from the VTA, forgets the grant's token once per
//! `noticeId` ([`NoticeLog`]), answers every attempt with the empty
//! `#response`, and then tells the host ([`HcpObserver`]).

mod client;
mod config;
mod error;
mod observe;
mod token;
pub mod uris;
mod wire;

pub use client::{Answer, GrantInfo, GrantStatus, HcpClient, QueryArgs};
pub use config::{ClientSecrets, HcpConfig, session_key};
pub use error::{EndReason, HcpError, Operation};
pub use observe::{HcpEvent, HcpObserver, MemNoticeLog, NoticeLog};
pub use token::scrub;
pub use uris::{
    ENTRIES_GET, ENTRIES_REVISE, ENTRIES_WITHDRAW, GRANTS_READ_OWN, GRANTS_RELINQUISH, QUERY,
    RENEW, REQUEST, REVOKED, SHARES_REPORT,
};
pub use wire::{HcpWire, Leg, choose_leg};

/// The `vta-sdk` this crate's API is written in (`SessionStore`, `VtaError`,
/// `SessionHub`), so a host names the same version. This crate's minor moves
/// whenever the `vta-sdk` floor's minor does.
pub use vta_sdk;
