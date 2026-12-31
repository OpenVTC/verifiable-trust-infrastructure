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
//!   (`hcp/entries/{query,create,get,revise,withdraw}`, `hcp/shares/report`,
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
//! (HCP 13.6). A refusal that says the grant is gone (revoked, expired, past
//! its renewal horizon, or no grant of this client) ends the handle. Any other
//! is [`HcpError::PutOff`]: the handle and its kept record stay, nothing is
//! served, and a later call asks the VTA again once the wait is over. The check
//! of a grant kept across a restart follows the same rule.
//!
//! A host asks for one with [`HcpClient::request_access_persistent`] (or
//! [`asking_persistence`] on any request payload): `grantType: persistent`.
//! The person's VTA offers persistence only after they approve, and the grant
//! is persistent only if they elect it; one not elected is a temporary grant,
//! kept and ended like any other ([`GrantInfo::persistent`] says which).
//!
//! # Revocation notices
//!
//! The VTA pushes a signed `hcp/grants/revoked` to the client when the person
//! revokes a grant, and repeats it until acknowledged (hcp.md §8). The client's
//! listener verifies it came from the VTA, forgets the grant's token once per
//! `noticeId` ([`NoticeLog`]), answers every attempt with the empty
//! `#response`, and then tells the host ([`HcpObserver`]).
//!
//! # Surviving a restart
//!
//! Given a [`GrantStore`] ([`HcpConfig::with_grant_store`]), the client keeps
//! each grant in `vta-sdk`'s sealed-record store, written before the grant is
//! reported as granted, and [`HcpClient::restore_grants`] takes them back in a
//! new client: a temporary grant is used again until it expires, but only
//! after the VTA has answered under it (`hcp/grants/read-own`), so a
//! revocation made while the client was down ends the handle. A persistent
//! grant's record holds no token; the client's key renews it. On a plaintext
//! file backend nothing is written without a seal key, and after a restart
//! the person connects again.
//!
//! # One-scan starts
//!
//! A site can start without sending a request first
//! (`hcp/grants/fetch-request/0.1`, `hcp/grants/issued/0.1`; [`one_scan`]):
//!
//! 1. It runs as a fresh `did:peer:2` held in memory, whose one TSP service
//!    names the VTA's mediator ([`ClientSecrets::mint_site_for`]).
//! 2. [`HcpClient::offer_by_code`] opens the session, then answers the code to
//!    show ([`FetchCode`]).
//! 3. When the person scans it, their VTA fetches the request; the client
//!    checks the fetch and hands the signed request over, on the offer's one
//!    thread (again, if the VTA fetches again while the code is valid).
//! 4. When the person approves, the VTA pushes the grant; the client checks
//!    it, **records it, and only then acknowledges it**, so a lost
//!    acknowledgement never loses a grant ([`HcpClient::wait_for_pushed_grant`]
//!    waits for it, bounded).
//!
//! The pushed grant is an ordinary handle, used with [`HcpClient::query`],
//! [`HcpClient::read_grant`], [`HcpClient::relinquish`] and the rest.
//!
//! **Not proven live.** Three things the code cannot settle are untested
//! against a real VTA and mediator: the mediator accepting a TSP sign-in from
//! a `did:peer`; the TSP layer accepting the VTA's relationship invite to a
//! `did:peer`; and the VTA resolving `did:peer:2` for TSP and for proofs.

mod client;
mod config;
pub mod connect_scan;
mod error;
mod grants;
pub mod host_rules;
mod observe;
pub mod one_scan;
pub mod open_scan;
mod token;
pub mod uris;
mod wire;

pub use client::{Answer, GrantInfo, GrantStatus, HcpClient, Offer, QueryArgs, asking_persistence};
pub use config::{ClientSecrets, HcpConfig, session_key};
pub use connect_scan::ConnectScan;
pub use error::{EndReason, HcpError, Operation, RefusalDetail};
pub use grants::{GrantRecord, GrantStore, GrantStoreError};
pub use observe::{HcpEvent, HcpObserver, MemNoticeLog, NoticeLog};
pub use one_scan::FetchCode;
pub use open_scan::{GrantStoreFor, OpenHost, OpenOffer, OpenRequest, OpenStatus};
pub use token::scrub;
pub use uris::{
    ENTRIES_CREATE, ENTRIES_GET, ENTRIES_REVISE, ENTRIES_WITHDRAW, FETCH_REQUEST, GRANTS_READ_OWN,
    GRANTS_RELINQUISH, ISSUED, QUERY, RENEW, REQUEST, REVOKED, SHARES_REPORT, VTA_ANSWER,
};
pub use wire::{HcpWire, Leg, choose_leg};

/// The `vta-sdk` this crate's API is written in (`SessionStore`, `VtaError`,
/// `SessionHub`), so a host names the same version. This crate's minor moves
/// whenever the `vta-sdk` floor's minor does.
pub use vta_sdk;
