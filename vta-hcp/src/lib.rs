//! The VTA's Human Context Protocol (HCP) provider.
//!
//! HCP lives in the VTA, as this subsystem crate behind `vta-service`'s `hcp`
//! cargo feature, off by default; its wire types come from `vti-specs-hcp`
//! (`docs/05-design-notes/hcp.md`, §3 and §11 decision 1). The VTA is the HCP
//! Provider and Authorization Service (HCP 3.2.4, 3.2.5): it holds the grants,
//! the token hashes, the revocation tombstones, the held
//! `hcp/grants/request`s, the entries, the directives and the notice schedule,
//! under the `hcp_*` keyspaces `vta-keyspaces` names (§10).
//!
//! Like every subsystem crate it must not depend on `vta-service`, which
//! depends on it (`docs/05-design-notes/vta-service-decomposition.md`). It
//! reaches storage through `vti-common`'s keyspace handles, audit through
//! `vta-audit`'s chained sink, and key material not at all: the `subject.id`
//! and disclosure-`ref` secrets stay behind [`HcpKeys`], which `vta-service`
//! implements through its key custody (hcp.md §3, "reached only through key
//! custody").
//!
//! # The contract (task A2 of `docs/05-design-notes/hcp-tasks.md`)
//!
//! - [`provider`]: the [`HcpProvider`] trait, one method per served
//!   operation, and the request and outcome types around it. The spine
//!   (`vta-service/src/trust_tasks/hcp.rs`) calls it; the task modules
//!   (A3 `request`, A4 `entries`, A5 `revoke`/`notify`, A6
//!   `audit`/`disclosures`) implement its methods as leaf modules.
//! - [`ctx`]: [`HcpCtx`], everything an operation may touch, and
//!   [`RequestOrigin`], what the spine proved about the sender.
//! - [`error`]: [`HcpError`], and its one mapping to a declared wire code
//!   ([`HcpRefusal`]). Never `scope-denied` or `invalid-token`: those are HCP's
//!   HTTP names (HCP 5.5, 9.7), not codes on this wire (hcp.md §4.2, §11
//!   decision 20).
//! - [`check`]: the per-request check and [`VerifiedGrant`], the typestate
//!   only it can build (hcp.md §4.2, "One check, one door").
//! - [`token`]: opaque 256-bit access tokens, held [`zeroize::Zeroizing`] with a
//!   redacting `Debug`; only their SHA-256 is stored (hcp.md §4.2).
//! - [`model`]: the stored records (grants, tombstones, token rows, holds,
//!   client registrations, entries, notices).
//! - [`store`]: [`HcpStores`], the keyspace handles and the reads and writes
//!   over them.
//! - [`events`]: the HCP 8.1 event vocabulary as `hcp.*` `VtaOperation`
//!   dotted actions, and the one door through which every task records them
//!   (hcp.md §7).
//! - [`policy`]: the provider policy (lifetimes, caps, configured purposes).
//! - [`request`]: `hcp/grants/request`, the hold and the person's decision
//!   (A3).
//! - [`entries`], [`query`] and [`refs`]: `hcp/entries/create`, the lexical
//!   `hcp/entries/query`, and entry ids and grant-scoped `ref`s (A4).
//! - [`audit`], [`disclosures`] and [`cursor`]: `hcp/audit/read` and
//!   `hcp/disclosures/summary` over the HCP index, and their paging cursors
//!   (A6).
//! - [`directives`]: `hcp/directives/set`, and the directives a query
//!   result carries (A7).
//! - [`entry_ops`]: `hcp/entries/{get,revise,withdraw}`, an entry's version
//!   history and its withdrawal (H1).
//! - [`own_grant`] and [`shares`]: `hcp/grants/{read-own,relinquish}` and
//!   `hcp/shares/report` (H1).
//! - [`revoke`] and [`notify`]: `hcp/grants/revoke` and the revocation
//!   notice's record and end (A5).
//! - [`vta_provider`]: [`VtaHcp`], the real provider: each method calls its
//!   task module.
//! - [`stub`]: [`StubHcp`], fixture answers for every served task, kept as the
//!   clients' fakes and for tests; `vta-service` never installs it.
//!
//! # Requirements held here
//!
//! - HCP 6.2.2: a revoked, expired or unknown token answers `hcp:invalidToken`
//!   (`retryable: false`, the suite's `CONVENTIONS.md` §1).
//! - HCP 5.5, SPEC §8.2.1: outside the grant answers `permissionDenied` with
//!   one fixed message ([`error::PERMISSION_DENIED_MESSAGE`]).
//! - The suite's token binding (questions 22, 49, 53): the token's client must
//!   equal the transport sender and the proven `issuer`; a token-carrying
//!   request with no proof is refused.
//! - HCP 6.1.3, the suite's `hcp/grants/request` "Response":
//!   `tokenExpiresAt` equals the grant's `expiresAt`.
//! - VTI-AUD-003: audit before the state change, failing closed, except for
//!   revocation and its notices (HCP 6.2.1, 6.2.3).
//! - VTI-AUD-005: personal data in an audit row is referenced, not embedded.

pub mod audit;
pub mod check;
mod clock;
pub mod context_sources;
pub mod ctx;
pub mod cursor;
pub mod directives;
pub mod disclosures;
pub mod entries;
pub mod entry_governance;
pub mod entry_ops;
pub mod error;
pub mod events;
pub mod export;
pub mod grant_list;
pub mod import;
pub mod management;
pub mod management_client;
pub mod model;
pub mod notify;
pub mod own_grant;
pub mod policy;
pub mod provider;
pub mod query;
pub mod refs;
pub mod renew;
pub mod request;
pub mod revoke;
pub mod rules;
pub mod shares;
pub mod store;
pub mod stub;
pub mod token;
pub mod vc_evidence;
pub mod vc_status;
pub mod vta_provider;
pub mod withdrawals;

#[cfg(test)]
mod audit_members_tests;
#[cfg(test)]
mod audit_tests;
#[cfg(test)]
mod c9_tests;
#[cfg(test)]
mod directives_tests;
#[cfg(test)]
mod entries_tests;
#[cfg(test)]
mod entry_governance_tests;
#[cfg(test)]
mod entry_ops_tests;
#[cfg(test)]
mod export_tests;
#[cfg(test)]
mod grant_list_tests;
#[cfg(test)]
mod hcp_324c4ee_tests;
#[cfg(test)]
mod import_tests;
#[cfg(test)]
mod management_client_tests;
#[cfg(test)]
mod management_tests;
#[cfg(test)]
mod own_grant_tests;
#[cfg(test)]
mod request_tests;
#[cfg(test)]
mod revoke_tests;
#[cfg(test)]
mod rules_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vc_evidence_tests;
#[cfg(test)]
mod withdrawals_tests;

pub use check::{CategoryDemand, Demand, VerifiedGrant};
pub use ctx::{HcpCtx, HcpKeys, ManagementAuthority, RequestOrigin, Standing, Transport, Vid};
pub use error::{HcpError, HcpRefusal, RefusalCode};
pub use events::{HcpEvent, HcpEventKind};
pub use policy::HcpPolicy;
pub use provider::HcpProvider;
pub use store::HcpStores;
pub use stub::StubHcp;
pub use token::{AccessToken, TokenHash};
pub use vta_provider::VtaHcp;

/// The generated `hcp/*` 0.1 wire types this crate speaks, at the paths the
/// rest of the crate names them by.
pub mod wire {
    pub use vti_specs_hcp::hcp::audit::read::v0_1 as audit_read;
    /// `hcp/context-sources/get/0.1`: the person's HCP context, read.
    pub use vti_specs_hcp::hcp::context_sources::get::v0_1 as context_sources_get;
    /// `hcp/context-sources/set/0.1`: the Management Client names the person's
    /// HCP context and its prefix map.
    pub use vti_specs_hcp::hcp::context_sources::set::v0_1 as context_sources_set;
    pub use vti_specs_hcp::hcp::directives::list::v0_1 as directives_list;
    pub use vti_specs_hcp::hcp::directives::remove::v0_1 as directives_remove;
    pub use vti_specs_hcp::hcp::directives::set::v0_1 as directives_set;
    /// `hcp/disclosures/summary/0.1`, superseded by 0.2 and still served:
    /// only its response differs (no `notice`).
    pub use vti_specs_hcp::hcp::disclosures::summary::v0_1 as disclosures_summary_0_1;
    /// `hcp/disclosures/summary/0.2`: 0.1's summary, each revoked grant with
    /// its notice's delivery (`notice`).
    pub use vti_specs_hcp::hcp::disclosures::summary::v0_2 as disclosures_summary;
    /// `hcp/entries/confirm/0.1`: the person's decision on a version.
    pub use vti_specs_hcp::hcp::entries::confirm::v0_1 as entries_confirm;
    pub use vti_specs_hcp::hcp::entries::create::v0_1 as entries_create;
    /// `hcp/entries/create/0.2` (HCP at 324c4ee): `purpose` required, and the
    /// completion-only answer (HCP 5.6).
    pub use vti_specs_hcp::hcp::entries::create::v0_2 as entries_create_0_2;
    pub use vti_specs_hcp::hcp::entries::get::v0_1 as entries_get;
    /// `hcp/entries/get/0.2`: `accessToken` optional, for the Management
    /// Client's tokenless, DID-proven request by `entryId` (question 56).
    pub use vti_specs_hcp::hcp::entries::get::v0_2 as entries_get_0_2;
    /// `hcp/entries/get/0.3`: as 0.2, and the Management Client's tokenless
    /// read may omit `purpose` (question 60).
    pub use vti_specs_hcp::hcp::entries::get::v0_3 as entries_get_0_3;
    /// `hcp/entries/hard-delete/0.1`: the Management Client erases an entry.
    pub use vti_specs_hcp::hcp::entries::hard_delete::v0_1 as entries_hard_delete;
    pub use vti_specs_hcp::hcp::entries::query::v0_1 as entries_query;
    /// `hcp/entries/restrict-purposes/0.1`: the person narrows an entry's purposes.
    pub use vti_specs_hcp::hcp::entries::restrict_purposes::v0_1 as entries_restrict_purposes;
    pub use vti_specs_hcp::hcp::entries::revise::v0_1 as entries_revise;
    /// `hcp/entries/revise/0.2`, as `entries_get_0_2`.
    pub use vti_specs_hcp::hcp::entries::revise::v0_2 as entries_revise_0_2;
    /// `hcp/entries/revise/0.3`, as `entries_create_0_2`.
    pub use vti_specs_hcp::hcp::entries::revise::v0_3 as entries_revise_0_3;
    /// `hcp/entries/set-categories/0.1`: the person replaces an entry's categories.
    pub use vti_specs_hcp::hcp::entries::set_categories::v0_1 as entries_set_categories;
    pub use vti_specs_hcp::hcp::entries::withdraw::v0_1 as entries_withdraw;
    /// `hcp/entries/withdraw/0.2`, as `entries_get_0_2`.
    pub use vti_specs_hcp::hcp::entries::withdraw::v0_2 as entries_withdraw_0_2;
    /// `hcp/entries/withdraw/0.3`, as `entries_create_0_2`.
    pub use vti_specs_hcp::hcp::entries::withdraw::v0_3 as entries_withdraw_0_3;
    pub use vti_specs_hcp::hcp::export::v0_1 as export;
    /// `hcp/grants/elect/0.1`: the person's election of persistence.
    pub use vti_specs_hcp::hcp::grants::elect::v0_1 as grants_elect;
    pub use vti_specs_hcp::hcp::grants::list::v0_1 as grants_list;
    pub use vti_specs_hcp::hcp::grants::read_own::v0_1 as grants_read_own;
    pub use vti_specs_hcp::hcp::grants::relinquish::v0_1 as grants_relinquish;
    /// `hcp/grants/renew/0.1`: a new access token under a held grant.
    pub use vti_specs_hcp::hcp::grants::renew::v0_1 as grants_renew;
    /// `hcp/grants/request/0.1`, superseded by 0.2 and still served: only its
    /// response differs (no `election`).
    pub use vti_specs_hcp::hcp::grants::request::v0_1 as grants_request_0_1;
    /// `hcp/grants/request/0.2`, superseded by 0.3 and still served: only its
    /// refusal with no Management Client (`unavailable`) and its hint differ.
    pub use vti_specs_hcp::hcp::grants::request::v0_2 as grants_request_0_2;
    /// `hcp/grants/request/0.3`: the grant, the payload and the response,
    /// which says how a persistence election ended. Its request payload and
    /// grant are 0.1's; the crate stores and speaks them through this alias.
    pub use vti_specs_hcp::hcp::grants::request::v0_3 as grants_request;
    pub use vti_specs_hcp::hcp::grants::revoke::v0_1 as grants_revoke;
    pub use vti_specs_hcp::hcp::grants::revoked::v0_1 as grants_revoked;
    /// `hcp/import/0.1`: the Management Client loads an HCP export.
    pub use vti_specs_hcp::hcp::import::v0_1 as import;
    /// `hcp/import/0.2`: as 0.1, with the completion-only answer (HCP 5.6).
    pub use vti_specs_hcp::hcp::import::v0_2 as import_0_2;
    /// `hcp/management-client/get/0.3`: which Management Client is asked
    /// (0.1 with its DIDs bounded at 8,192 characters, trust-tasks-tf #1648).
    pub use vti_specs_hcp::hcp::management_client::get::v0_3 as management_client_get;
    /// `hcp/management-client/set/0.3`: name the Management Client.
    pub use vti_specs_hcp::hcp::management_client::set::v0_3 as management_client_set;
    pub use vti_specs_hcp::hcp::rules::list::v0_1 as rules_list;
    pub use vti_specs_hcp::hcp::rules::remove::v0_1 as rules_remove;
    pub use vti_specs_hcp::hcp::rules::set::v0_1 as rules_set;
    pub use vti_specs_hcp::hcp::shares::report::v0_1 as shares_report;
}
#[cfg(test)]
mod stored_forms_tests;
