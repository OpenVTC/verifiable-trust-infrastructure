//! `POST /api/trust-tasks` — the VTA-side trust-task dispatcher.
//!
//! Mirrors `affinidi-webvh-service`'s `did-hosting-control` dispatcher
//! (`routes/trust_tasks.rs`) — body shape, error envelope, and routing
//! semantics are byte-equivalent.
//!
//! ## Module layout
//!
//! - [`helpers`]: shared wire-shape helpers (`parse_payload`,
//!   `reject_with`, `success_response`, `app_error_to_reject`, etc.)
//!   used by every slice's handler module. `pub(super)` only.
//! - One module per Phase 3 slice (`auth`, `acl`, `contexts`, `keys`,
//!   `seeds`, `audit`, `discovery`, …). Each module's handler
//!   functions are `pub(super) async fn handle_<op>(state, auth, doc)
//!   -> Response`. The dispatcher's match arms call them.
//! - The cross-crate URI parity harness lives in the test module
//!   below; it asserts every URI declared in `vta-sdk::trust_tasks`
//!   is either dispatched or on the `REST_ROUTED` allowlist.
//!
//! ## Adding a new URI
//!
//! 1. Add the `TASK_*` const to `vta-sdk::trust_tasks` and extend its
//!    `ALL_URIS` array.
//! 2. Add a `handle_*` function in the appropriate slice module
//!    (create a new one if no slice fits).
//! 3. Add one line to the [`dispatch_table!`] invocation: `TASK_* =>
//!    slice::handle_*`. That single declaration generates **both** the
//!    `dispatch_typed` match arm **and** the parity-harness entry — they
//!    can't drift, so there is no separate test array to update.
//!
//! ## Body-parse failures emit framework-conformant errors
//!
//! Like the webvh-service dispatcher, we accept the body as
//! `axum::body::Bytes` and parse to `TrustTask<Value>` by hand so a
//! malformed body produces a `trust-task-error` document (per
//! framework SPEC §8.5) instead of axum's plain-text 400 default.
//!
//! ## Why this is not `vti_trust_task_server::Spine::receive` (#2571)
//!
//! The answers are shared: every refusal and response is built by
//! `vti_trust_task_server::reject` (through the thin wrappers in [`helpers`],
//! which add only the VTA's upstream-failure mapping), as are the accepted-id
//! record and the freshness policy. The *pipeline* is not, deliberately, for
//! now — adopting `Spine::receive` through `SpineHooks` and a `Dispatcher`
//! cannot be done without changing behaviour, because the shared pipeline has
//! no place for what the VTA's does between arrival and answer:
//!
//! - **Who the caller is.** `Spine::receive` takes a body and a proven signer;
//!   the VTA authenticates by session (`AuthClaims` from a JWT, or a DIDComm /
//!   TSP sender resolved to a session) and dispatches every handler with those
//!   claims, including the zero-authority claim of a ceremony task and a
//!   counterparty notification.
//! - **What runs before the handler.** The PDP gate and DTTE consent
//!   (`policy_gate`, `consent_request`), the operation budgets charged after
//!   authentication and before the task runs (VTI-TRN-029, one per client DID
//!   and one for senders without standing), and the idempotency record with
//!   its abandoned-claim rules — none of which has a hook, and moving them into
//!   `before_proof`/`after_proof` would reorder them relative to the spine's
//!   own duplicate-id claim.
//! - **What comes back.** The VTA's outcome carries `restart` (a config change
//!   that applies on the next boot, fired only once the answer has left), the
//!   `wire_v0_2` edge transforms rewrite documents on the way in and out, and
//!   responses pass the response-schema conformance gate before signing.
//!
//! Each of those is a behaviour of the shared pipeline to design first (a hook
//! for session-bound claims, a pre-dispatch gate, an outcome extension), after
//! which this dispatcher can move onto it. Until then, a §7.2 or VTI-OPS rule
//! changed in `vti_trust_task_server::spine` must be checked against
//! `dispatch_trust_task_inner` / `dispatch_spine` here.

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use serde::Deserialize as _;
use serde_json::Value;
use trust_tasks_rs::TrustTask;

use crate::auth::AuthClaims;
use crate::auth::standing::{self, ClaimsSource};
use crate::clock;
use crate::error::AppError;
use crate::server::AppState;
use vti_common::trust_task::envelope::EnvelopeRole;

#[cfg(all(test, any(feature = "didcomm", feature = "tsp")))]
mod access_withdrawn_tests;
mod acl;
mod app_state;
#[cfg(feature = "tee")]
mod attestation;
mod audit;
#[cfg(test)]
mod audit_coverage;
#[allow(deprecated)] // still calls the proof verifier by its former name
pub(crate) mod auth;
mod backup;
/// The ceremony-task predicate + the zero-authority claim an unenrolled
/// approver is dispatched under. Shared by the PDP gate and every
/// intrinsic-sender transport, so the two gates in front of a handler cannot
/// disagree about what a ceremony task is.
pub(crate) mod ceremony;
mod config;
#[cfg(test)]
mod conformance;
mod consent;
mod consent_request;
mod context_secrets_v2;
mod contexts;
mod cred_vault;
pub(crate) mod credential_exchange;
mod credentials;
mod device;
mod did_resolve;
#[cfg(test)]
mod vault_sign_audit_tests;
pub use did_resolve::ResolveRateLimiter;
mod did_templates;
mod dids;
// Every build: the one door an attestation key signs through (VTI-VTA-009),
// for a did:webs identity in a build without did:webvh too, and the door
// level-2+ issuance goes through.
mod dids_attest;
#[cfg(feature = "webvh")]
mod dids_changes;
#[cfg(feature = "webvh")]
mod dids_create;
#[cfg(feature = "webvh")]
mod dids_keys;
#[cfg(feature = "webvh")]
mod dids_keys_add;
#[cfg(feature = "webvh")]
mod dids_keys_retire;
#[cfg(feature = "webvh")]
mod dids_keys_revoke;
#[cfg(feature = "webvh")]
mod dids_keys_rotate;
#[cfg(feature = "webvh")]
mod dids_posture;
mod dids_step_up;
#[cfg(feature = "webvh")]
mod dids_update;
#[cfg(feature = "webvh")]
mod dids_upgrade;
mod discovery;
mod entry_step_up;
#[cfg(test)]
mod error_code_census;
mod external;
/// The `hcp/*` tasks (feature `hcp`, docs/05-design-notes/hcp.md).
#[cfg(feature = "hcp")]
pub(crate) mod hcp;
mod health;
#[cfg(feature = "webvh")]
pub(crate) mod held_changes;
mod helpers;
mod idempotency;
mod key_names;
mod keys;
mod management;
mod memory;
mod messaging;
mod metrics;
pub mod operation_budget;
#[cfg(all(feature = "webvh", feature = "didcomm"))]
mod passkey_vms;
mod pcs;
pub mod pending_replies;
mod persona;
pub(crate) mod planner;
mod policy;
mod policy_gate;
#[cfg(test)]
mod produced_census;
// The VTA's own identity minted at level 2 at first-boot setup, booted
// (PQC step 9, slice 6).
#[cfg(all(test, feature = "setup"))]
mod own_level2_tests;
// Every Type URI this workspace serves, sends or names is a pinned version
// (`vti-specs`), or the gates that read the index fail open for it.
#[cfg(feature = "webvh")]
mod provision_integration;
pub(crate) mod received;
mod room_act;
mod room_catch_up;
pub(crate) mod room_changed;
mod room_did_bound;
mod room_group;
pub(crate) mod room_key_watch;
mod room_keys;
mod room_label;
pub(crate) mod room_list_delivery;
mod room_owner;
mod room_owner_group;
mod room_owner_retire;
mod room_owner_revoke;
mod room_profile;
mod room_read;
mod room_read_marker;
pub(crate) mod same_act;
#[cfg(test)]
mod same_act_census;
#[cfg(test)]
mod same_act_tests;
mod seeds;
// The source censuses' lexer (production text = the file less its test
// modules), one implementation shared by path with the `tests/it` censuses.
#[cfg(test)]
#[path = "../../tests/it/source_scan.rs"]
mod source_scan;
#[cfg(test)]
mod spec_pin_census;
mod strict_unspecced;
// No dispatched response carrying a token, secret or code member is kept in
// the duplicate-execution record unless it is listed as harmless.
#[cfg(test)]
mod response_record_census;
// `operations::protocol` — every service operation these handlers call — is
// `#[cfg(feature = "webvh")]`, because advertising a transport means editing
// the agent's did:webvh document. Without webvh there is no document to edit,
// so the whole family goes with it.
#[cfg(feature = "webvh")]
mod services;
mod task_consent;
pub(crate) mod transport;
// The step-up *ceremony*: minting an approve-request and consuming the
// approve-response that elevates a session. What decides a ceremony is needed
// is [`policy_gate`] and nothing else — the `RequireStepUp` extractor and its
// per-route op markers are gone with the config floors they read.
/// The member's calendar (`vta/calendar/*`, VTI-CAL-001 – 071).
mod calendar;
mod calendar_connectors;
/// `vta/collection/*` and what the VTA answers as a persona it collects for.
pub(crate) mod collection;
/// Finding a time with contacts (`vta/findtime/*`, VTI-PEV-050 – 063).
mod findtime;
/// Events hosted by a person (`vta/events/*`, VTI-PEV-001 – 043).
mod hosted_events;
mod hosted_invitations;
#[cfg(feature = "webvh")]
pub(crate) mod hosting_account;
mod invited_events;
pub(crate) mod notifications;
pub(crate) mod step_up;
pub(crate) use policy_gate::version_warnings;
#[cfg(test)]
mod told_invitees;
pub(crate) use step_up::wake_devices_in_context;
/// Where a REST route that does a Trust Task's work asks that task's gate.
#[cfg(feature = "webvh")]
pub(crate) mod rest_gate;
// The pre-dispatch gate's decision for a request the VTA makes itself on
// another's authority (`key_roles_auto_retire`, #3275 review M1).
// Used only by the auto-retire sweep, which is behind `webvh`.
#[cfg(feature = "webvh")]
pub(crate) use policy_gate::{ScheduledRefusal, decide_scheduled};
mod vault;
#[cfg(feature = "webs")]
mod webs;
#[cfg(feature = "webvh")]
pub(crate) mod webvh;
pub(crate) mod wire_v0_2;
mod witness;

/// The transport-neutral dispatch result — see [`helpers::TrustTaskOutcome`].
/// Re-exported so both transports (`routes`-mounted REST handler + DIDComm
/// `messaging::handlers::handle_trust_task`) can name `crate::trust_tasks::
/// TrustTaskOutcome`.
pub(crate) use context_secrets_v2::sweep_sealing_keys;
pub(crate) use helpers::TrustTaskOutcome;
/// The one `trust-task-error` version this service emits — named by the
/// transport tests that assert a refusal is one (Keyring VTI-27).
#[cfg(test)]
pub(crate) use helpers::framework_error_type_uri;
/// Used by the TSP binding, for a payload whose *carriage* is wrong while its
/// document would have parsed, and by [`dispatch_auth_family_from_peer`]. Gated
/// with these: without the gate a build with neither transport re-exports
/// something nothing uses, which is a `-D warnings` failure.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
pub(crate) use helpers::malformed_request_response;
use helpers::{body_parse_error_response, method_not_found, reject_with};
// Used unconditionally by the replay-dedup reject + `reject_trust_task`, not just
// the didcomm path — keep the import ungated (previously `#[cfg(feature =
// "didcomm")]`, which broke `--features rest` without `didcomm`).
use trust_tasks_rs::RejectReason;
use vti_trust_task_server::Acceptance;

/// URIs that the VTA exposes through dedicated unauth REST routes
/// rather than the authenticated `/api/trust-tasks` dispatcher.
///
/// The canonical list lives in the SDK
/// ([`vta_sdk::trust_tasks::REST_ROUTED_URIS`]) so the dispatcher's parity
/// harness and any generic client catalog (e.g. the `vta-mcp` `vta_call`
/// gateway, which advertises [`vta_sdk::trust_tasks::dispatch_routed_uris`])
/// can't drift. Passkey login lives in `routes::auth`; pre-session auth
/// (challenge/authenticate/refresh) is a family-owned dispatch on
/// `/trust-tasks` itself (`trust_tasks::auth::owns`/`dispatch_pre_session`),
/// checked ahead of this dispatcher's ACL gate rather than mounted as a
/// separate REST route.
#[allow(dead_code)] // consumed by the dispatcher's test-only parity harness
const REST_ROUTED: &[&str] = vta_sdk::trust_tasks::REST_ROUTED_URIS;

/// URIs that vta-sdk declares but the dispatcher may not wire in
/// every build because they depend on `vta-service` feature flags
/// (e.g. `webvh`, `didcomm`, `tee`).
///
/// When their feature is **on**, the [`dispatch_table!`] entry is compiled, so
/// `dispatched_uris()` lists them. When the feature is **off**, the entry's
/// `#[cfg(...)]` excludes it from both the match and the parity list — so only
/// this allowlist keeps the parity harness from failing on them.
///
/// Adding a URI here is a deliberate act: it says "this URI's
/// dispatch lives behind a feature flag and may be unreachable in
/// some builds, but the URI is canonically declared in vta-sdk."
///
/// All entries are unconditional (don't change per cfg). They're
/// just statements that the dispatcher knows about them.
#[allow(dead_code)]
// consumed by the dispatcher's test-only parity harness
// Names deprecated URIs on purpose: this VTA still serves them, and the census
// is what proves an entry has not outlived its handler.
const KNOWN_FEATURE_GATED_URIS: &[&str] = &[
    // Passkey-VMs slice — requires `webvh` + `didcomm` features. The
    // `dispatch_table!` entries list the same URIs and are tracked by the
    // parity harness when both features are on; this allowlist covers builds
    // where either feature is off.
    vta_sdk::trust_tasks::TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_1,
    vta_sdk::trust_tasks::TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_2,
    vta_sdk::trust_tasks::TASK_PASSKEY_VMS_ENROLL_SUBMIT_0_2,
    vta_sdk::trust_tasks::TASK_PASSKEY_VMS_LIST_0_1,
    vta_sdk::trust_tasks::TASK_PASSKEY_VMS_REVOKE_0_1,
    // Provision-integration — requires `webvh`.
    vta_sdk::trust_tasks::TASK_PROVISION_INTEGRATION_0_3,
    vta_sdk::trust_tasks::TASK_PROVISION_INTEGRATION_0_4,
    vta_sdk::trust_tasks::TASK_PROVISION_INTEGRATION_0_5,
    // The attestation slice — requires `tee`: the mnemonic export and the
    // three public reads.
    vta_sdk::trust_tasks::TASK_ATTESTATION_MNEMONIC_EXPORT_1_1,
    vta_sdk::trust_tasks::TASK_ATTESTATION_MNEMONIC_EXPORT_1_2,
    vta_sdk::trust_tasks::TASK_ATTESTATION_MNEMONIC_EXPORT_1_3,
    vta_sdk::trust_tasks::TASK_ATTESTATION_STATUS_0_1,
    vta_sdk::trust_tasks::TASK_ATTESTATION_REPORT_0_1,
    vta_sdk::trust_tasks::TASK_ATTESTATION_CONFIG_REPORT_0_1,
    vta_sdk::trust_tasks::TASK_ATTESTATION_MNEMONIC_STATUS_0_2,
    // WebVH-DID-lifecycle slice — requires `webvh`. The `dispatch_table!`
    // entries list the same URIs and are tracked by the parity harness when
    // `webvh` is on; this allowlist covers builds where `webvh` is off.
    vta_sdk::trust_tasks::TASK_WEBVH_SERVERS_LIST_1_0,
    vta_sdk::trust_tasks::TASK_WEBVH_SERVERS_REGISTER_1_0,
    vta_sdk::trust_tasks::TASK_WEBVH_SERVERS_REMOVE_1_0,
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_CREATE_1_2,
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_GET_1_0,
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_DELETE_1_0,
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_0,
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_1,
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_4,
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0,
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_5,
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_ROTATE_KEYS_1_1,
    // did:webs DIDs — requires `webs`.
    vta_sdk::trust_tasks::TASK_VTA_WEBS_DIDS_CREATE_0_1,
    vta_sdk::trust_tasks::TASK_VTA_WEBS_DIDS_CREATE_0_2,
    vta_sdk::trust_tasks::TASK_VTA_WEBS_DIDS_GET_0_1,
    vta_sdk::trust_tasks::TASK_VTA_WEBS_DIDS_UPDATE_0_1,
    vta_sdk::trust_tasks::TASK_VTA_WEBS_DIDS_ROTATE_KEYS_0_1,
    vta_sdk::trust_tasks::TASK_VTA_WEBS_DIDS_DELETE_0_1,
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_REGISTER_WITH_SERVER_1_0,
    vta_sdk::trust_tasks::TASK_WEBVH_AGENT_NAME_LIST_1_1,
    vta_sdk::trust_tasks::TASK_WEBVH_AGENT_NAME_CHECK_1_0,
    vta_sdk::trust_tasks::TASK_WEBVH_AGENT_NAME_SET_1_0,
    vta_sdk::trust_tasks::TASK_WEBVH_AGENT_NAME_REMOVE_1_0,
    vta_sdk::trust_tasks::TASK_WEBVH_AGENT_NAME_DISABLE_1_0,
    vta_sdk::trust_tasks::TASK_WEBVH_AGENT_NAME_ENABLE_1_0,
    // did-management Trust-Task spec URIs — declared in vta-sdk by
    // PR #139 ("PR 1 of N") as the shared vocabulary for the
    // cross-repo did-management migration (vta-sdk + vta-service +
    // affinidi-webvh-service all reference these). They are
    // **outbound producer URIs** — VTA's `webvh_host.rs` sends
    // requests with these URIs to did-hosting, then matches
    // `<uri>#response` on the way back. They are not consumed by any
    // vta-service inbound dispatcher arm, so the parity harness
    // treats them like the feature-gated URIs above (declared
    // canonically, intentionally not in `DISPATCHED_URIS`). Removing
    // an entry here without a corresponding dispatcher addition will
    // surface as a parity-harness failure pointing back at this list.
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_DID_REGISTER_0_1,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_DID_DELETE_0_1,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_DID_SET_STATE_0_1,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_DID_LIST_0_2,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_DID_INFO_0_1,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_DID_CHECK_NAME_0_1,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_DID_CHANGE_OWNER_0_1,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_DID_ROLLBACK_0_1,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_DID_PROBLEM_REPORT_0_1,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_DOMAIN_CREATE_0_1,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_DOMAIN_UPDATE_0_1,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_DOMAIN_SET_STATE_0_1,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_DOMAIN_PURGE_0_1,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_DOMAIN_SET_DEFAULT_0_1,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_DOMAIN_ASSIGN_0_1,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_DOMAIN_UNASSIGN_0_1,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_SERVER_REGISTER_0_2,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_SERVER_HEALTH_0_1,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_SERVER_STATS_SYNC_0_1,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_REGISTRY_ADMIN_REGISTER_0_2,
    vta_sdk::trust_tasks::TASK_DID_MANAGEMENT_REGISTRY_DEREGISTER_0_1,
    // The Human Context Protocol — requires `hcp` (docs/05-design-notes/hcp.md).
    // The served tasks are `dispatch_table!` entries under the feature.
    // `hcp/grants/revoked` is an outbound producer URI like the did-management
    // ones above: the VTA sends the notice and receives only its
    // acknowledgement (`hcp::handle_notice_answer`).
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_REQUEST_0_1,
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_REQUEST_0_2,
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_REQUEST_0_3,
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_ELECT_0_1,
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_RENEW_0_1,
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_REVOKE_0_1,
    // `hcp/grants/fetch-request` (leg A, from the Management Client); leg B,
    // to the site, is sent and never served.
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_FETCH_REQUEST_0_1,
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_FETCH_REQUEST_0_2,
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_REVOKED_0_1,
    // `hcp/grants/issued` is sent like the notice: the VTA pushes a grant to
    // the site whose request it fetched, and receives only its
    // acknowledgement (`hcp::handle_notice_answer`).
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_ISSUED_0_1,
    // `hcp/management-client/removal-notice` is sent like the notice: the VTA
    // tells each Management Client key of a removal, and receives only its
    // acknowledgement (`hcp::handle_notice_answer`).
    vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_1,
    vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_2,
    vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_3,
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_QUERY_0_1,
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_CREATE_0_1,
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_CREATE_0_2,
    vta_sdk::trust_tasks::TASK_HCP_AUDIT_READ_0_1,
    vta_sdk::trust_tasks::TASK_HCP_DISCLOSURES_SUMMARY_0_1,
    vta_sdk::trust_tasks::TASK_HCP_DISCLOSURES_SUMMARY_0_2,
    vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_GET_0_1,
    vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_GET_0_2,
    vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_GET_0_3,
    vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_SET_0_1,
    vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_SET_0_2,
    vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_SET_0_3,
    vta_sdk::trust_tasks::TASK_HCP_DIRECTIVES_SET_0_1,
    vta_sdk::trust_tasks::TASK_HCP_RULES_SET_0_1,
    vta_sdk::trust_tasks::TASK_HCP_RULES_LIST_0_1,
    vta_sdk::trust_tasks::TASK_HCP_RULES_REMOVE_0_1,
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_GET_0_1,
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_GET_0_2,
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_GET_0_3,
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_REVISE_0_1,
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_REVISE_0_2,
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_REVISE_0_3,
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_WITHDRAW_0_1,
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_WITHDRAW_0_2,
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_WITHDRAW_0_3,
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_READ_OWN_0_1,
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_RELINQUISH_0_1,
    vta_sdk::trust_tasks::TASK_HCP_SHARES_REPORT_0_1,
    vta_sdk::trust_tasks::TASK_HCP_EXPORT_0_1,
    vta_sdk::trust_tasks::TASK_HCP_IMPORT_0_1,
    vta_sdk::trust_tasks::TASK_HCP_IMPORT_0_2,
    vta_sdk::trust_tasks::TASK_HCP_EXPORT_INITIATE_0_1,
    vta_sdk::trust_tasks::TASK_HCP_IMPORT_INITIATE_0_1,
    vta_sdk::trust_tasks::TASK_HCP_TRANSFER_PUT_CHUNK_0_1,
    vta_sdk::trust_tasks::TASK_HCP_TRANSFER_GET_CHUNK_0_1,
    vta_sdk::trust_tasks::TASK_HCP_IMPORT_FINALIZE_0_1,
    vta_sdk::trust_tasks::TASK_HCP_TRANSFER_END_0_1,
    vta_sdk::trust_tasks::TASK_HCP_CONTEXT_SOURCES_SET_0_1,
    vta_sdk::trust_tasks::TASK_HCP_CONTEXT_SOURCES_GET_0_1,
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_HARD_DELETE_0_1,
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_CONFIRM_0_1,
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_SET_CATEGORIES_0_1,
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_RESTRICT_PURPOSES_0_1,
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_LIST_0_1,
    vta_sdk::trust_tasks::TASK_HCP_DIRECTIVES_LIST_0_1,
    vta_sdk::trust_tasks::TASK_HCP_DIRECTIVES_REMOVE_0_1,
];

/// URIs this dispatcher serves that the published Trust-Tasks registry does
/// NOT yet spec — the implementation→registry drift tracked by issue #854.
///
/// The forward parity harness below asserts every vta-sdk URI is served; the
/// reverse harness (`every_served_uri_has_a_published_spec_or_is_tracked_debt`)
/// asserts every *served* URI resolves in the published registry, using the
/// generated `vti_specs::schema_index` as the registry's vendored index
/// (the same source `validate_payload` consults at dispatch time, and the same
/// one the workspace-wide census in `vtc-service/tests/trust_task_manifest.rs`
/// checks against — that census counts per *family*; this list is per *URI*,
/// scoped to what this dispatcher actually serves).
///
/// Every entry is acknowledged debt with a disposition recorded in
/// `docs/05-design-notes/registry-drift-triage.md` (and the programme doc
/// `canonical-task-reduction.md`). The harness enforces monotonicity in both
/// directions: serving a NEW unspecced URI fails (add the spec upstream — do
/// not grow this list), and once a spec is published upstream the entry MUST
/// be removed (a stale entry also fails).
///
/// Tracking issue: OpenVTC/verifiable-trust-infrastructure#854.
#[allow(dead_code)] // consumed by the dispatcher's test-only parity harness
const UNSPECCED_DISPATCHED_URIS: &[&str] = &[
    // ─ vta/seeds/* — keep-and-spec under `vta/` (reduction plan §E).
    "https://trusttasks.org/spec/vta/seeds/list/1.0",
    "https://trusttasks.org/spec/vta/seeds/rotate/1.0",
    // ─ vta/audit retention pair — candidate `audit/retention/{show,update}`.
    "https://trusttasks.org/spec/vta/audit/get-retention/1.0",
    "https://trusttasks.org/spec/vta/audit/update-retention/1.0",
    // (`vta/discovery/capabilities/1.0` was here until #1043 retired the task;
    // its debt is discharged by deletion rather than by a spec. The management
    // singleton and all five of `vta/backup/*` left in the same way this
    // comment describes for the vault credentials family: specced upstream at
    // trustoverip/dtgwg-trust-tasks-tf#347, shipped in trust-tasks-rs 0.17.7,
    // so they now carry schemas and are validated on the spine like anything
    // else. The reduction plan's §D suggestion of a top-level `backup/*` was
    // not taken — the family is agent lifecycle, and `vta/` is where the rest
    // of it lives.)
    // (vta/attestation/{status,report} were here until
    // trustoverip/dtgwg-trust-tasks-tf#654 specified them, with config-report,
    // as `…/0.1`; trust-tasks-rs 0.23.2.)
    // ─ vta/webvh/** — two-ends-of-one-wire decision pending (plan §B).
    //   `dids/update` is published; the rest are not.
    // ─ Vault archival lifecycle (#540) — generalise with a store
    //   discriminator instead of publishing twelve (reduction plan §C).
    "https://trusttasks.org/spec/vault/archive/0.1",
    "https://trusttasks.org/spec/vault/unarchive/0.1",
    "https://trusttasks.org/spec/vault/restore/0.1",
    "https://trusttasks.org/spec/vault/purge/0.1",
    //   The eight `vault/credentials/*` entries that sat here are gone: the
    //   family was specified upstream (trust-tasks-tf#338) and shipped in
    //   trust-tasks-rs 0.17.4, so it has a published schema, a conformance
    //   witness, and payload validation on the dispatch spine. Debt discharged
    //   by specification rather than by deletion.
    // (keys/sign-jws/0.1 was here while the Agent Gateway integration carried a
    //  hand-written, `typ`-allow-listed body ahead of a spec. It was specified
    //  upstream and shipped in trust-tasks-rs 0.35, so the wire types are the
    //  generated ones and the spine validates the payload. Debt discharged by
    //  specification.)
];

/// A future on the heap, built by [`boxed_task`].
type BoxedFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// A dispatched handler's future, on the heap. See `dispatch_typed`.
type BoxedTask<'a> = BoxedFuture<'a, TrustTaskOutcome>;

/// Build a future in this function's frame, not the caller's, and put it on
/// the heap.
///
/// `#[inline(never)]` is the point: inlined, the future's temporary lands back
/// in the caller's frame, one slot per call site in a debug build (VTI-08). The
/// spine uses it for each handler's future and for the large futures it awaits
/// on the way to one, so a debug build's stack holds a pointer where it held a
/// state machine.
#[inline(never)]
fn boxed_task<'a, T, F>(make: impl FnOnce() -> F) -> BoxedFuture<'a, T>
where
    F: std::future::Future<Output = T> + Send + 'a,
{
    Box::pin(make())
}

/// Declarative Trust-Task dispatch table.
///
/// Each entry is `URI(s) => slice::handler`. From one list the macro generates
/// **both** [`dispatch_typed`]'s `match` arms **and** (test-only) the
/// `dispatched_uris()` parity list — so a handler and its parity entry are the
/// same declaration and cannot drift. Adding a slice is one line.
///
/// Supported per entry:
/// - `#[cfg(...)]` attributes (feature-gated arms contribute to the parity
///   list only when their cfg is active — mirrors the prior per-slice consts;
///   the URI must also sit in [`KNOWN_FEATURE_GATED_URIS`] for builds with the
///   feature off);
/// - `A | B => handler` for dual-accepted URIs sharing one handler.
///
/// Every handler has the uniform `(&AppState, &AuthClaims, TrustTask<Value>)
/// -> Response` signature; the dispatcher spine ([`dispatch_trust_task_core`])
/// keeps `validate_basic` + the 0.2 down/up-convert.
macro_rules! dispatch_table {
    (
        $(
            $(#[$meta:meta])*
            $($uri:path)|+ => $handler:path
                [ $se:ident $disc:ident $acts:literal ]
        ),+ $(,)?
    ) => {
        /// Type-dispatch over the inbound document's `type` URI; generated by
        /// [`dispatch_table!`]. Unknown URIs fall through to `method_not_found`,
        /// which answers `unsupportedVersion` naming the versions this VTA does
        /// serve when it knows the family, and `unsupported_type` when it does
        /// not.
        ///
        /// `#[allow(deprecated)]`: some arms still match a deprecated URI
        /// constant on purpose (a version kept for a peer outside this
        /// workspace).
        async fn dispatch_typed(
            state: &AppState,
            auth: &AuthClaims,
            doc: TrustTask<Value>,
        ) -> TrustTaskOutcome {
            let type_uri = doc.type_uri.for_routing().to_string();
            // Two stack costs live here, and both have bitten (Keyring VTI-08).
            //
            // The *future*: an async fn's future is sized to its largest live
            // state, so awaiting every handler inline would size this one
            // future to the worst case of every task the VTA dispatches. Each
            // handler's future goes on the heap instead.
            //
            // The *frame*: `Box::pin(handler(..))` written in the arm builds the
            // handler's future as a temporary in THIS function's frame before
            // moving it to the heap, and an unoptimised build gives every arm's
            // temporary its own stack slot. With ~200 arms that frame was the
            // sum of every handler's future — about a megabyte — so a debug
            // build overflowed a 2 MiB tokio worker once the HTTP or DIDComm
            // layers sat on top of it. `boxed_task` builds the future inside its
            // own small frame, the match yields one `BoxedTask`, and there is a
            // single await. Do NOT inline the handler call back into the arm.
            //
            // The *closures*: each arm's closure is a temporary too, with its
            // own slot, and one that captured the document by value was a
            // `TrustTask<Value>` per arm — together some 300 KiB of this frame
            // in a debug build, under every task's handler. The document is
            // moved to the heap once, before the match, so a closure captures
            // a pointer, and it is moved out again inside the closure, in
            // `boxed_task`'s frame.
            let doc = Box::new(doc);
            let task: BoxedTask<'_> = match type_uri.as_str() {
                $(
                    $(#[$meta])*
                    $($uri)|+ => boxed_task(move || $handler(state, auth, *doc)),
                )+
                // A client mistakenly sending a REST-routed URI through the
                // envelope path gets `unsupported_type` here — correct from the
                // dispatcher's POV; the operation lives elsewhere. A client on
                // the wrong *version* of a family this dispatcher does own gets
                // `unsupportedVersion` plus the served versions instead.
                _ => return method_not_found(*doc, &type_uri),
            };
            task.await
        }

        /// The authoritative SPEC §7.3 side-effect + exposure class of a
        /// dispatched task, declared inline next to its handler in the
        /// `[ SideEffect Disclose actsAsSubject ]` clause. This — NOT the
        /// published registry — is what the Policy Decision Point feeds into
        /// `PolicyInput`, so registry control cannot lower the consent bar
        /// (SPEC §7.3 items 13–14). `None` for a URI the dispatcher does not
        /// own; callers apply the fail-safe floor (treat as at least
        /// `mutating` / secret-disclosing act-as-subject).
        ///
        /// Every dispatch entry MUST carry a class — the macro grammar makes
        /// omission a compile error, so a new handler cannot be added without
        /// a deliberate classification.
        #[allow(dead_code)]
        pub(crate) fn class_for(type_uri: &str) -> Option<$crate::policy::TaskClass> {
            match type_uri {
                $(
                    $(#[$meta])*
                    $($uri)|+ => Some($crate::policy::TaskClass::new(
                        $crate::policy::SideEffectLevel::$se,
                        $crate::policy::Discloses::$disc,
                        $acts,
                    )),
                )+
                _ => None,
            }
        }

        /// URIs wired into [`dispatch_typed`], collected from the same
        /// declarations that generate the match arms. Feature-gated arms
        /// contribute only when their cfg is active.
        ///
        /// Available at runtime, not just under `cfg(test)`, because
        /// `trust-task-discovery/0.3` answers with exactly this set. Deriving
        /// the answer from the dispatch table is the whole point: a
        /// hand-maintained list of "what we support" is a second source of
        /// truth, and it goes stale the first time someone adds a handler
        /// without remembering it exists. A discovery response that overstates
        /// the server is worse than none — a client believes a task is
        /// available and finds out otherwise on a live call.
        pub(crate) fn dispatched_uris() -> Vec<&'static str> {
            let mut v: Vec<&'static str> = Vec::new();
            $(
                $(#[$meta])*
                v.extend([$($uri),+]);
            )+
            v
        }
    };
}

/// `POST /api/trust-tasks` handler.
///
/// Bearer-auth'd via [`AuthClaims`]; the caller's DID is the
/// transport-authenticated peer for SPEC.md §4.8.1 precedence inside
/// each typed handler.
///
/// Body is accepted as raw bytes so a parse failure surfaces as a
/// `trust-task-error` document with `code: malformed_request`
/// rather than axum's text/plain default. The route mount caps body
/// size separately (the workspace-wide 1 MB cap applies).
pub async fn dispatch_trust_task(
    auth: Option<AuthClaims>,
    State(state): State<AppState>,
    body: axum::body::Bytes,
) -> Result<Response, AppError> {
    // Pre-session auth family (`auth/challenge`, `auth/authenticate/{0.2,0.3}`,
    // `auth/refresh/0.2`): no session to gate on, checked and dispatched
    // before `auth` is even resolved — see `auth::owns`/`auth::dispatch_pre_session`.
    // Same body-size ceiling as the public-task path below; this family is
    // just as reachable by an uncredentialed caller.
    if let Some(uri) = ceremony::peek_type_uri(&body)
        && auth::owns(&uri)
    {
        if body.len() > PUBLIC_TASK_BODY_LIMIT {
            return Err(AppError::Validation(format!(
                "an anonymous request is limited to {PUBLIC_TASK_BODY_LIMIT} bytes"
            )));
        }
        return Ok(
            transport::with_binding("https", dispatch_auth_family(&state, &body))
                .await
                .into_response(),
        );
    }

    // A caller with no credential may send only a public task
    // (`vta_sdk::trust_tasks::PUBLIC_URIS`), which it runs on a claim that
    // reaches nothing. A caller who presents a credential has it verified by
    // the extractor, and a bad one is refused there — never downgraded to
    // anonymous. The route sits behind the unauthenticated limiter for exactly
    // the requests this lets through anonymously (`rate_limit::apply_trust_tasks`).
    let (auth, source) = match auth {
        Some(auth) => {
            // Charged once the caller is authenticated and before any work, to
            // its own share and the appliance budget (VTI-TRN-029,
            // `operation_budget`). Anonymous public tasks are not charged: the
            // per-IP limiter in front of this route bounds them.
            let type_uri = ceremony::peek_type_uri(&body).unwrap_or_default();
            if let Err(refused) = state
                .operation_budget
                .charge(operation_budget::Caller::Client(&auth.did), &type_uri)
            {
                return Ok(crate::routes::rate_limit::too_many_requests(
                    refused.scope.name(),
                    refused.retry_after_secs(),
                ));
            }
            (auth, ClaimsSource::Bearer)
        }
        None => {
            let type_uri = ceremony::peek_type_uri(&body);
            match type_uri.as_deref() {
                Some(uri) if is_public_task(uri) => {
                    if body.len() > PUBLIC_TASK_BODY_LIMIT {
                        return Err(AppError::Validation(format!(
                            "an anonymous request is limited to {PUBLIC_TASK_BODY_LIMIT} bytes"
                        )));
                    }
                    (anonymous_claims(), ClaimsSource::Unbacked)
                }
                _ => {
                    return Err(AppError::Unauthorized(
                        "this task needs a session: authenticate, or send a public task".into(),
                    ));
                }
            }
        }
    };
    // REST is hop-by-hop by construction: TLS terminates at whatever the
    // operator put in front of this process, and the plaintext exists there.
    let outcome = transport::with_binding(
        "https",
        dispatch_spine(
            &state,
            &auth,
            source,
            SpineInput::Bytes(&body),
            transport::TransportConfidentiality::HopByHop,
        ),
    )
    .await;
    if outcome.restart {
        // Released when hyper drops the body — the reply is written by then,
        // and graceful shutdown lets the connection flush it. Firing here,
        // before axum has the response at all, raced the teardown it starts.
        return Ok(outcome.into_response_firing(state.restart_gate.fire_on_drop()));
    }
    Ok(outcome.into_response())
}

/// The largest body an anonymous caller may send: the cap the other
/// unauthenticated routes carry (`routes::UNAUTH_BODY_SIZE`). The route sits on
/// the authenticated router, whose cap is the global one, so the public path
/// enforces its own.
pub(crate) const PUBLIC_TASK_BODY_LIMIT: usize = 64 * 1024;

/// Does this Type URI name a task any caller may send with no identity?
/// See [`vta_sdk::trust_tasks::PUBLIC_URIS`].
pub(crate) fn is_public_task(type_uri: &str) -> bool {
    vta_sdk::trust_tasks::PUBLIC_URIS.contains(&type_uri)
}

/// The claim a public task runs on when its caller has no identity here: no
/// role that reaches anything, no contexts. `did` is empty — there is nobody
/// to attribute the request to, and a placeholder would read as one.
pub(crate) fn anonymous_claims() -> AuthClaims {
    AuthClaims {
        did: String::new(),
        role: crate::acl::Role::Monitor,
        allowed_contexts: Vec::new(),
        ..Default::default()
    }
}

/// Transport-agnostic trust-task dispatch core.
///
/// Parses the envelope bytes and dispatches by `type` URI, returning a
/// typed [`TrustTaskOutcome`] — the framework result/error document bytes
/// plus the status code from the framework's status table. Shared by:
/// - the REST route [`dispatch_trust_task`], which renders it via
///   `IntoResponse`, and
/// - the DIDComm trust-task handler
///   (`crate::messaging::handlers::handle_trust_task`), which reads
///   `outcome.body` straight as the reply envelope — no round-trip through
///   an `axum::Response` to re-extract the JSON.
///
/// `body` is the full `TrustTask<Value>` envelope JSON — the HTTP POST
/// body on REST, the DIDComm message body on DIDComm.
/// Validate `doc.payload` against the published schema for its Type URI.
///
/// `Some(outcome)` rejects; `None` proceeds.
///
/// Ceremony tasks are exempt for the same reason the policy gate exempts them:
/// they are the mechanism, not the operation, and a `task-consent/decision` that
/// could not be delivered because its own payload failed a check would strand
/// every task waiting on it.
async fn validate_payload(
    state: &AppState,
    type_uri: &str,
    doc: &TrustTask<Value>,
) -> Option<TrustTaskOutcome> {
    let Some(schema) = vti_specs::schema_index::schema_for(type_uri) else {
        // No published spec for this task. Many of the tasks this VTA dispatches
        // are in that position, so refusing them outright would break them — but
        // the gap is real, and an operator may prefer to fail closed.
        if state.config.read().await.policy.require_payload_schema {
            return Some(helpers::reject_with(
                doc,
                RejectReason::MalformedRequest {
                    reason: format!(
                        "no payload schema is known for `{type_uri}`, and this VTA is configured \
                         to refuse tasks it cannot validate"
                    ),
                },
            ));
        }
        // The destructive and key tasks among them refuse unknown members
        // regardless (VTI-B104): with no schema, a member the handler does not
        // read would otherwise be dropped without a word.
        if let Some(reason) = strict_unspecced::refuse_unknown_members(type_uri, doc) {
            return Some(helpers::reject_with(doc, reason));
        }
        tracing::debug!(
            type_uri,
            "no payload schema known — dispatching unvalidated (set \
             policy.require_payload_schema to refuse instead)"
        );
        return None;
    };

    match vta_sdk::schema_cache::check(schema, &doc.payload) {
        Ok(()) => None,
        Err(e) => {
            // A schema error quotes the offending value. For a task whose payload is text a
            // person wrote for themselves, that value must not reach a log
            // (`rooms/keys/label/0.1` recipient item 10); the caller, who wrote it, still
            // gets the full reason.
            // Nor may an HCP access token (hcp.md §3, "Retained copies").
            // Nor a PIN proof, which may not even go back to its sender
            // (decision/0.3 consumer item 7): the reason is withheld too.
            if carries_pin_proof(type_uri) {
                tracing::info!(type_uri, "payload failed schema validation");
                return Some(helpers::reject_with(
                    doc,
                    RejectReason::MalformedRequest {
                        reason: format!(
                            "payload does not conform to {type_uri} (the validator's detail is \
                             withheld: this payload can carry a PIN proof, which is never \
                             logged or returned)"
                        ),
                    },
                ));
            }
            // Nor a ballot: the quoted value can be the voter's choice or written answer
            // (VTI-VOT-100).
            if carries_personal_state(type_uri)
                || carries_token(type_uri)
                || carries_ballot(type_uri)
            {
                tracing::info!(type_uri, "payload failed schema validation");
            } else {
                tracing::info!(type_uri, error = %e, "payload failed schema validation");
            }
            Some(helpers::reject_with(
                doc,
                RejectReason::MalformedRequest {
                    reason: format!("payload does not conform to {type_uri}: {e}"),
                },
            ))
        }
    }
}

/// Whether a task's request can carry a PIN proof: `vault/sign-trust-task/0.4`,
/// whose `userVerification` may be a `task-consent/decision/0.3` with `pin`
/// evidence. A PIN can be guessed offline from its proof, so the executor never
/// returns, logs or audits one (decision/0.3 consumer item 7): a schema error,
/// which quotes the offending instance, is neither logged nor returned for it.
fn carries_pin_proof(type_uri: &str) -> bool {
    let bare = type_uri.split('#').next().unwrap_or(type_uri);
    bare == vta_sdk::trust_tasks::TASK_VAULT_SIGN_TRUST_TASK_0_4
}

/// Whether a task's request or response can carry a member's personal label — text a
/// person wrote for themselves, which `rooms/keys/label/0.1` keeps with the group state
/// and nowhere else — or their read marker (`rooms/keys/read-marker/set/0.1`). Neither is
/// ever written to a log, even quoted in an error (label recipient item 10, read-marker
/// item 9), and such a response is never kept for redelivery: the label or marker would
/// outlive a change or a removal in the replay record, which is a history of earlier
/// values both specifications forbid (*Retention*; read-marker item 7).
fn carries_personal_state(type_uri: &str) -> bool {
    let bare = type_uri.split('#').next().unwrap_or(type_uri);
    bare == vta_sdk::trust_tasks::TASK_ROOMS_KEYS_LABEL_0_1
        || bare == vta_sdk::trust_tasks::TASK_ROOMS_KEYS_LIST_0_2
        || bare == vta_sdk::trust_tasks::TASK_ROOMS_KEYS_LABEL_0_2
        || bare == vta_sdk::trust_tasks::TASK_ROOMS_KEYS_LIST_0_3
        || bare == vta_sdk::trust_tasks::TASK_ROOMS_KEYS_LIST_0_4
        || bare == vta_sdk::trust_tasks::TASK_ROOMS_KEYS_READ_MARKER_SET_0_1
        || bare == vta_sdk::trust_tasks::TASK_ROOMS_KEYS_READ_MARKER_SET_0_2
}

/// Whether a task's request or response can carry a voter's ballot, or what finds it on the board:
/// `vta/pcs/vote` and `vta/pcs/vote-encrypted`, and the voter's receipts — a
/// `vta/pcs/voter/receipt` request holds the cast as revealed and its tag, its response the board
/// position, and `vta/pcs/voter/receipts/list` answers every receipt with its bearer token. The engine keeps a cast's hashes and never the
/// ballot (`vta/pcs/vote` *Retention*), so such a response is never kept for redelivery — it
/// would hold the ballot, or the tag that finds it on the board, beside the caller — and a
/// schema error, which quotes the offending value, is not logged. A client whose response was
/// lost asks again in a new document; the ballot box counts one ballot per tag whatever it is
/// sent (VTI-VOT-041).
///
/// By family rather than by version, so a version served later is covered from its first day.
fn carries_ballot(type_uri: &str) -> bool {
    const FAMILIES: [&str; 4] = [
        "https://trusttasks.org/spec/vta/pcs/vote/",
        "https://trusttasks.org/spec/vta/pcs/vote-encrypted/",
        "https://trusttasks.org/spec/vta/pcs/voter/receipt/",
        "https://trusttasks.org/spec/vta/pcs/voter/receipts/",
    ];
    FAMILIES.iter().any(|family| type_uri.starts_with(family))
}

/// Responses that carry a bearer artefact whose task is not classed as
/// disclosing a secret. Kept out of the duplicate-execution record like a
/// secret, so a redelivery is absorbed with no body rather than handed it:
///
/// - the backup initiators' `descriptor.transportToken`, which authorises the
///   transfer's chunk reads or writes;
/// - an approved pending presentation's `vp_token`, which its verifier accepts
///   as presented;
/// - a PCS proof's or attestation's spent `token`, which a verifier accepts as
///   presented;
/// - a calendar connector's `authorization.state` (`create`, `update`), which binds
///   the grant: the VTA keeps it only as its digest (VTI-CAL-101), so the replay record
///   must not hold it either; and from 0.2 a `deviceAuthorization.userCode`, which admits
///   whoever enters it to the grant and is answered once, never recorded for redelivery
///   (VTI-CAL-121).
const BEARER_RESPONSES: &[&str] = &[
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_1,
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_1,
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_2,
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_2,
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_3,
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_3,
    vta_sdk::trust_tasks::TASK_BACKUP_INITIATE_EXPORT_1_1,
    vta_sdk::trust_tasks::TASK_BACKUP_INITIATE_IMPORT_1_1,
    vta_sdk::protocols::credential_exchange::PENDING_APPROVE,
    vta_sdk::trust_tasks::TASK_VTA_PCS_PROVE_0_1,
    vta_sdk::trust_tasks::TASK_VTA_PCS_ATTEST_0_1,
];

/// The tasks no node-side bound may limit, delay or condition: the person's
/// revocation of an HCP grant, and a client's relinquishment of its own, which
/// is a revocation too (HCP 5.2.7, 6.2.1, 6.2.3; hcp.md §8, decision 8).
///
/// A code-level list, never a setting: neither the operation budget
/// ([`operation_budget::OperationBudget::charge`], for a caller with standing)
/// nor the policy gate (`policy_gate`, whatever an operator's rules or Rego
/// policies say) is consulted for a task listed here. The authentication and
/// authority checks still apply in full: an unlisted caller is refused by the
/// task itself, and a caller without standing is still charged to the
/// unauthenticated budget (except a relinquishment whose token verifies, which
/// is charged per grant: `separate_budget_key`), so the list is no way past
/// either. VTI-TRN-029
/// requires every task to be bounded per subject; this exemption is the
/// divergence hcp.md §12 records. `unconditioned_census` holds the list to
/// exactly these tasks, each with its reason.
pub(crate) const UNCONDITIONED_URIS: &[&str] = &[
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_REVOKE_0_1,
    // From the agent client, which has no standing: the policy gate never
    // conditions it, and one whose token verifies is budgeted per grant, not
    // to the budget for senders without standing (`separate_budget_key`;
    // question 62, hcp.md §12).
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_RELINQUISH_0_1,
];

/// The bucket of its own a document from a sender without standing is charged
/// to instead of the budget shared by such senders, where its task must never
/// be refused for that budget: an `hcp/grants/relinquish` whose token verifies
/// for the grant it names, per grant (the suite's question 62,
/// trust-tasks-tf #1481). `None` charges the shared budget as usual, so a
/// relinquishment with an unknown token or another grant's gets no exemption.
async fn separate_budget_key(
    state: &AppState,
    doc: &trust_tasks_rs::TrustTask<serde_json::Value>,
) -> Option<String> {
    #[cfg(feature = "hcp")]
    {
        hcp::relinquish_budget_key(state, doc).await
    }
    #[cfg(not(feature = "hcp"))]
    {
        let _ = (state, doc);
        None
    }
}

/// Whether `type_uri` is one of [`UNCONDITIONED_URIS`].
pub(crate) fn is_unconditioned(type_uri: &str) -> bool {
    let bare = type_uri.split('#').next().unwrap_or(type_uri);
    UNCONDITIONED_URIS.contains(&bare)
}

/// Whether a successful response to `type_uri` is kept in the
/// duplicate-execution record for a redelivery: not when its task discloses a
/// secret (its class), carries a bearer credential ([`BEARER_RESPONSES`]),
/// carries personal state ([`carries_personal_state`]) or carries a ballot
/// ([`carries_ballot`]). The census in
/// `trust_tasks::response_record_census` holds every dispatched response schema
/// with a token, secret or code member to this.
///
/// **`hcp/export/0.1` is recorded on purpose**, though it is the person's whole
/// context: its *Repeated requests* section requires a re-delivered document
/// to be answered with the original response and no second export or
/// `context.exported` event, and a rebuilt export is not the original (its
/// `exportedAt` alone differs). The copy holds no token, sits in the encrypted
/// `accepted_ids` keyspace, which is never backed up, and goes with the
/// document's acceptance window. Never add it to [`carries_personal_state`]
/// without first changing that specification;
/// `response_record_census::the_export_is_kept_for_its_redelivery` holds it.
fn records_response(type_uri: &str) -> bool {
    let bare = type_uri.split('#').next().unwrap_or(type_uri);
    let discloses_secret = class_for(bare)
        .is_some_and(|class| class.exposure.discloses == crate::policy::Discloses::Secret);
    !(discloses_secret
        || BEARER_RESPONSES.contains(&bare)
        || carries_personal_state(bare)
        || carries_ballot(bare)
        || response_carries_token(bare))
}

/// Whether a response to `type_uri` carries an HCP access token
/// ([`hcp::response_carries_token`]); never with the `hcp` feature off.
fn response_carries_token(type_uri: &str) -> bool {
    #[cfg(feature = "hcp")]
    {
        hcp::response_carries_token(type_uri)
    }
    #[cfg(not(feature = "hcp"))]
    {
        let _ = type_uri;
        false
    }
}

/// The completion-only result a duplicate of `type_uri` is answered with in
/// place of its recorded response ([`hcp::completion_on_replay`], HCP 5.6 and
/// the suite's question 71); never with the `hcp` feature off.
fn completion_on_replay(
    type_uri: &str,
    prior: &Value,
    now: std::time::SystemTime,
) -> Option<Value> {
    #[cfg(feature = "hcp")]
    {
        hcp::completion_on_replay(type_uri, prior, now)
    }
    #[cfg(not(feature = "hcp"))]
    {
        let _ = (type_uri, prior, now);
        None
    }
}

/// Whether a request or response of `type_uri` carries an HCP access token, so
/// its payload is never quoted in a log ([`hcp::carries_token`]).
fn carries_token(type_uri: &str) -> bool {
    #[cfg(feature = "hcp")]
    {
        hcp::carries_token(type_uri)
    }
    #[cfg(not(feature = "hcp"))]
    {
        let _ = type_uri;
        false
    }
}

/// Whether a duplicate of an answered `type_uri`, whose response was not
/// recorded, reaches its handler again instead of being absorbed in silence
/// ([`hcp::reissued_on_redelivery`]: a re-delivered `hcp/grants/request` is
/// answered with a newly minted token for the same grant).
fn reissued_on_redelivery(type_uri: &str) -> bool {
    // `vta/contexts/secrets/2.0` *Retries*: a duplicate re-checks entitlement
    // and answers the DID's current keys, never a stored copy.
    if type_uri == vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_2_0 {
        return true;
    }
    #[cfg(feature = "hcp")]
    {
        hcp::reissued_on_redelivery(type_uri)
    }
    #[cfg(not(feature = "hcp"))]
    {
        let _ = type_uri;
        false
    }
}

/// Whether `body` is a client's acknowledgement of an HCP revocation notice
/// ([`hcp::is_notice_answer`]), which the spine dispatches rather than drops.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
fn is_hcp_notice_answer(body: &[u8]) -> bool {
    #[cfg(feature = "hcp")]
    {
        ceremony::peek_type_uri(body)
            .as_deref()
            .is_some_and(hcp::is_notice_answer)
    }
    #[cfg(not(feature = "hcp"))]
    {
        let _ = body;
        false
    }
}

/// Whether the spine may name a received task in its receipt log. Not a read-marker set:
/// the line's time is when the member read the room, which no log may record
/// (`rooms/keys/read-marker/set/0.1` recipient item 9).
fn logs_receipt(type_uri: &str) -> bool {
    let bare = type_uri.split('#').next();
    bare != Some(vta_sdk::trust_tasks::TASK_ROOMS_KEYS_READ_MARKER_SET_0_1)
        && bare != Some(vta_sdk::trust_tasks::TASK_ROOMS_KEYS_READ_MARKER_SET_0_2)
}

/// Attach this agent's Data-Integrity proof to a success response.
///
/// # Why this was missing
///
/// SPEC §7.3 item 7: where a specification declares no separate requirement for
/// the *response*, the request's applies to it — "an omission can never weaken a
/// variant". 265 published specifications declare a single
/// `proofRequirement: REQUIRED`, and this agent attached a proof to none of
/// their responses. Nothing went red because no consumer verifies one either;
/// producers not signing and consumers not checking is a mutually consistent
/// silence.
///
/// # Why the resident secret and not the audited internal door
///
/// That helper reads the keystore, derives, and **writes an audit entry per
/// access**. Signing every response through it would turn the record of "the
/// agent's issuer key was used" into one line per request — drowning a security
/// control in its own noise, which is a worse outcome than the gap being fixed.
///
/// `secrets_resolver` already holds the signing secret for the messaging layer,
/// keyed by [`AppState::signing_vm_id`]. Reading it costs nothing and audits
/// nothing, which is the right shape for something that happens on every
/// answer: the agent signing its own words is not a key *access* worth a line,
/// it is the agent speaking.
///
/// # Scope
///
/// Every response document — success **and** `trust-task-error` — is signed,
/// with `proofPurpose: authentication` (VTI-KEY-106): a client that refuses
/// unsigned replies must be able to attribute a refusal as well as a result.
/// An empty body (the "no reply" outcome) is left alone. An error this agent
/// cannot sign still goes out unsigned, since there is nothing better to say.
///
/// # Two failures that look alike and mean opposite things
///
/// **No signing identity configured at all** — an agent before setup. It
/// answers unsigned, because it has nothing to sign with and refusing would
/// make an unprovisioned VTA unusable rather than merely unattributable. That
/// is unchanged and deliberate.
///
/// **Configured to sign, and cannot** — a resident secret that is missing, or a
/// signature that fails to attach. This used to answer unsigned too, on the
/// reasoning that "the work is done and the caller is entitled to the result,
/// attributable or not". That reasoning had a premise: that nobody checked. It
/// stopped being true when the client began verifying replies
/// (OpenVTC/verifiable-trust-infrastructure#1341), and the two halves compose
/// badly — this agent logs an error and answers 200, the caller refuses the
/// reply, and the message the operator reads blames *the reply* for something
/// that is wrong with *this agent's key*. The caller is not entitled to a
/// result they will discard; they are entitled to know why.
///
/// So a misconfiguration is now an error naming itself. It is a 500 because it
/// is this agent's fault and retrying the same call will not fix it.
pub(crate) async fn sign_response(state: &AppState, outcome: TrustTaskOutcome) -> TrustTaskOutcome {
    if outcome.body.is_empty() {
        return outcome;
    }
    let is_success = outcome.status.is_success();
    // A retired own key signs no reply, and no refusal of one either (#3284
    // fifth review, L18): the caller is told why, unsigned, as it is when the
    // key is not resident. So is a hybrid VTA's reply when its ML-DSA key
    // cannot sign: never a classical-only reply in its place.
    let keys = match own_reply_keys(state).await {
        None => return outcome,
        Some(Ok(keys)) => keys,
        Some(Err(refusal)) => {
            tracing::error!(vm_id = %refusal.vm_id, "{}", refusal.why);
            return if is_success {
                cannot_sign(&refusal.vm_id, refusal.why)
            } else {
                outcome
            };
        }
    };
    let vm_id = keys[0].id.clone();

    match attach_proofs(&keys, &outcome.body).await {
        Some(body) => TrustTaskOutcome {
            status: outcome.status,
            body,
            restart: outcome.restart,
        },
        None if is_success => {
            tracing::error!(%vm_id, "the signature would not attach");
            let refusal = cannot_sign(&vm_id, "its signature would not attach");
            // The refusal itself is signed where it can be.
            match attach_proofs(&keys, &refusal.body).await {
                Some(body) => TrustTaskOutcome {
                    status: refusal.status,
                    body,
                    restart: refusal.restart,
                },
                None => refusal,
            }
        }
        None => {
            tracing::error!(%vm_id, "an error response could not be signed; sending it unsigned");
            outcome
        }
    }
}

/// Why this VTA cannot sign a reply: the verification method that cannot
/// sign, and the reason, in the words [`cannot_sign`] puts to the caller.
pub(crate) struct ReplyKeyRefusal {
    pub(crate) vm_id: String,
    pub(crate) why: &'static str,
}

/// The keys every Trust Task reply this VTA signs is signed with: its
/// operational key (`signing_vm_id`) alone when its DID is classical, and
/// with the ML-DSA-65 key its DID lists under `authentication` beside it when
/// there is one (`OwnKeyIds::reply_pq`, read with the ids, never per reply) — a proof set of both (`vta/contexts/secrets/2.0`
/// *Conformance* item 10), because a client of a DID publishing an ML-DSA
/// authentication key refuses a reply without an ML-DSA proof (producer item
/// 4). The classical key is first.
///
/// Both are read through [`own_identity::own_secret`], so a retired or
/// refused key signs nothing (VTI-KEY-125). `None` when this VTA has no
/// signing key configured at all (it answers unsigned, as it always has);
/// `Some(Err)` when it should sign and cannot: its operational key is not
/// resident or is retired, or its DID lists an ML-DSA authentication key it
/// holds no usable secret of. A hybrid VTA never answers with the classical
/// proof alone: that reply would be refused by every client that checks.
///
/// [`own_identity::own_secret`]: crate::operations::own_identity::own_secret
pub(crate) async fn own_reply_keys(
    state: &AppState,
) -> Option<Result<Vec<affinidi_secrets_resolver::secrets::Secret>, ReplyKeyRefusal>> {
    // One snapshot: the operational id and what replies' post-quantum proof is
    // read from, switched together, never a mix of before and after.
    let ids = state.own_keys.snapshot();
    own_keys_of(state.secrets_resolver.as_deref()?, &ids).await
}

/// The keys a request this VTA sends to `recipient` is signed with: those of a
/// reply ([`own_reply_keys`]) where one classical proof would be refused
/// ([`need_both_proofs`]), its operational key alone otherwise. `None` and
/// `Some(Err)` as for a reply, the second only for a request that needs what
/// cannot be signed.
pub(crate) async fn own_request_keys(
    did_resolver: Option<&affinidi_did_resolver_cache_sdk::DIDCacheClient>,
    peers: Option<&crate::store::KeyspaceHandle>,
    secrets: &affinidi_tdk::secrets_resolver::ThreadedSecretsResolver,
    ids: &crate::operations::own_identity::OwnKeyIds,
    recipient: Option<&str>,
) -> Option<Result<Vec<affinidi_secrets_resolver::secrets::Secret>, ReplyKeyRefusal>> {
    use crate::operations::own_identity::ReplyPqKey;
    if need_both_proofs(did_resolver, peers, ids, &[recipient]).await == [true] {
        return own_keys_of(secrets, ids).await;
    }
    own_keys_of(secrets, &ids.clone().with_reply_pq(ReplyPqKey::None)).await
}

/// Whether a request from this VTA to each of `recipients` needs its ML-DSA
/// proof too: one answer each, in their order.
///
/// What this VTA's own document asks for is read with its ids, from its own
/// store (`OwnKeyIds::reply_pq`), and decides first. Only a VTA it leaves the
/// question to reads the recipients' documents, all at once
/// (`operations::request_proofs`).
async fn need_both_proofs(
    did_resolver: Option<&affinidi_did_resolver_cache_sdk::DIDCacheClient>,
    peers: Option<&crate::store::KeyspaceHandle>,
    ids: &crate::operations::own_identity::OwnKeyIds,
    recipients: &[Option<&str>],
) -> Vec<bool> {
    use crate::operations::own_identity::ReplyPqKey;
    match ids.reply_pq {
        ReplyPqKey::None => vec![false; recipients.len()],
        // Unreadable: it may be `pq`, so the request is refused for want of
        // that proof (`own_keys_of`), never signed with one classical proof.
        ReplyPqKey::MlDsa65Always(_) | ReplyPqKey::Unreadable => vec![true; recipients.len()],
        ReplyPqKey::MlDsa65(_) | ReplyPqKey::NotSignable => {
            let named: Vec<&str> = recipients.iter().flatten().copied().collect();
            let mut needs =
                crate::operations::request_proofs::need_proof_sets(did_resolver, peers, &named)
                    .await
                    .into_iter();
            recipients
                .iter()
                .map(|r| r.is_some() && needs.next().unwrap_or(false))
                .collect()
        }
    }
}

/// The keys an approval prompt this VTA signs for `recipient` is signed with:
/// `classical`, its operational key as [`load_operational_secret`] loads it,
/// and its ML-DSA key too where [`own_request_keys`] would add it.
pub(crate) async fn own_prompt_keys(
    state: &AppState,
    classical: affinidi_secrets_resolver::secrets::Secret,
    recipient: Option<&str>,
) -> Result<Vec<affinidi_secrets_resolver::secrets::Secret>, crate::error::AppError> {
    let mut keys = own_prompt_keys_each(state, classical, &[recipient]).await?;
    Ok(keys.pop().unwrap_or_default())
}

/// [`own_prompt_keys`] for each of the `recipients` of one request, in their
/// order. Their documents are read at the same time, under one limit.
pub(crate) async fn own_prompt_keys_each(
    state: &AppState,
    classical: affinidi_secrets_resolver::secrets::Secret,
    recipients: &[Option<&str>],
) -> Result<Vec<Vec<affinidi_secrets_resolver::secrets::Secret>>, crate::error::AppError> {
    let ids = state.own_keys.snapshot();
    let one = vec![classical];
    let needs = need_both_proofs(
        state.did_resolver.as_ref(),
        Some(&state.service_state_ks),
        &ids,
        recipients,
    )
    .await;
    if !needs.contains(&true) {
        return Ok(vec![one; recipients.len()]);
    }
    let both = match state.secrets_resolver.as_deref() {
        Some(secrets) => own_keys_of(secrets, &ids).await,
        None => None,
    };
    let both = match both {
        Some(Ok(keys)) => keys,
        Some(Err(refusal)) => return Err(cannot_sign_request(refusal.why, &refusal.vm_id)),
        None => return Err(cannot_sign_request("no signing key is configured", "none")),
    };
    Ok(needs
        .into_iter()
        .map(|set| if set { both.clone() } else { one.clone() })
        .collect())
}

/// Why a request that needs this VTA's ML-DSA proof is not signed.
fn cannot_sign_request(why: &str, vm_id: &str) -> crate::error::AppError {
    crate::error::AppError::ServiceError {
        status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
        message: format!(
            "a request that needs this VTA's ML-DSA proof cannot be signed: {why} ({vm_id})"
        ),
    }
}

/// [`own_reply_keys`] over the ids and holder given.
async fn own_keys_of(
    resolver: &affinidi_tdk::secrets_resolver::ThreadedSecretsResolver,
    ids: &crate::operations::own_identity::OwnKeyIds,
) -> Option<Result<Vec<affinidi_secrets_resolver::secrets::Secret>, ReplyKeyRefusal>> {
    use crate::operations::own_identity::ReplyPqKey;
    let vm_id = ids.signing.clone()?;
    const RETIRED: &str =
        "its key is retired: a rotation of its DID is published and not yet completed";
    let classical = match crate::operations::own_identity::own_secret(resolver, &vm_id).await {
        Ok(Some(secret)) => secret,
        Ok(None) => {
            return Some(Err(ReplyKeyRefusal {
                vm_id,
                why: "its signing key is not resident",
            }));
        }
        Err(refused) => {
            tracing::error!(%vm_id, "{refused}");
            return Some(Err(ReplyKeyRefusal {
                vm_id,
                why: RETIRED,
            }));
        }
    };
    let pq_id = match &ids.reply_pq {
        ReplyPqKey::None => return Some(Ok(vec![classical])),
        ReplyPqKey::MlDsa65(id) | ReplyPqKey::MlDsa65Always(id) => id.clone(),
        ReplyPqKey::NotSignable => {
            return Some(Err(ReplyKeyRefusal {
                vm_id,
                why: "its DID lists an ML-DSA authentication key of a parameter set it does not \
                      sign replies with, and a reply without that proof would be refused",
            }));
        }
        ReplyPqKey::Unreadable => {
            return Some(Err(ReplyKeyRefusal {
                vm_id,
                why: "its own DID document could not be read, so whether a reply needs an \
                      ML-DSA proof is unknown",
            }));
        }
    };
    match crate::operations::own_identity::own_secret(resolver, &pq_id).await {
        Ok(Some(secret)) if is_ml_dsa(&secret) => Some(Ok(vec![classical, secret])),
        Ok(Some(_)) => {
            tracing::error!(
                vm_id = %pq_id,
                "the secret held for an ML-DSA authentication key is not an ML-DSA key"
            );
            Some(Err(ReplyKeyRefusal {
                vm_id: pq_id,
                why: "its DID lists an ML-DSA authentication key whose secret is not resident, \
                      and a reply without its proof would be refused",
            }))
        }
        Ok(None) => Some(Err(ReplyKeyRefusal {
            vm_id: pq_id,
            why: "its DID lists an ML-DSA authentication key whose secret is not resident, and \
                  a reply without its proof would be refused",
        })),
        Err(refused) => {
            tracing::error!(vm_id = %pq_id, "{refused}");
            Some(Err(ReplyKeyRefusal {
                vm_id: pq_id,
                why: "its ML-DSA authentication key is retired, and its DID lists it, so a \
                      reply without its proof would be refused",
            }))
        }
    }
}

fn is_ml_dsa(secret: &affinidi_secrets_resolver::secrets::Secret) -> bool {
    use affinidi_secrets_resolver::secrets::KeyType;
    matches!(
        secret.get_key_type(),
        KeyType::MlDsa44 | KeyType::MlDsa65 | KeyType::MlDsa87
    )
}

/// The answer when this agent is configured to sign and cannot.
///
/// Names the verification method, because that is the thing an operator can go
/// and look at, and says the work was done — a caller that retries a mutating
/// call on this error would repeat it.
fn cannot_sign(vm_id: &str, why: &str) -> TrustTaskOutcome {
    let body = serde_json::json!({
        "type": "https://trusttasks.org/spec/trust-task-error/0.5",
        "payload": {
            "code": "internalError",
            "message": format!(
                "this agent completed the request and could not sign its answer, because {why}                  ({vm_id}). The work is done — do not retry a change on this error. An unsigned                  answer is bytes rather than evidence, so it is withheld rather than sent."
            ),
            "retryable": false,
        },
    });
    TrustTaskOutcome {
        status: axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        body: serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec()),
        restart: false,
    }
}

/// Sign `body` with `secret` and return the document with its `proof` attached.
///
/// Separated from the state plumbing so the cryptographic path is testable
/// without an `AppState` — the wiring above needs a booted agent, this needs a
/// key and some bytes.
#[cfg(test)]
async fn attach_proof(
    secret: &affinidi_secrets_resolver::secrets::Secret,
    body: &[u8],
) -> Option<Vec<u8>> {
    attach_proofs(std::slice::from_ref(secret), body).await
}

/// [`attach_proof`] with each of `keys`: one proof for one key, the proof set
/// of all of them for more ([`sign_as_authentication_with`]).
async fn attach_proofs(
    keys: &[affinidi_secrets_resolver::secrets::Secret],
    body: &[u8],
) -> Option<Vec<u8>> {
    let mut doc: serde_json::Value = match serde_json::from_slice(body) {
        Ok(d) => d,
        Err(e) => {
            // The spine built this a moment ago, so this cannot happen without a
            // bug above.
            tracing::error!(error = %e, "success response is not JSON; returning it unsigned");
            return None;
        }
    };
    if !sign_as_authentication_with(keys, &mut doc, EnvelopeRole::Response).await {
        return None;
    }
    serde_json::to_vec(&doc)
        .inspect_err(|e| tracing::error!(error = %e, "could not serialise the signed response"))
        .ok()
}

/// [`attach_proof`] over a document already parsed, signing it in place.
///
/// Split out so a harness that *stands in* for this agent can sign a document
/// it holds as JSON, without a serialise-and-reparse round trip on both sides —
/// `test_support::sign_response_document` is the one caller, and it exists
/// because a stand-in that signs differently from the thing it stands in for
/// tests the difference rather than the contract.
///
/// `false` when the signature will not attach; the caller decides what an
/// unsigned answer means, because the two callers disagree — this agent
/// refuses to send one, a harness has nothing to refuse with.
#[cfg(any(test, feature = "test-support"))]
pub(crate) async fn attach_proof_in_place(
    secret: &affinidi_secrets_resolver::secrets::Secret,
    doc: &mut serde_json::Value,
) -> bool {
    sign_as_authentication(secret, doc, EnvelopeRole::Response).await
}

/// Sign a Trust Task document this VTA *originates* to a peer — a request, not
/// a response — with its operational signing key (`signing_vm_id`) and
/// `proofPurpose: authentication`, in place; with its ML-DSA key too where the
/// recipient would refuse the one proof ([`own_request_keys`]).
///
/// The peer must not rely on the DIDComm sender to learn who composed the
/// document; the proof is what binds it to this VTA's `issuer`. The document
/// must already carry `id`, `issuer`, `recipient` and `issuedAt`. `false` when
/// this VTA has no resident signing key or the signature will not attach —
/// the caller must then not send the document.
pub(crate) async fn sign_outbound_request(state: &AppState, doc: &mut serde_json::Value) -> bool {
    let Some(secrets) = state.secrets_resolver.as_deref() else {
        tracing::warn!("no signing key configured; an outbound request cannot be signed");
        return false;
    };
    let ids = state.own_keys.snapshot();
    sign_request_with(
        state.did_resolver.as_ref(),
        Some(&state.service_state_ks),
        secrets,
        &ids,
        doc,
    )
    .await
}

/// Learn from `document`, a request that verified as signed by `did`, that
/// `did` accepts proof sets (`operations::proof_set_peers`). Only of a DID the
/// ACL holds: a stranger's request writes nothing.
async fn learn_from_request(state: &AppState, did: &str, document: &serde_json::Value) {
    use crate::operations::proof_set_peers;
    let ks = &state.service_state_ks;
    if proof_set_peers::carries_hybrid_set(document)
        && !proof_set_peers::is_known(ks, did).await
        && matches!(
            vti_common::acl::get_acl_entry(&state.acl_ks, did).await,
            Ok(Some(_))
        )
    {
        proof_set_peers::learn(ks, state.did_resolver.as_ref(), did, document).await;
    }
}

/// [`sign_outbound_request`] over the ids and holders given: what the bridge
/// signs with too, which holds no [`AppState`]. `peers` holds which recipients
/// are known to accept a proof set (`operations::proof_set_peers`).
pub(crate) async fn sign_request_with(
    did_resolver: Option<&affinidi_did_resolver_cache_sdk::DIDCacheClient>,
    peers: Option<&crate::store::KeyspaceHandle>,
    secrets: &affinidi_tdk::secrets_resolver::ThreadedSecretsResolver,
    ids: &crate::operations::own_identity::OwnKeyIds,
    doc: &mut serde_json::Value,
) -> bool {
    let recipient = doc.get("recipient").and_then(serde_json::Value::as_str);
    match own_request_keys(did_resolver, peers, secrets, ids, recipient).await {
        None => {
            tracing::warn!("no signing key configured; an outbound request cannot be signed");
            false
        }
        Some(Err(refusal)) => {
            tracing::error!(vm_id = %refusal.vm_id, "an outbound request is not signed: {}", refusal.why);
            false
        }
        Some(Ok(keys)) => sign_as_authentication_with(&keys, doc, EnvelopeRole::Request).await,
    }
}

/// [`sign_outbound_request`] for a **response** the VTA composes outside the
/// dispatch path: an `hcp/grants/request` response carried inside an
/// `hcp/grants/issued` push, signed exactly as the response to a resubmission
/// would be (the suite's question 78).
#[cfg(feature = "hcp")]
pub(crate) async fn sign_outbound_response(state: &AppState, doc: &mut serde_json::Value) -> bool {
    // Signed as every reply is: the proof set of a hybrid VTA, never the
    // classical proof alone ([`own_reply_keys`]).
    match own_reply_keys(state).await {
        None => {
            tracing::warn!("no signing key configured; an outbound response cannot be signed");
            false
        }
        Some(Err(refusal)) => {
            tracing::error!(vm_id = %refusal.vm_id, "{}", refusal.why);
            false
        }
        Some(Ok(keys)) => sign_as_authentication_with(&keys, doc, EnvelopeRole::Response).await,
    }
}

/// The VTA's operational signing key — the resident secret named by
/// `signing_vm_id` — for documents this VTA originates (VTI-KEY-106). Falls back
/// to the `{vta_did}#key-0` issuer key when no resident key is configured, which
/// is the same key on every standard deployment.
pub(crate) async fn load_operational_secret(
    state: &AppState,
    vta_did: &str,
    purpose: &'static str,
) -> Result<affinidi_secrets_resolver::secrets::Secret, crate::error::AppError> {
    // A retired own key is not handed out to sign (#3284 fifth review, L18),
    // from the resolver or, below, from the store.
    let refused = |message: String| crate::error::AppError::ServiceError {
        status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
        message,
    };
    if crate::operations::own_identity::own_signature_refused(vta_did) {
        return Err(refused(
            crate::operations::own_identity::own_key_refused_message(vta_did),
        ));
    }
    if let (Some(resolver), Some(vm_id)) = (
        state.secrets_resolver.as_ref(),
        state.own_keys.signing_vm_id(),
    ) && let Some(secret) = crate::operations::own_identity::own_secret(&**resolver, &vm_id)
        .await
        .map_err(refused)?
    {
        return Ok(secret);
    }
    crate::operations::credentials::load_vta_operational_secret(state, vta_did, purpose).await
}

/// Sign `doc` in place with `secret` and `proofPurpose: authentication` — the
/// purpose a VTA-originated request carries (the key-roles spec lists the
/// operational key under `authentication`).
///
/// The envelope is sealed first (VTI-KEY-107): `issuer` is the secret's DID,
/// `issuedAt` is whole seconds, and a request must carry `id` and `recipient`.
/// A document that cannot be sealed is not signed.
pub(crate) async fn sign_as_authentication(
    secret: &affinidi_secrets_resolver::secrets::Secret,
    doc: &mut serde_json::Value,
    role: EnvelopeRole,
) -> bool {
    if !may_sign_as_own(secret, role) {
        return false;
    }
    let signer_did = secret.id.split('#').next().unwrap_or_default();
    if let Err(e) = vti_common::trust_task::envelope::seal_envelope(doc, signer_did, role) {
        tracing::error!(error = %e, ?role, "refusing to sign a document with an incomplete envelope");
        return false;
    }
    attach_proof_in_place_with(
        secret,
        doc,
        affinidi_data_integrity::SignOptions::new().with_proof_purpose("authentication"),
    )
    .await
}

/// [`sign_as_authentication`] with each of `keys`, in place: the one proof
/// for one key, and for more the proof set of an `authentication` proof by
/// each (W3C Data Integrity *Proof Sets*; `vta/contexts/secrets/2.0`
/// *Conformance* item 10), every one over the document without `proof` and
/// with one `created`, built by `vta_signing::di::prepare_proof_set_for` and
/// finished by `finish_proof_set`, each signature made by the resident key.
///
/// Every key must be of one DID, and each passes the refusals
/// [`sign_as_authentication`] applies (a refused DID, a retired key): if any
/// fails, nothing is signed — a set is made whole or not at all.
pub(crate) async fn sign_as_authentication_with(
    keys: &[affinidi_secrets_resolver::secrets::Secret],
    doc: &mut serde_json::Value,
    role: EnvelopeRole,
) -> bool {
    match keys {
        [] => return false,
        [one] => return sign_as_authentication(one, doc, role).await,
        _ => {}
    }
    let signer_did = keys[0].id.split('#').next().unwrap_or_default();
    if keys
        .iter()
        .any(|k| k.id.split('#').next().unwrap_or_default() != signer_did)
    {
        tracing::error!(?role, "refusing a proof set whose keys are of two DIDs");
        return false;
    }
    if !keys.iter().all(|k| may_sign_as_own(k, role)) {
        return false;
    }
    if let Err(e) = vti_common::trust_task::envelope::seal_envelope(doc, signer_did, role) {
        tracing::error!(error = %e, ?role, "refusing to sign a document with an incomplete envelope");
        return false;
    }
    attach_proof_set(keys, doc, role).await
}

/// Sign an approval prompt this VTA composed complete with each of `keys`
/// ([`own_prompt_keys`]): one `eddsa-jcs-2022` proof for one key, the proof
/// set of all of them for more. The document is signed as it stands, not
/// sealed: a prompt any of several approvers may answer names no `recipient`.
pub(crate) async fn sign_prompt_with(
    keys: &[affinidi_secrets_resolver::secrets::Secret],
    doc: &mut serde_json::Value,
) -> bool {
    use affinidi_data_integrity::{SignOptions, crypto_suites::CryptoSuite};
    if !keys
        .iter()
        .all(|k| may_sign_as_own(k, EnvelopeRole::Request))
    {
        return false;
    }
    match keys {
        [] => false,
        [one] => {
            let options = SignOptions::new()
                .with_proof_purpose("authentication")
                .with_cryptosuite(CryptoSuite::EddsaJcs2022);
            attach_proof_in_place_with(one, doc, options).await
        }
        _ => attach_proof_set(keys, doc, EnvelopeRole::Request).await,
    }
}

/// Attach the proof set of an `authentication` proof by each of `keys` to
/// `doc`, whole or not at all.
async fn attach_proof_set(
    keys: &[affinidi_secrets_resolver::secrets::Secret],
    doc: &mut serde_json::Value,
    role: EnvelopeRole,
) -> bool {
    use affinidi_data_integrity::signer::Signer as _;
    let Some(obj) = doc.as_object_mut() else {
        return false;
    };
    // A set is made over the document without `proof`, never added to one.
    obj.remove("proof");
    let mut members = Vec::with_capacity(keys.len());
    for key in keys {
        let Some(suite) = cryptosuite_of(key) else {
            tracing::error!(vm_id = %key.id, ?role, "no cryptosuite signs with this key");
            return false;
        };
        members.push(vta_signing::di::ProofSetMember::new(suite, &key.id));
    }
    let created =
        crate::clock::rfc3339_secs(vta_sdk::tt_time::truncate_to_seconds(crate::clock::now()));
    let input =
        match vta_signing::di::prepare_proof_set_for(doc, &members, "authentication", &created) {
            Ok(input) => input,
            Err(e) => {
                tracing::error!(error = ?e, ?role, "the proof set cannot be built");
                return false;
            }
        };
    let mut signatures = Vec::with_capacity(keys.len());
    for (key, member) in keys.iter().zip(input.members()) {
        match key.sign(member.bytes()).await {
            Ok(signature) => signatures.push(signature),
            Err(e) => {
                tracing::error!(error = %e, vm_id = %key.id, ?role, "a proof of the set would not sign");
                return false;
            }
        }
    }
    match vta_signing::di::finish_proof_set(input, &signatures) {
        Ok(secured) => {
            *doc = secured.document;
            true
        }
        Err(e) => {
            tracing::error!(error = ?e, ?role, "the proof set cannot be finished");
            false
        }
    }
}

/// The Data Integrity suite `key` signs under: `eddsa-jcs-2022` for Ed25519,
/// the W3C suite of its parameter set for ML-DSA. `None` for any other key.
fn cryptosuite_of(
    key: &affinidi_secrets_resolver::secrets::Secret,
) -> Option<vta_signing::di::Cryptosuite> {
    use affinidi_secrets_resolver::secrets::KeyType;
    let algorithm = match key.get_key_type() {
        KeyType::Ed25519 => vta_signing::Algorithm::EdDsa,
        KeyType::MlDsa44 => vta_signing::Algorithm::MlDsa44,
        KeyType::MlDsa65 => vta_signing::Algorithm::MlDsa65,
        KeyType::MlDsa87 => vta_signing::Algorithm::MlDsa87,
        _ => return None,
    };
    vta_signing::di::Cryptosuite::for_algorithm(algorithm)
}

/// Whether `secret` may sign a document as this VTA now: not when the keys of
/// its DID are refused, and not when it is a retired copy (VTI-KEY-125). Each
/// refusal logged.
fn may_sign_as_own(
    secret: &affinidi_secrets_resolver::secrets::Secret,
    role: EnvelopeRole,
) -> bool {
    let signer_did = secret.id.split('#').next().unwrap_or_default();
    // A key of this VTA's own DID that its host has refused is retired: it
    // signs nothing, at any door (#3284 fifth review, L18). Every document
    // this VTA signs as itself — a request it originates, a push, a reply on
    // any transport — passes here.
    if crate::operations::own_identity::own_signature_refused(signer_did) {
        tracing::error!(
            did = %signer_did,
            ?role,
            "{}",
            crate::operations::own_identity::own_key_refused_message(signer_did)
        );
        return false;
    }
    // A copy of a key a switch to changed ids retired, taken by a request in
    // flight across the switch, signs nothing: the request fails cleanly
    // rather than sign with a refused key (VTI-KEY-125).
    if crate::operations::own_identity::own_secret_retired(secret) {
        tracing::error!(
            did = %signer_did,
            ?role,
            "{}",
            crate::operations::own_identity::own_key_retired_message(&secret.id)
        );
        return false;
    }
    true
}

/// VTA-originated push requests carry a proof by this VTA, bound to their
/// `issuer`, with `proofPurpose: authentication`.
#[cfg(all(test, feature = "didcomm"))]
mod outbound_request_signing {
    use super::*;

    async fn signed_and_verified(state: &AppState, mut doc: Value) -> Value {
        assert!(sign_outbound_request(state, &mut doc).await, "must sign");
        let typed: TrustTask<Value> = serde_json::from_value(doc.clone()).unwrap();
        let signer =
            vti_common::auth::verify_trust_task_proof_with(&typed, &state.trust_task_vm_resolver())
                .await
                .expect("the proof verifies");
        let vta_did = state.config.read().await.vta_did.clone().unwrap();
        assert_eq!(signer.split('#').next(), Some(vta_did.as_str()));
        assert_eq!(doc["issuer"], Value::String(vta_did));
        assert_eq!(doc["proof"]["proofPurpose"], "authentication", "{doc}");
        for member in ["id", "issuedAt", "recipient"] {
            assert!(
                doc.get(member).is_some_and(|v| !v.is_null()),
                "{member}: {doc}"
            );
        }
        doc
    }

    #[tokio::test]
    async fn push_wake_is_signed_by_the_vta() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone();
        let doc = step_up::push_wake_document(
            vta_did.as_deref(),
            "did:key:z6MkGateway",
            "handle-1",
            "did:web:mediator.example",
        );
        let a = signed_and_verified(&state, doc).await;
        assert_eq!(a["recipient"], "did:key:z6MkGateway");
        // Each request gets its own id.
        let b = step_up::push_wake_document(vta_did.as_deref(), "did:key:z6MkGateway", "h", "m");
        assert_ne!(a["id"], b["id"]);
    }

    #[tokio::test]
    async fn push_provision_is_signed_by_the_vta() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone();
        let doc = device::push_provision_document(
            vta_did.as_deref(),
            "did:key:z6MkGateway",
            "handle-1",
            serde_json::json!(["step-up"]),
        );
        let doc = signed_and_verified(&state, doc).await;
        assert_eq!(doc["recipient"], "did:key:z6MkGateway");
    }

    /// Tampering after signing is caught — the proof covers the payload.
    #[tokio::test]
    async fn a_signed_push_request_cannot_be_retargeted() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone();
        let mut doc = step_up::push_wake_document(vta_did.as_deref(), "did:key:z6MkGw", "h", "m");
        assert!(sign_outbound_request(&state, &mut doc).await);
        doc["payload"]["handle"] = Value::String("someone-else".into());
        let typed: TrustTask<Value> = serde_json::from_value(doc).unwrap();
        assert!(
            vti_common::auth::verify_trust_task_proof_with(&typed, &state.trust_task_vm_resolver())
                .await
                .is_err()
        );
    }
}

async fn attach_proof_in_place_with(
    secret: &affinidi_secrets_resolver::secrets::Secret,
    doc: &mut serde_json::Value,
    options: affinidi_data_integrity::SignOptions,
) -> bool {
    // A proof never covers itself.
    let Some(obj) = doc.as_object_mut() else {
        return false;
    };
    obj.remove("proof");

    let proof = match affinidi_data_integrity::DataIntegrityProof::sign(&*doc, secret, options)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(error = %e, "could not sign the success response; answering unsigned");
            return false;
        }
    };
    let Ok(proof_value) = serde_json::to_value(&proof)
        .inspect_err(|e| tracing::error!(error = %e, "could not serialise the response proof"))
    else {
        return false;
    };
    match doc.as_object_mut() {
        Some(obj) => {
            obj.insert("proof".into(), proof_value);
            true
        }
        None => false,
    }
}

/// Accept an inbound document from a transport that proved its sender itself
/// (TSP, DIDComm) rather than by a bearer token.
///
/// # Why this exists, and why the transports no longer decide anything
///
/// Authorization used to happen in each transport, *before* the spine saw the
/// document. That defeated the ordering [`dispatch_trust_task_inner`]
/// documents and relies on — "a reply carries no authority and asks for
/// nothing" — because a reply was already refused at the door by the time the
/// spine could recognise it as one. Under DIDComm the transport's own `thid`
/// correlation hid it; under TSP, whose binding has no request/response of its
/// own, a DID hosting server's answer to a task the VTA had itself sent came
/// back and was ACL-refused as though it were unsolicited. From the outside
/// that reads as a missing ACL entry, and granting one would hand a peer
/// standing to send *requests* when all it ever needed was to answer.
///
/// So a transport now hands over two things — the document, and the VID it
/// proved — and makes no policy decision at all. The spine asks what the
/// document *is* ([`vta_sdk::inbound`]) and only then decides what may be done
/// with it:
///
/// - an **error** is terminal: logged with its reason and answered with
///   nothing, because answering an error is what turns one failure into an
///   exchange that ends only when a mediator starts rate-limiting;
/// - a **response** belongs to whoever is waiting for it, and is authorized by
///   the fact that we asked for it;
/// - only a **request** reaches the ACL.
///
/// Every intrinsic-sender transport gets that at once, which is the property a
/// per-transport copy kept failing to have.
///
/// Gated exactly as [`reject_trust_task`] and `crate::messaging` are, and for
/// the same reason: the only callers are the two transports that prove their
/// own sender. A `rest`-only build has neither, and an ungated function
/// referencing them does not compile there.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
pub(crate) async fn accept_from_proven_sender(
    state: &AppState,
    sender_vid: &str,
    body: &[u8],
    confidentiality: transport::TransportConfidentiality,
) -> TrustTaskOutcome {
    // On the heap, built in `boxed_task`'s frame (VTI-08). Inline, the
    // classification, the sender binding, the ACL resolution and the refusals
    // below sized this future to some 10 KiB, and every transport's future
    // above it carried a copy — a debug build gives each await of one a stack
    // slot of that size in its caller's frame.
    boxed_task(|| accept_proven(state, sender_vid, body, confidentiality)).await
}

/// [`accept_from_proven_sender`]'s body, whose future lives on the heap.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
async fn accept_proven(
    state: &AppState,
    sender_vid: &str,
    body: &[u8],
    confidentiality: transport::TransportConfidentiality,
) -> TrustTaskOutcome {
    use vta_sdk::inbound::{Inbound, classify};

    // Nothing goes back. Every transport already reads an empty body as "no
    // reply" — `handle_tsp` drops one rather than sealing it.
    let silent = || TrustTaskOutcome {
        status: axum::http::StatusCode::NO_CONTENT,
        body: Vec::new(),
        restart: false,
    };

    // Classified off a bare `Value`: it reads two fields and must not depend on
    // the document deserialising into `TrustTask<Value>`. A malformed *request*
    // still has to reach the spine to be refused the usual way, so a parse
    // failure falls through to `Request` rather than becoming a kind of its own.
    let kind = match serde_json::from_slice::<Value>(body) {
        Ok(v) => classify(&v),
        Err(_) => Inbound::Request,
    };

    // Release a waiter, if this document answers something we sent. Parsed
    // separately from the classification above because `complete` needs the
    // typed document; a response too malformed to type is one nobody can be
    // waiting on anyway.
    //
    // Released only to the peer the request went to: `deliver_reply` passes the
    // DID the document's own proof verifies as.
    //
    // On the heap (VTI-08): inline, this future and `hcp::notice_error`'s were
    // the largest two this one awaited.
    let deliver = |state: &AppState, body: &[u8]| {
        let body = body.to_vec();
        let state = state.clone();
        boxed_task(move || async move { deliver_reply(&state, &body).await })
    };

    match kind {
        Inbound::Error => {
            // The reason, not just the fact. A peer's error is often the only
            // account of what went wrong anywhere in the exchange, and dropping
            // it silently is how a live failure stayed undiagnosable for an
            // hour.
            let reason = serde_json::from_slice::<Value>(body)
                .ok()
                .and_then(|v| {
                    let p = v.get("payload")?;
                    let code = p.get("code").and_then(Value::as_str).unwrap_or("?");
                    let message = p.get("message").and_then(Value::as_str).unwrap_or("");
                    Some(format!("{code}: {message}"))
                })
                .unwrap_or_else(|| "<unreadable payload>".to_string());
            // What an error may end or change, it does only when its sender
            // signed it ([`error_is_proven`]).
            //
            // A client refusing an HCP revocation notice: a non-retryable
            // error ends its delivery as abandoned (hcp.md §8).
            #[cfg(feature = "hcp")]
            if boxed_task(|| hcp::notice_error(state, sender_vid, body)).await {
                return silent();
            }
            // A failed request should fail now rather than sit out its timeout.
            // First, so that an error which answers a waiting request is never
            // taken for a wake refusal.
            let delivered = deliver(state, body).await;
            // A mediator this VTA just asked to wake a device, refusing the
            // task: an older mediator. Expected, and the fallback (the device
            // collects on its next connection) is today's behaviour, so it is
            // consumed quietly and the mediator is not asked again for a while
            // (`messaging::mediator_wake`, #2663).
            if !delivered
                && crate::messaging::mediator_wake::refused_by(state, sender_vid, body).await
            {
                tracing::debug!(
                    sender = %sender_vid,
                    %reason,
                    "mediator refused a wake request; not asking it again for a while"
                );
                return silent();
            }
            tracing::warn!(
                sender = %sender_vid,
                %reason,
                "inbound trust-task error from a peer — terminal, not answered"
            );
            silent()
        }
        // Threaded, so it *may* answer something we sent — but threading alone
        // does not make it a reply. A step-up `approve-response` and a
        // `task-consent/decision` both thread to the request that provoked them
        // and are nonetheless requests: they carry the approval, and dropping
        // them would strand every ceremony waiting on a human. So the waiter
        // decides. If one is holding this thread the document is its answer and
        // goes no further; if not, it is an ordinary request and falls through.
        Inbound::Response if deliver(state, body).await => {
            tracing::debug!(sender = %sender_vid, "inbound response delivered to a waiting request");
            silent()
        }
        // A reply by its *type* that no waiter took (it outlived its waiter)
        // is not a request either: dispatching it answers a peer that asked
        // for nothing with an `unsupportedType` error (#1949).
        // Except a client's acknowledgement of an HCP revocation notice: the
        // notice is retried for up to a day, long after any waiter, and the
        // acknowledgement is what ends it (hcp.md §8). It goes through the
        // request path below — bound to its sender, admitted only through
        // `hcp::is_context_client_task`, freshness and replay checked.
        Inbound::Response
            if !is_hcp_notice_answer(body)
                && serde_json::from_slice::<Value>(body)
                    .is_ok_and(|v| vta_sdk::inbound::names_a_reply(&v)) =>
        {
            tracing::debug!(sender = %sender_vid, "inbound response had no waiter — dropped");
            silent()
        }
        Inbound::Response | Inbound::Request => {
            // The transport's sender is treated as a claim, never as proof of
            // who composed the document (VTI-OPS-021/093: a transport that
            // authenticates its sender does not relieve a producer of signing).
            // Before the sender resolves to any authority the document must
            // prove its composer: a proof verifying as its `issuer`, that issuer
            // being the sender. (A reply delivered to a waiter above answers a
            // request we sent, under a thread id only we and the peer know; the
            // waiter decides how far to trust it.)
            let verified = match bind_document_to_sender(state, sender_vid, body).await {
                Ok(verified) => verified,
                Err(reason) => {
                    tracing::warn!(
                        sender = %sender_vid,
                        ?reason,
                        "trust-task document is not bound to its sender by a proof — refused"
                    );
                    return refuse_without_standing(state, body, reason).await;
                }
            };
            use crate::messaging::auth::Standing;
            use operation_budget::Caller;
            match crate::messaging::auth::resolve_trust_task_sender(state, sender_vid, body).await {
                // Charged once the sender is proven and resolved, before any work
                // (VTI-TRN-029, `operation_budget`): a client with an ACL entry to
                // its own share and the appliance budget, a sender without
                // standing to the unauthenticated budget, so a stranger cannot
                // spend what clients need.
                Ok((auth, standing)) => {
                    let source = match standing {
                        Standing::Acl => ClaimsSource::Sender,
                        Standing::ZeroAuthority => ClaimsSource::Unbacked,
                    };
                    let type_uri = verified.doc().type_uri.to_string();
                    let charged = match standing {
                        Standing::Acl => state
                            .operation_budget
                            .charge(Caller::Client(&auth.did), &type_uri),
                        // A relinquishment whose token verifies for the grant
                        // it names is budgeted per grant, never to the budget
                        // shared by senders without standing (suite question
                        // 62); any other document from such a sender is.
                        Standing::ZeroAuthority => match separate_budget_key(state, verified.doc())
                            .await
                        {
                            Some(key) => state.operation_budget.charge_separately(&key, &type_uri),
                            None => state
                                .operation_budget
                                .charge(Caller::Unauthenticated, &type_uri),
                        },
                    };
                    match charged {
                        // On the heap, built in `boxed_task`'s frame (VTI-08):
                        // inline, the whole spine's future sat in this one,
                        // and in every transport's future above it.
                        Ok(()) => {
                            boxed_task(|| {
                                dispatch_verified_core(
                                    state,
                                    &auth,
                                    source,
                                    verified,
                                    confidentiality,
                                )
                            })
                            .await
                        }
                        Err(refused) => over_budget(state, body, refused).await,
                    }
                }
                Err(e) => {
                    refuse_without_standing(
                        state,
                        body,
                        trust_tasks_rs::RejectReason::PermissionDenied {
                            reason: e.to_string(),
                        },
                    )
                    .await
                }
            }
        }
    }
}

/// Refuse a DIDComm or TSP document from a sender without standing — unbound to
/// its sender, unsigned, or from a sender the ACL does not know — charging the
/// signed refusal to the unauthenticated budget (VTI-TRN-029). Past that
/// budget the document is dropped with no reply: answering would make a flood
/// of refusable documents cost a signature each, which is the work the budget
/// bounds. Below it the refusal is answered as before, so a misconfigured peer
/// still learns why.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
pub(crate) async fn refuse_without_standing(
    state: &AppState,
    body: &[u8],
    reason: trust_tasks_rs::RejectReason,
) -> TrustTaskOutcome {
    let type_uri = ceremony::peek_type_uri(body).unwrap_or_default();
    if state
        .operation_budget
        .charge(operation_budget::Caller::Unauthenticated, &type_uri)
        .is_err()
    {
        return TrustTaskOutcome {
            status: axum::http::StatusCode::NO_CONTENT,
            body: Vec::new(),
            restart: false,
        };
    }
    sign_response(state, reject_trust_task(body, reason)).await
}

/// The answer to a document an operation budget refused, over DIDComm or TSP:
/// a signed, retryable `unavailable` naming when to come back. The document was
/// not executed and its `id` not recorded (VTI-OPS-026), so resending it is a
/// retry. (REST answers the VTA's 429 instead, in `dispatch_trust_task`.)
///
/// Past the unauthenticated budget there is no reply, for the reason
/// [`refuse_without_standing`] gives: a signed answer to each would let
/// strangers spend a signature per message once their budget is gone.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
pub(crate) async fn over_budget(
    state: &AppState,
    body: &[u8],
    refused: operation_budget::Refused,
) -> TrustTaskOutcome {
    if refused.scope == operation_budget::Scope::Unauthenticated {
        return TrustTaskOutcome {
            status: axum::http::StatusCode::NO_CONTENT,
            body: Vec::new(),
            restart: false,
        };
    }
    let retry_after = clock::now()
        .checked_add(refused.retry_after)
        .and_then(|t| vta_sdk::tt_time::to_timestamp(t).ok());
    sign_response(
        state,
        reject_trust_task(
            body,
            trust_tasks_rs::RejectReason::Unavailable { retry_after },
        ),
    )
    .await
}

/// The DID `doc`'s own Data Integrity proof verifies as, when that DID is also
/// its in-band `issuer` (fragment ignored); `None` otherwise. What a reply
/// waiter checks against the peer its request went to.
///
/// The proof is verified over `received` — the document's JSON as it arrived,
/// of which `doc` is the parse — never a re-serialisation of `doc` (VTI-45).
pub(crate) async fn verified_issuer(
    state: &AppState,
    received: &Value,
    doc: &TrustTask<Value>,
) -> Option<String> {
    doc.proof.as_ref()?;
    let signer =
        vti_common::auth::verify_trust_task_issuer(received, &state.trust_task_vm_resolver())
            .await
            .ok()?;
    issuer_if_signer(doc, &signer)
}

/// `signer` without its fragment, when that is `doc`'s `issuer`.
fn issuer_if_signer(doc: &TrustTask<Value>, signer: &str) -> Option<String> {
    let signer = signer.split('#').next().unwrap_or(signer);
    (doc.issuer.as_deref() == Some(signer)).then(|| signer.to_string())
}

/// Whether `error`, received from `sender`, counts as signed by `sender`: its
/// proof verifies as its `issuer`, that is `sender`, and there is a proof under
/// every algorithm `sender` publishes for the purpose and this VTA accepts. An
/// error that names a `recipient` other than this VTA does not count either.
///
/// It says who wrote the error and for whom, not what it answers: the caller
/// compares the thread and the party asked. An error that does not count is
/// logged and changes nothing (Trust Tasks conventions,
/// `vta/dids/_shared/0.7` §21.5 item 7): what it answers stays open, and ends by
/// its own time limit. Asked only of an error that would change something, as
/// the check may read `sender`'s DID document.
#[cfg(any(feature = "didcomm", feature = "tsp", feature = "hcp"))]
pub(crate) async fn error_is_proven(state: &AppState, sender: &str, error: &Value) -> bool {
    let sender = sender.split('#').next().unwrap_or(sender);
    let proven = match TrustTask::<Value>::deserialize(error) {
        Ok(doc) => {
            names_no_other_recipient(state, &doc).await
                && verified_issuer(state, error, &doc).await.as_deref() == Some(sender)
                && carries_every_published_proof(state, sender, error).await
        }
        Err(_) => false,
    };
    if !proven {
        tracing::warn!(
            sender = %sender,
            signed = error.get("proof").is_some_and(|p| !p.is_null()),
            "an error that is not fully signed by its sender for this VTA changes nothing"
        );
    }
    proven
}

/// Whether `doc` names this VTA as its `recipient`, or names none.
#[cfg(any(feature = "didcomm", feature = "tsp", feature = "hcp"))]
async fn names_no_other_recipient(state: &AppState, doc: &TrustTask<Value>) -> bool {
    let Some(recipient) = doc.recipient.as_deref() else {
        return true;
    };
    let recipient = recipient.split('#').next().unwrap_or(recipient);
    let config = state.config.read().await;
    config
        .vta_did
        .as_deref()
        .is_some_and(|own| vta_sdk::did_scid::same_reference(recipient, own))
}

/// Whether `received`, whose proofs verify as `signer`'s, has one under every
/// algorithm `signer` publishes for their purpose and this VTA accepts. A
/// `did:key` publishes one. `false` where `signer`'s document cannot be read.
#[cfg(any(feature = "didcomm", feature = "tsp", feature = "hcp"))]
async fn carries_every_published_proof(state: &AppState, signer: &str, received: &Value) -> bool {
    use vta_sdk::trust_task_proof::{ProofPurpose, PurposeVmResolver as _, proof_set};
    let Some(Ok(proofs)) = received.get("proof").map(proof_set::proof_set) else {
        return false;
    };
    let Some(Ok(purpose)) = proofs
        .first()
        .map(|p| ProofPurpose::parse(&p.proof_purpose))
    else {
        return false;
    };
    match state
        .trust_task_vm_resolver()
        .published_key_types(signer, purpose)
        .await
    {
        Ok(published) => proof_set::require_published_algorithms(&proofs, &published).is_ok(),
        Err(_) => false,
    }
}

/// Hand a reply to its waiter, if the peer the request went to signed it.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
pub(crate) async fn deliver_reply(state: &AppState, body: &[u8]) -> bool {
    let Ok(received) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    // Verify only a document some waiter could take (#2624).
    if !state.pending_replies.is_waiting(&received) {
        return false;
    }
    let Ok(doc) = TrustTask::<Value>::deserialize(&received) else {
        return false;
    };
    let signer = verified_issuer(state, &received, &doc).await;
    state.pending_replies.complete(&received, signer.as_deref())
}

/// Require `body` to carry a Data Integrity proof that verifies as its in-band
/// `issuer`, and that issuer to be `sender_vid` (fragment ignored): the proof
/// VM's controller, the issuer and the transport-reported sender must be one
/// DID. Applied to every document from an intrinsic-sender transport (DIDComm,
/// TSP), whose sender is treated as a claim rather than a proof.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
pub(crate) async fn bind_document_to_sender(
    state: &AppState,
    sender_vid: &str,
    body: &[u8],
) -> Result<received::VerifiedDocument, RejectReason> {
    let received: Value =
        serde_json::from_slice(body).map_err(|e| RejectReason::MalformedRequest {
            reason: format!("not a Trust Task document: {e}"),
        })?;
    bind_received_to_sender(state, sender_vid, received).await
}

/// [`bind_document_to_sender`] over the JSON the bytes already parsed to. The
/// answer is the document parsed and, when it carries a proof, verified — once
/// for the whole dispatch ([`received::VerifiedDocument`], #2624).
#[cfg(any(feature = "didcomm", feature = "tsp"))]
pub(crate) async fn bind_received_to_sender(
    state: &AppState,
    sender_vid: &str,
    received: Value,
) -> Result<received::VerifiedDocument, RejectReason> {
    let sender = sender_vid.split('#').next().unwrap_or(sender_vid);
    let malformed = |e: serde_json::Error| RejectReason::MalformedRequest {
        reason: format!("not a Trust Task document: {e}"),
    };
    // The JSON as received is what the proof is verified over (VTI-45); the
    // typed document is its parse, read for `issuer` and `type`.
    let doc = TrustTask::<Value>::deserialize(&received).map_err(malformed)?;
    if doc.proof.is_none() {
        // A public task's specification declares the request proof OPTIONAL,
        // and it is accepted unsigned over HTTPS; refusing the same document
        // over DIDComm or TSP would make the requirement depend on the
        // transport, which VTI-OPS-021 forbids. A proof that IS attached is
        // still verified and bound below.
        if is_public_task(&doc.type_uri.for_routing().to_string()) {
            return Ok(received::VerifiedDocument::new(received, doc, None));
        }
        return Err(RejectReason::ProofRequired);
    }
    let verified = received::verify_received(&received, &state.trust_task_vm_resolver())
        .await
        .map_err(|e| RejectReason::ProofInvalid {
            reason: e.to_string(),
        })?;
    let signer = verified.as_str();
    let signer = signer.split('#').next().unwrap_or(signer);
    match doc.issuer.as_deref() {
        Some(issuer) if issuer == signer && issuer == sender => Ok(
            received::VerifiedDocument::new(received, doc, Some(verified)),
        ),
        Some(issuer) if issuer != signer => Err(RejectReason::ProofInvalid {
            reason: "the proof verifies as a DID other than the document's issuer".to_string(),
        }),
        Some(issuer) => Err(RejectReason::IdentityMismatch(
            trust_tasks_rs::ConsistencyError::IssuerMismatch {
                in_band: issuer.to_string(),
                transport: sender.to_string(),
            },
        )),
        None => Err(RejectReason::MalformedRequest {
            reason: "a document carried over this transport must name its issuer".to_string(),
        }),
    }
}

/// What the spine is handed: the bytes as received (REST, and every caller
/// that has not bound the document to a sender), or a document a DIDComm/TSP
/// sender binding already parsed and verified.
enum SpineInput<'a> {
    Bytes(&'a [u8]),
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    Verified(Box<received::VerifiedDocument>),
}

/// The dispatch over claims used as given, for tests that state their caller's
/// claims without storing an entry. Every production entry point names where
/// its claims came from ([`ClaimsSource`]).
#[cfg(test)]
pub(crate) async fn dispatch_trust_task_core(
    state: &AppState,
    auth: &AuthClaims,
    body: &[u8],
    confidentiality: transport::TransportConfidentiality,
) -> TrustTaskOutcome {
    dispatch_spine(
        state,
        auth,
        ClaimsSource::Unbacked,
        SpineInput::Bytes(body),
        confidentiality,
    )
    .await
}

/// [`dispatch_trust_task_core`] for a document [`bind_document_to_sender`]
/// already parsed and verified: neither is done again (#2624).
#[cfg(any(feature = "didcomm", feature = "tsp"))]
pub(crate) async fn dispatch_verified_core(
    state: &AppState,
    auth: &AuthClaims,
    source: ClaimsSource,
    verified: received::VerifiedDocument,
    confidentiality: transport::TransportConfidentiality,
) -> TrustTaskOutcome {
    dispatch_spine(
        state,
        auth,
        source,
        SpineInput::Verified(Box::new(verified)),
        confidentiality,
    )
    .await
}

async fn dispatch_spine(
    state: &AppState,
    auth: &AuthClaims,
    source: ClaimsSource,
    input: SpineInput<'_>,
    confidentiality: transport::TransportConfidentiality,
) -> TrustTaskOutcome {
    let outcome = transport::with_confidentiality(confidentiality, async move {
        dispatch_trust_task_inner(state, auth, source, input).await
    })
    .await;
    // Before the conformance observation below, so what that layer sees is what
    // ships rather than a document one proof short of it.
    let outcome = sign_response(state, outcome).await;
    // Observe the real response against the schema its own `type` names. Here
    // rather than in the REST route because REST is one of three transports
    // through this function — DIDComm and TSP read `outcome.body` directly, and
    // an HTTP-layer check would be blind to both. Compiled out of production
    // builds; see `test_support::response_conformance`.
    #[cfg(any(test, feature = "test-support"))]
    let outcome =
        match crate::test_support::response_conformance::observe(outcome.status, &outcome.body) {
            Some(body) => TrustTaskOutcome {
                status: axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                body,
                restart: outcome.restart,
            },
            None => outcome,
        };
    // The one place a restart is armed, for every transport and for in-process
    // callers that never send the outcome anywhere (the backstop covers those).
    // Each transport releases it once its reply is out (`fire_on_drop`).
    if outcome.restart {
        state.restart_gate.request();
    }
    outcome
}

/// [`dispatch_auth_family`] for a DIDComm or TSP peer, charged first to the
/// unauthenticated budget (VTI-TRN-029, `operation_budget`). A peer logging in
/// has no standing yet, and these transports have no per-IP limiter to bound
/// it; REST does, so its login steps call [`dispatch_auth_family`] directly.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
pub(crate) async fn dispatch_auth_family_from_peer(
    state: &AppState,
    body: &[u8],
) -> TrustTaskOutcome {
    let type_uri = ceremony::peek_type_uri(body).unwrap_or_default();
    match state
        .operation_budget
        .charge(operation_budget::Caller::Unauthenticated, &type_uri)
    {
        // The size an unauthenticated caller is held to over HTTPS, decided
        // before the document's proof is read.
        Ok(()) if body.len() > PUBLIC_TASK_BODY_LIMIT => {
            let refusal = malformed_request_response(format!(
                "a sign-in document is limited to {PUBLIC_TASK_BODY_LIMIT} bytes"
            ));
            sign_response(state, refusal).await
        }
        Ok(()) => dispatch_auth_family(state, body).await,
        Err(refused) => over_budget(state, body, refused).await,
    }
}

/// The pre-session auth family's own tiny "core", parallel to
/// [`dispatch_trust_task_core`] but bypassing it entirely — see
/// `auth::owns`/`auth::dispatch_pre_session`'s module doc for why. Every
/// transport (REST, DIDComm, TSP) calls this instead of
/// `dispatch_trust_task_core` once it recognizes the inbound `type` as a
/// member of the family, so the three still converge on one function, signed
/// the same way and (in test builds) checked against its own schema the same
/// way — just not the ACL-gated one.
pub(crate) async fn dispatch_auth_family(state: &AppState, body: &[u8]) -> TrustTaskOutcome {
    let outcome = auth::dispatch_pre_session(state, body).await;
    let outcome = sign_response(state, outcome).await;
    #[cfg(any(test, feature = "test-support"))]
    let outcome =
        match crate::test_support::response_conformance::observe(outcome.status, &outcome.body) {
            Some(body) => TrustTaskOutcome {
                status: axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                body,
                restart: outcome.restart,
            },
            None => outcome,
        };
    // The one place a restart is armed, for every transport and for in-process
    // callers that never send the outcome anywhere (the backstop covers those).
    // Each transport releases it once its reply is out (`fire_on_drop`).
    if outcome.restart {
        state.restart_gate.request();
    }
    outcome
}

/// The dispatch spine proper. Split from [`dispatch_trust_task_core`] only so
/// the transport scope wraps every path out of it, including the early
/// rejections — a handler that reads the transport must never see a scope that
/// was skipped because the envelope failed validation first.
///
/// This layer parses the envelope and attaches the superseded-task signal; the
/// checks and dispatch are in [`dispatch_trust_task_validated`], for the same
/// wrap-every-exit reason.
async fn dispatch_trust_task_inner(
    state: &AppState,
    auth: &AuthClaims,
    source: ClaimsSource,
    input: SpineInput<'_>,
) -> TrustTaskOutcome {
    // 1. Parse the envelope — once (#2624). The JSON is kept verbatim: every
    // proof on this document is verified over what was received, never over a
    // re-serialisation of `doc` (VTI-45); `doc` is its typed parse.
    let (received, doc, proof) = match input {
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        SpineInput::Verified(verified) => verified.into_parts(),
        SpineInput::Bytes(body) => {
            let received: Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                // No `type` to attribute the request to, so nothing to count
                // and no successor to name. The one exit that legitimately
                // carries no deprecation signal.
                Err(e) => return body_parse_error_response(&e.to_string()),
            };
            let doc = match TrustTask::<Value>::deserialize(&received) {
                Ok(d) => d,
                Err(e) => return body_parse_error_response(&e.to_string()),
            };
            (
                std::sync::Arc::new(received),
                doc,
                None::<received::VerifiedSigner>,
            )
        }
    };

    // 2. Is this an answer rather than a question?
    //
    // A document that threads to a request this agent sent belongs to whoever
    // is waiting for it, not to the dispatcher. Checked here, before any
    // authorization or dispatch, because that is what it is: a reply carries no
    // authority and asks for nothing, and running it through the request
    // pipeline would at best refuse it and at worst execute it.
    //
    // Here rather than in a transport for two reasons. It is a fact about the
    // *document* (`threadId`, SPEC §4.9), and this is the one place documents
    // are read. And every transport gets it at once — TSP is what needs it,
    // because its binding has no request/response of its own, but nothing about
    // this is TSP-specific.
    //
    // An empty body is the "nothing goes back" signal the transports already
    // understand: `handle_tsp` drops an empty reply rather than sealing one.
    //
    // The proof is verified for this only when some waiter holds the thread
    // (#2624), and not again when the sender binding already verified it.
    if state.pending_replies.is_waiting(&received)
        && state.pending_replies.complete(
            &received,
            match &proof {
                Some(signer) => issuer_if_signer(&doc, signer.as_str()),
                None => verified_issuer(state, &received, &doc).await,
            }
            .as_deref(),
        )
    {
        tracing::debug!(
            thread_id = ?doc.thread_id,
            "inbound document delivered to a waiting request"
        );
        return TrustTaskOutcome {
            status: axum::http::StatusCode::NO_CONTENT,
            body: Vec::new(),
            restart: false,
        };
    }

    // Superseded-task signalling wraps everything below, for the same reason
    // `mark_superseded` is a layer rather than a call inside each of the 56
    // REST handlers: [`dispatch_trust_task_validated`] has a dozen early
    // returns — expiry, wrong recipient, replay, schema validation, the policy
    // gate — and a signal applied at only some of them is worse than none.
    // Removal is gated on this counter reading zero; a URI that goes quiet
    // because its callers are all being rejected before the hook would read as
    // "nobody sends this any more" and be deleted out from under them.
    //
    // Read from the URI as it *arrived*, before the 0.2 down-convert rewrites
    // `doc.type_uri`: what is being measured is what the client sent, and
    // reading it after the rewrite would count every 0.2 caller as a 0.1 one
    // and hold the metric off zero permanently.
    let superseded = crate::deprecation::superseded_task(&doc.type_uri.for_routing().to_string());

    // `Box::pin` rather than a bare `.await`: the callee's state machine
    // inlines every handler's future through `dispatch_typed`, so awaiting it
    // by value would nest that whole thing inside this frame as well. It does
    // not fit — a debug build of `--workspace` (where feature unification turns
    // on `tee` and the rest) overflowed the test-thread stack in
    // `tests/mock_vta.rs` the moment this split was introduced. Boxing puts the
    // large half on the heap and leaves a pointer here.
    // Audit context, captured before `doc` moves into dispatch.
    //
    // **This lives here, not in the callee, and that is the entire point.**
    // It used to sit inside `dispatch_trust_task_validated`, a few lines above
    // that function's `return outcome` — which meant it recorded the outcomes
    // that reached the bottom of the function and none of the ones that did
    // not. The comment two blocks up already names the problem from the
    // deprecation hook's side: that function "has a dozen early returns —
    // expiry, wrong recipient, replay, schema validation, the policy gate".
    // Every one of them skipped the audit.
    //
    // So the blanket vault audit's own doc-comment — "read or write, success
    // or denied — produces exactly one persisted audit row" — was true only of
    // denials the *handler* raised. A document refused at the envelope gate
    // left nothing at all, for any task in any family. That is the refusal an
    // incident review most wants: not "the handler said no", but "something
    // arrived claiming to be this, signed like this, and never got that far".
    //
    // Hoisting it one frame makes coverage structural rather than a property
    // of where the returns happen to be. A fourteenth early return added
    // tomorrow inherits it, which is the only version of this that stays true.
    let dispatch_audit = DispatchAudit::capture(&doc);

    // Built in `boxed_task`'s frame rather than this one (VTI-08): inline, a
    // debug build keeps a slot here for the validated future and another for
    // the task-local wrapper around it.
    let mut outcome = boxed_task(|| {
        received::scope_parsed(
            received,
            Some(doc.clone()),
            proof,
            dispatch_trust_task_validated(state, auth, source, doc),
        )
    })
    .await;

    dispatch_audit.record(state, &auth.did, &outcome).await;

    if let Some(task) = superseded {
        // Whatever the outcome. A superseded task that was *rejected* is still
        // a client sending a URI we want to stop serving, and a client about to
        // retry is the one most in need of knowing what to retry onto.
        crate::deprecation::note_superseded_task(task);
        crate::deprecation::annotate_superseded(&mut outcome.body, task);
    }

    outcome
}

/// Everything after the envelope parses: framework checks, replay, schema
/// validation, idempotency, the policy gate, and typed dispatch.
///
/// Split from [`dispatch_trust_task_inner`] so the deprecation signal there
/// wraps every exit path out of this function, not just the last one.
/// How this consumer's transports map onto the Framework 0.5.0 document
/// lifecycle.
///
/// 0.5.0 adds a normative state table — `received` → `validated` → `accepted` →
/// {`executing`, `suspended`} → {`responded`, `errored`, `cancelled`,
/// `expired`} — and requires that **a transport binding map it onto its own
/// protocol**. The upstream work does that for the five published binding
/// crates; it does not reach here, because this workspace uses exactly one item
/// from them (`trust_tasks_https::status_for_code`) and dispatches through its
/// own spine. So the mapping is written down here, against the code that
/// actually implements it.
///
/// All three transports converge on [`dispatch_trust_task_core`], so the
/// state machine is **one** implementation with three renderings:
///
/// | state | where it happens | what the producer sees |
/// |---|---|---|
/// | `received` | the transport hands bytes to the spine | nothing |
/// | `validated` | `validate_freshness` → `validate_basic` → payload schema | nothing, or a `trust-task-error` |
/// | `accepted` | the accepted-id claim succeeds (`Fresh`) | nothing |
/// | `executing` | the handler runs | nothing |
/// | `responded` | `success_response` | `<type>#response` |
/// | `errored` | `reject_with` | `trust-task-error` |
/// | `expired` | `validate_freshness` / `validate_basic` refuse | `trust-task-error`, code `expired` |
///
/// Two states this service does not implement, named so their absence is a
/// decision rather than an oversight:
///
/// - **`suspended`** — there is no `trust-task-control` surface here, so no
///   document can suspend one in flight. A task runs to a terminal state or
///   fails.
/// - **`cancelled`** — nothing stops a task on the consumer's own initiative
///   once accepted. The nearest thing is a policy refusal, which happens
///   *before* acceptance and is therefore `errored`, not `cancelled`.
///
/// # Silence signifies no state
///
/// 0.5.0 settles four contradictory readings of an absent reply on one rule:
/// **the absence of a reply distinguishes no two states**, and a producer
/// **MUST NOT** infer any state from it.
///
/// This service has one place where silence is emitted deliberately, and it is
/// conformant: a duplicate whose first execution recorded no response is
/// answered with `204` ([`dispatch_trust_task_validated`]). That is the
/// fire-and-forget disposition of §7.2, not a claim about state — and the
/// in-flight case is `202` precisely so the two are not conflated.
///
/// The producer-side rule binds the **SDK**, not the spine: a client must not
/// read a timeout as failure and reissue a consequential task. That is what
/// `VtaClient::idempotent` and the delivery layer are for, and it is why
/// `receive_next` returns `Ok(None)` on timeout — "nothing arrived", not
/// "nothing happened".
mod lifecycle_mapping {}

/// How this consumer bounds a Trust Task document in time, and therefore how
/// long its duplicate-execution record must be kept.
///
/// The two are **one** decision, which is why `trust_tasks_rs` passes them as a
/// single `ConsumeChecks` argument and why `retain_until` is derived from this
/// rather than from a TTL of its own. SPEC §7.2 (*Bounding the record*) makes
/// the acceptance window and the record's retention the same bound: a consumer
/// "**MUST NOT** accept for execution a document older than the window over
/// which it retains records".
///
/// # Why a window at all
///
/// #1126 shipped this without one, leaving the record bounded by
/// `trust_tasks_rs::InMemoryReplayGuard`'s capacity. That is not "no expiry so entries live
/// forever" — it is LRU, which makes the window **load-dependent**: quiet
/// service, effectively unbounded protection; busy service, an eviction horizon
/// that can fall *below* any sensible acceptance window, so a replay arriving
/// after its `id` was evicted executes a second time. The defence was weakest
/// exactly when the service was busiest, which is the wrong way round and is
/// what this closes.
///
/// # Why ten minutes
///
/// The library's `DEFAULT_MAX_AGE` is five, "long enough to survive a mediator
/// queue, a retry with backoff, and a modest clock disagreement". This service
/// routes over a mediator that can hold a message while a recipient reconnects,
/// so it takes double that — the same 600s the retired
/// `replay::check_and_record` used as its dedup TTL, now bounding acceptance as
/// well as retention so the two cannot drift apart.
///
/// A deployment whose transport buffers for longer must widen this **and** the
/// guard's retention together; §7.2 makes them one bound, and widening either
/// alone reintroduces exactly the gap above.
///
/// # Why `issuedAt` is required
///
/// A window alone does not make every accepted document boundable, and the two
/// gaps it leaves both land on the producer as an answer it cannot act on.
///
/// **A document carrying neither timestamp is answered `expired`.** Under a
/// bare `with_max_age`, `validate_freshness` refuses it as
/// `Stale { detail: Unboundable }`, which the library maps to the wire code
/// `expired` because §8.3 defines no narrower one. But that check runs here,
/// at the top of [`dispatch_trust_task_validated`] — some 250 lines before
/// `schema_index::spec_policy_for(..).enforce(..)`, which for the 105 of 209
/// indexed specs that declare `IS_ISSUED_AT_REQUIRED` would have answered
/// `malformedRequest` naming `ISSUED_AT_REQUIRED_BY_SPEC`. The spec's own rule
/// — the one that names the missing member — was unreachable for every one of
/// them. `expired` names a document that was once acceptable and tells the
/// producer to wait; this one was never acceptable, and waiting then reissuing
/// the same shape loops. The crate says the same on `IS_ISSUED_AT_REQUIRED`:
/// `expired` "would misdescribe a document that was never acceptable". It is
/// the principle `a_future_dated_document_is_malformed_not_expired` pins.
///
/// **A document carrying only `expiresAt` has no bounded acceptance window.**
/// A stated expiry replaces the maximum age (VTI-OPS-024), clamped to thirty
/// days after `issuedAt` (VTI-OPS-028). With no `issuedAt` there is nothing to
/// count the thirty days from, so `expiresAt = now + 10 years` would be
/// accepted for ten years, and §7.2 makes the replay record's retention that
/// same bound: the producer would decide how long this consumer must remember
/// its `id`. Requiring `issuedAt` makes the last instant any accepted document
/// can return provable, which is what [`retain_until`] keeps the record to.
///
/// # What this refuses that a conforming producer may send
///
/// This is a **consumer posture, stricter than most specs**, and it is worth
/// being exact about the cost. 104 of the 209 URIs `spec_policy_for` answers
/// for — the read-shaped ones: `acl/list`, `auth/whoami`, `config/show`,
/// `device/heartbeat` — leave `issuedAt` OPTIONAL, so a producer of one may
/// legitimately omit it.
///
/// For all but one shape that costs nothing, because the refusal already
/// happens: a document with neither timestamp is refused today as `expired`,
/// and this only changes the code to one the producer can act on. The single
/// shape that moves from accepted to refused is **`expiresAt` present,
/// `issuedAt` absent** — refused now because its acceptance window, and
/// therefore this VTA's retention obligation, would be the producer's to set.
///
/// That is the posture `FreshnessPolicy::consequential` describes, at this
/// service's window. The crate scopes it to "any specification whose execution
/// is consequential, which is exactly the set for which item 11 applies" — and
/// this spine applies item 11 to **every** document it dispatches, `whoami`
/// included, so the qualifying set here is all of them.
pub(super) fn freshness_policy() -> trust_tasks_rs::FreshnessPolicy {
    // The window this node also advertises in its `trust-task-discovery/0.3`
    // answer (VTI-TRN-047): one value, so the two cannot drift.
    vti_common::trust_task::acceptance::VTI_ACCEPTANCE_WINDOW
        .freshness_policy()
        .requiring_issued_at()
}

/// How long the duplicate-execution record for `doc` must be kept: its
/// acceptance end plus the skew (VTI-OPS-029), which SPEC §7.2 makes the end of
/// this consumer's willingness to execute it. See
/// [`vti_trust_task_server::retain_until`].
///
/// A stated `expiresAt` is honoured up to thirty days after `issuedAt`
/// (VTI-OPS-028), so this is up to thirty days and never the ten-minute
/// window alone: a record dropped while its document is still acceptable lets
/// a replay execute twice. The horizon is what keeps a producer from deciding
/// how long this node must remember an `id`.
fn retain_until(
    doc: &TrustTask<Value>,
    now: std::time::SystemTime,
) -> Option<std::time::SystemTime> {
    vti_trust_task_server::retain_until(&freshness_policy(), doc, now)
}

/// Apply this node's own §7.2 receipt checks to a document **carried** to it rather than sent
/// to it — a notification a client deposits (`vta/notifications/deposit/0.1`, VTI-NTF-055):
/// the acceptance window, `expiresAt`, and the record of accepted document identifiers
/// (VTI-OPS-024, VTI-OPS-026, VTI-OPS-027, VTI-KEY-107), all at `now`, the time of the
/// hand-over. The caller has already established that the document is addressed to a DID this
/// VTA holds keys of; its `recipient` is not compared with the VTA's own DID.
///
/// `Ok(Some(claim))`: first seen, and its identifier is now claimed in the same record direct
/// deliveries are; the caller completes the claim once the document is held, or releases it
/// when the hand-over failed for a reason the producer may correct and resend. `Ok(None)`: a
/// repeat of a document already accepted — answered as the original was, never refused (§7.2
/// *Disposition of a duplicate*). A *different* document under an accepted identifier is
/// `IdConflict`.
pub(crate) async fn admit_carried_document(
    state: &AppState,
    doc: &TrustTask<Value>,
    now: std::time::SystemTime,
) -> Result<Option<vti_trust_task_server::Claim>, RejectReason> {
    doc.validate_freshness(now, &freshness_policy())?;
    if let Some(recipient) = doc.recipient.as_deref() {
        doc.validate_basic(now, recipient)?;
    }
    match state
        .accepted_ids()
        .claim(doc, retain_until(doc, now), now)
        .await
    {
        Ok(Acceptance::Fresh(claim)) => Ok(Some(claim)),
        Ok(Acceptance::Duplicate { .. }) => Ok(None),
        Ok(Acceptance::Conflict) => Err(RejectReason::IdConflict),
        Err(vti_trust_task_server::AcceptedIdsError::NotDigestible(e)) => {
            Err(RejectReason::MalformedRequest {
                reason: format!("cannot canonicalise the carried document: {e}"),
            })
        }
        Err(e) => Err(e.reject_reason()),
    }
}

async fn dispatch_trust_task_validated(
    state: &AppState,
    auth: &AuthClaims,
    source: ClaimsSource,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    // 2. Framework §7.2 items 4 + 5 — expiry + recipient
    //    enforcement. Closes L5 from the May 2026 security
    //    review: the hand-rolled dispatcher previously skipped
    //    these, so a Trust-Task envelope addressed at a
    //    different recipient would be silently accepted and an
    //    expired envelope would be honoured.
    //
    //    Audience binding (proof + recipient required for non-
    //    bearer specs, framework §7.2 item 8) is typed —
    //    `enforce_audience_binding` needs `P: Payload`, so each
    //    slice's typed handler runs it after `parse_payload`.
    // One instant for every temporal decision in this dispatch: the freshness
    // bound and the replay record's retention are the same bound (SPEC §7.2),
    // so reading the clock twice could place them on opposite sides of it.
    let now = clock::now();
    {
        // SPEC §4.2 / §7.2 item 4 + Framework 0.5.0 Consumer Requirements item
        // 13. Checked before `validate_basic` because it is decided from the
        // document alone, before any resolution, verification or execution
        // work, and because one of its rules changes how the *other* member
        // reads.
        //
        // This was a hand-rolled `check_freshness_bounds` between #1117 and
        // this change, because `trust-tasks-rs` 0.12 — which ships the real
        // thing — was blocked on an external crate. It is the library's now.
        if let Err(reason) = doc.validate_freshness(now, &freshness_policy()) {
            return reject_with(&doc, reason);
        }
        let vta_did = state.config.read().await.vta_did.clone();
        if let Some(my_vid) = vta_did.as_deref()
            && let Err(reason) = doc.validate_basic(now, my_vid)
        {
            return reject_with(&doc, reason);
        }
        // No vta_did configured → service is in setup; skip
        // the recipient check (no identity to bind against).
        // Production VTAs always have vta_did set by `vta setup`.
    }

    // 2b. SPEC §7.2 item 11 — the duplicate-execution record.
    //
    // Replaces this service's own `replay::check_and_record`, which keyed on
    // `(actor, id)` and kept no digest. Two consequences of that, both closed
    // here:
    //
    // - **`idConflict` was never produced.** Item 11 requires that a
    //   *different* document arriving under an already-accepted `id` be
    //   rejected, and requires it not be treated as a retry of the original.
    //   Without a digest the two are indistinguishable, so a different document
    //   was silently absorbed as a duplicate — the one outcome §8.4 and §7.2
    //   both rule out.
    // - **The key was wrong.** §7.2 (*Keying and comparison*) fixes the key as
    //   the document `id` alone; scoping it by actor let two callers each spend
    //   the same id.
    //
    // Record-before-dispatch is preserved: the claim happens before the handler
    // runs, so a crash between claiming and the effect landing leaves a retry
    // refused rather than double-applied — the safe direction for a mutating
    // task.
    // Record-before-dispatch is preserved: the claim happens before the handler
    // runs, so a crash between claiming and the effect landing leaves a retry
    // answered as a duplicate rather than double-applied — the safe direction
    // for a mutating task.
    //
    // The record is in the store (`AppState::accepted_ids`), not a process-local
    // map. VTI-OPS-026 bounds it by the acceptance window, and a restart falls
    // inside that window as readily as anything else does: a document accepted
    // a minute before a restart was still acceptable after it, and with the
    // in-memory guard this replaced its replay executed a second time. A map is
    // also capacity-evicted, so a burst of distinct documents could push a live
    // record out before its deadline. VTI-OPS-027 requires one record across
    // every binding; all three transports reach it through here.
    let claim = match state
        .accepted_ids()
        .claim(&doc, retain_until(&doc, now), now)
        .await
    {
        Ok(Acceptance::Fresh(claim)) => claim,
        // A re-delivered `hcp/grants/request` whose first execution finished:
        // its response carried a token and so was never recorded, and the
        // protocol answers the copy with a newly minted token for the same
        // grant (hcp.md §5.2), so it reaches the handler again. The claim
        // stands as it is; nothing is recorded for the copy.
        Ok(Acceptance::Duplicate {
            prior_response: None,
            in_flight: false,
        }) if reissued_on_redelivery(&doc.type_uri.for_routing().to_string()) => {
            return boxed_task(move || dispatch_claimed(state, auth, source, doc)).await;
        }
        Ok(Acceptance::Duplicate {
            prior_response,
            in_flight,
        }) => {
            // §7.2 (*Disposition of a duplicate*): "In no case is a duplicate
            // reported as `taskFailed`; the task did not fail, it already
            // happened." This service used to answer one with exactly that.
            return match prior_response {
                // HCP 5.6, the suite's question 71: a saved response that
                // discloses an entry is never replayed at or after its
                // `useUntil`; the copy is answered with the completion-only
                // result.
                Some(v)
                    if let Some(completion) =
                        completion_on_replay(&doc.type_uri.for_routing().to_string(), &v, now) =>
                {
                    helpers::success_response(&doc, completion)
                }
                Some(v) => match serde_json::to_vec(&v) {
                    Ok(body) => TrustTaskOutcome {
                        status: axum::http::StatusCode::OK,
                        body,
                        restart: false,
                    },
                    Err(e) => reject_with(
                        &doc,
                        RejectReason::InternalError {
                            reason: format!("prior response is unserialisable: {e}"),
                        },
                    ),
                },
                // Nothing recorded, and the two reasons need different
                // answers — which is why the verdict carries `in_flight`.
                None if in_flight => TrustTaskOutcome {
                    // §7.2: "Where the original execution is still in progress,
                    // the consumer SHOULD return or expose the existing
                    // execution state rather than begin another." `202` is the
                    // only honest code: `200` claims a result that does not
                    // exist yet, `409` a conflict that does not exist (it is
                    // the same document), and any error code reports a failure
                    // §7.2 forbids reporting for a duplicate.
                    status: axum::http::StatusCode::ACCEPTED,
                    body: Vec::new(),
                    restart: false,
                },
                // Fire-and-forget, or a response this service does not keep:
                // silence is the correct disposition. Never `taskFailed` — the
                // task did not fail, it already happened.
                None => TrustTaskOutcome {
                    status: axum::http::StatusCode::NO_CONTENT,
                    body: Vec::new(),
                    restart: false,
                },
            };
        }
        Ok(Acceptance::Conflict) => {
            return reject_with(&doc, RejectReason::IdConflict);
        }
        // Fail closed. A consumer that cannot establish whether a document is
        // a duplicate has not satisfied item 11, so it must not execute.
        // `unavailable` (retryable, no `retryAfter` — there is no outage window
        // to quote) when the record could not be read or written; the document
        // itself is the problem when it cannot be canonicalised.
        Err(e) => return reject_with(&doc, e.reject_reason()),
    };

    let type_uri = doc.type_uri.for_routing().to_string();
    // On the heap (VTI-08), as at the re-delivery above: the policy gate and
    // the handler's dispatch make this the largest future on the spine.
    let outcome = boxed_task(move || dispatch_claimed(state, auth, source, doc)).await;

    // Close out the claim, on **every** path out of `dispatch_claimed` — the
    // reason it is a function of its own. Before it was, a document refused
    // after the claim (schema, spec policy, proof, idempotency) returned early
    // and left its `id` spent as "in flight" for the rest of the window, so a
    // corrected resend under the same `id` was answered `202` and never ran.
    //
    // - **Succeeded** → record the response, so a §8.4 retry is *answered with
    //   the result* rather than absorbed in silence.
    // - **Failed** → release the claim: the effect never happened, and a
    //   corrected resend under the same `id` must be allowed to run.
    if outcome.status.is_success() {
        // A response that discloses a secret (a key's private half, the sealed
        // root mnemonic) is never kept: the record would hold it in the store
        // for the whole retention window and hand it to whoever presents the
        // same document again. A duplicate of such a task is absorbed with no
        // body instead. The effect still happened once and the claim still
        // stands, so §7.2 item 11 holds. A member's personal label is not kept
        // either ([`carries_personal_state`]), nor a ballot ([`carries_ballot`]).
        let recorded = if !records_response(&type_uri) {
            None
        } else {
            serde_json::from_slice::<serde_json::Value>(&outcome.body).ok()
        };
        claim.completed(recorded.as_ref()).await;
    } else {
        claim.release().await;
    }

    outcome
}

/// Everything after the §7.2 item 11 claim: the session binding, payload and
/// spec-policy checks, proof verification, idempotency, the policy gate and
/// typed dispatch. Its caller settles the claim on whatever this returns, so an
/// early return here is never a spent `id`.
async fn dispatch_claimed(
    state: &AppState,
    auth: &AuthClaims,
    source: ClaimsSource,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    // 3. Session-pubkey binding pre-check.
    //
    // Once `AuthClaims` carries `session_pubkey_b58btc` (Phase 3 work,
    // mirrors `webvh-service`'s pattern) the dispatcher will enforce
    // that the proof's `verificationMethod` matches the JWT-bound
    // pubkey before any handler runs. Phase 2 scaffold elides this —
    // no passkey-bound sessions exist yet on the VTA side.
    let _ = auth;

    // 4. Dispatch by type URI.
    //
    // The bearer-authed `vault/*` specs whose handlers model the wire with the
    // kebab-cased storage types have their enum values rewritten at the
    // declared paths on the way in and out (see `wire_v0_2`). The Type URI is
    // not rewritten: the dispatch table registers the served version.
    let type_uri = doc.type_uri.for_routing().to_string();

    // Name every inbound trust task at the one point all three transports (TSP,
    // DIDComm, REST) converge, after the envelope parses. Without this the
    // per-transport dispatch logs report only sender + status, so you cannot
    // tell a `dids/update` submit from a `task-consent/decision` — which made a
    // consent loop (requester re-submits pile up, the approver's decision never
    // arrives) impossible to distinguish from the log alone.
    if logs_receipt(&type_uri) {
        tracing::info!(
            type_uri = %type_uri,
            actor = %auth.did,
            id = %doc.id,
            "trust-task received"
        );
    }

    // Payload schema validation — before the policy gate, and deliberately not
    // behind `policy.enforcement`.
    //
    // This is not a policy decision. It is the question of whether the document
    // means what its sender thinks it means, and it has to be answered before
    // anything else reads the payload: before the class is derived from it, before
    // a policy is evaluated on it, before a handler is dry-run against it to tell
    // a human what it will do.
    //
    // The bug that put this here: a caller sent `expectedVersionId` — the
    // optimistic-concurrency precondition — and the handler's type expected
    // `expected_version_id`. Serde matched no field, nothing rejected the unknown
    // member, and the precondition simply never applied. Updates published with no
    // lost-update protection while the caller's own source read as though the
    // danger were handled. The member was not *wrong*; it was **unrecognised**,
    // and nothing was watching for that.
    //
    // A silently-ignored member is worse than a rejected one. A rejected one you
    // find out about.
    if let Some(reject) = validate_payload(state, &type_uri, &doc).await {
        return reject;
    }

    // SPEC §7.2's *flag-driven* checks — the ones a specification declares
    // rather than a consumer chooses:
    //
    // * item 5b  — `recipient` REQUIRED
    // * item 7a  — `proof` REQUIRED
    // * item 8   — audience binding (proof present, no in-band recipient, on a
    //              non-bearer spec)
    // * §7.3 17  — `issuedAt` REQUIRED for a consequential task
    //
    // None of these were enforced. `enforce_spec_policy` reads them off the
    // typed payload's codegen-emitted constants, and this spine holds a
    // `TrustTask<Value>` — so the check sat behind a `P` nothing here has. The
    // comment further up still claimed "each slice's typed handler runs it
    // after `parse_payload`"; no handler did, and that comment was the only
    // occurrence of the name in this repo.
    //
    // `spec_policy_for` (trust-tasks-rs 0.17.1, trustoverip/dtgwg-trust-tasks-tf#321)
    // keys the same constants by URI, which is what a URI-dispatching consumer
    // can actually use. `SpecPolicy::enforce` is the same code path the typed
    // method takes, so the two cannot drift as new flag-driven rules land.
    //
    // Runs after schema validation, for the same reason schema validation runs
    // before the policy gate: a document that is not the shape it claims should
    // be refused for *that*, with the schema's own message, rather than for a
    // missing member the reader would then have to interpret.
    //
    // `None` means this build knows no spec for the URI — the unspecced-task
    // case `validate_payload` has already decided about, per
    // `policy.require_payload_schema`. Deciding it a second time here, with a
    // different default, would make one of the two answers unreachable.
    //
    // The one exception is the unspecced destructive and key tasks
    // (`strict_unspecced`, VTI-B105): they fail closed, held to the §7.2
    // requirements a spec for them would declare.
    if let Some(policy) = vti_specs::schema_index::spec_policy_for(&type_uri)
        .or_else(|| strict_unspecced::fallback_spec_policy(&type_uri))
        && let Err(reason) = policy.enforce(&doc)
    {
        tracing::info!(
            type_uri,
            ?reason,
            "document refused by its specification's policy"
        );
        return reject_with(&doc, reason);
    }

    // SPEC §7.2 item 7, *first* clause: "If the document carries a `proof`
    // member, verify it per §4.7 against the in-band `issuer` and reject the
    // document with `proofInvalid` on verification failure."
    //
    // The second clause — reject a *missing* proof where the spec requires one
    // — is `enforce_spec_policy` above. Only that half was implemented, which
    // is the worse way round to have it: a caller attaches a proof *because*
    // the task demands one, and until now any bytes in the member satisfied the
    // demand. A document signed by a key its issuer does not control reached
    // the handler.
    //
    // Verified here rather than per-handler for the reason the schema check is:
    // it must happen before anything reads the payload, and a slice that forgets
    // it is a slice with no proof checking at all. `step_up` and `task_consent`
    // keep their own calls — they bind the signer to a *specific* party (the
    // approver), which is a stronger claim than "the issuer signed this".
    //
    // Over the document as received (`received`, VTI-45): `doc` here is still
    // the parse of the inbound bytes, so the recorded JSON is its received form.
    if doc.proof.is_some() {
        match received::verify_trust_task_proof(&doc, &state.trust_task_vm_resolver()).await {
            Ok(signer) => {
                // A valid proof by some *other* DID is not a proof by the
                // issuer; without this the signature would establish only that
                // somebody signed something.
                if doc.issuer.as_deref() != Some(signer.as_str()) {
                    tracing::warn!(
                        type_uri,
                        issuer = ?doc.issuer,
                        signer = %signer,
                        "document proof verifies, but not as its issuer"
                    );
                    return reject_with(
                        &doc,
                        RejectReason::ProofInvalid {
                            reason: "the proof verifies as a DID other than the document's issuer"
                                .to_string(),
                        },
                    );
                }
            }
            Err(e) => {
                tracing::info!(type_uri, error = %e, "document proof failed verification");
                // VTI-KEY-009: a signer of a method this VTA does not resolve
                // is refused by name, so the producer can tell "use another
                // identity here" from "your proof is wrong".
                if let vti_common::auth::DiProofError::UnsupportedDidMethod { method } = &e {
                    return helpers::reject_with_code(
                        &doc,
                        trust_tasks_rs::TrustTaskCode::Standard(
                            trust_tasks_rs::StandardCode::ProofInvalid,
                        ),
                        e.to_string(),
                        Some(serde_json::json!({
                            "reason": vta_sdk::protocols::trust_task_reject_reasons::UNSUPPORTED_DID_METHOD,
                            "method": method,
                        })),
                    );
                }
                return reject_with(
                    &doc,
                    RejectReason::ProofInvalid {
                        reason: e.to_string(),
                    },
                );
            }
        }
    }

    // SPEC §7.2 item 6 / §4.8.1: an in-band `issuer` must be the party the
    // request is authorised as. `auth` is who the transport (or the bearer
    // token) says is asking; the proof above binds `issuer` to its signer. The
    // handlers below authorise on `auth`, so a document whose issuer is anybody
    // else would let one party's signature ride another party's authority.
    if let Some(issuer) = doc.issuer.as_deref()
        && issuer.split('#').next().unwrap_or(issuer) != auth.did
    {
        tracing::warn!(
            type_uri,
            issuer,
            caller = %auth.did,
            "document issuer is not the authenticated caller"
        );
        return reject_with(
            &doc,
            RejectReason::IdentityMismatch(trust_tasks_rs::ConsistencyError::IssuerMismatch {
                in_band: issuer.to_string(),
                transport: auth.did.clone(),
            }),
        );
    }

    if doc.proof.is_some() && doc.issuer.is_some() {
        learn_from_request(state, &auth.did, &received::document_as_received(&doc)).await;
    }

    // The caller as it stands now that the request is whole and its proof
    // verified. What follows (the recorded
    // answer, the policy gate) is decided on it.
    let auth = &match standing::reread(state, source, auth).await {
        Ok(auth) => auth,
        Err(e) => return no_longer_admitted(&doc, e),
    };

    // A client's acknowledgement of an HCP revocation notice: a `#response`,
    // so not a dispatch-table entry (discovery would list it), and the answer
    // to the VTA's own notice, so not gated by policy (hcp.md §8).
    #[cfg(feature = "hcp")]
    if hcp::is_notice_answer(&type_uri) {
        return boxed_task(move || hcp::handle_notice_answer(state, auth, doc)).await;
    }

    // Refused whoever asks, so it asks for no approval and uses none up: the
    // gate below would do so before the handler refuses.
    if type_uri == vta_sdk::trust_tasks::TASK_SEEDS_ROTATE_1_0 {
        return boxed_task(move || seeds::handle_rotate(state, auth, doc)).await;
    }

    // Idempotency claim. Only bites when the document carries an
    // `idempotencyKey` *and* the task is one where a second execution leaves a
    // second durable artefact (`vta_sdk::retry_safety`) — everything else
    // returns `Skip` and dispatches exactly as before.
    //
    // Placed after payload validation so a malformed request never consumes a
    // key, and before the policy gate so a *denied* request releases its claim
    // through the same `record_outcome` path every other failure takes. The
    // claim is written before the handler runs, which is what makes two
    // concurrent attempts safe: `insert_if_absent` is atomic, so one proceeds
    // and the other is told to wait rather than both passing a check.
    //
    // This is the layer the accepted-id record (2b, in the caller) cannot be.
    // That one keys on the document id and so only catches the same document; every SDK
    // path mints a fresh `urn:uuid:` per attempt, so a genuine retry sails past
    // it. The key here is stable across attempts of the same logical operation.
    let idem_claim = match idempotency::claim(&state.idempotency_ks, &auth.did, &doc).await {
        idempotency::Claim::Answer(outcome) => return *outcome,
        idempotency::Claim::Proceed { key, safety } => Some((key, safety)),
        idempotency::Claim::Skip => None,
    };

    // Policy Decision Point gate — evaluated before dispatch. A no-op unless
    // `config.policy.enforcement` is on; when a policy denies (or demands
    // step-up/consent), the task is rejected here and never reaches its handler.
    // A rejected task still flows through the audit tail below.
    // Filled by the gate only when a consumed consent grant *delegated* authority
    // the requester's own token lacked. When non-empty, this dispatch — and only
    // this dispatch — runs under the requester's identity widened to full admin
    // over the delegated context (`with_delegated_authority`), because the grant
    // authorizes the exact bound task in full. This is what lets a purely
    // unprivileged requester execute a task an approver blessed; the widening is
    // never written back to the session.
    let mut delegated_contexts: Vec<String> = Vec::new();
    let note = same_act::Note::default();
    // The gate's future, the largest this one awaits, on the heap (VTI-08).
    let gate = boxed_task(|| {
        same_act::NOTE.scope(
            std::sync::Arc::clone(&note),
            policy_gate::policy_gate(state, auth, &type_uri, &doc, &mut delegated_contexts),
        )
    })
    .await;
    let outcome = match gate {
        Some(reject_outcome) => reject_outcome,
        // Read once more: the gate may have planned the task, and the handler
        // decides on these claims.
        None => match standing::reread(state, source, auth).await {
            Err(e) => no_longer_admitted(&doc, e),
            Ok(now) => {
                let auth = &now.with_delegated_authority(&delegated_contexts);
                let run = async {
                    let mut doc = doc;
                    let head = head_of(&mut doc);
                    let outcome = if let Some(spec) = wire_v0_2::lookup_0_2(&type_uri) {
                        wire_v0_2::downconvert_request(&mut doc.payload, spec);
                        let outcome = dispatch_typed(state, auth, doc).await;
                        wire_v0_2::upconvert_response(outcome, spec)
                    } else {
                        dispatch_typed(state, auth, doc).await
                    };
                    answer_for(auth, &head, &type_uri, outcome).await
                };
                same_act::NOTE
                    .sync_scope(note, || {
                        standing::with_dispatch(state, source, auth, delegated_contexts, run)
                    })
                    .await
            }
        },
    };

    // Record what happened, so a retry carrying the same key converges on it.
    // A failed outcome *releases* the claim instead of recording it — the
    // effect this exists to deduplicate never happened, so the retry should be
    // allowed to actually run.
    if let Some((key, safety)) = idem_claim {
        idempotency::record_outcome(&state.idempotency_ks, &auth.did, &key, safety, &outcome).await;
    }

    outcome
}

/// `doc` without its payload, to answer it with once the handler has taken it.
fn head_of(doc: &mut TrustTask<Value>) -> TrustTask<Value> {
    let payload = std::mem::take(&mut doc.payload);
    let head = doc.clone();
    doc.payload = payload;
    head
}

/// `outcome`, the handler's answer to `head`, as `auth` gets it now
/// ([`standing::before_answer`]).
///
/// The one question that covers every task that only reads: whatever its handler
/// waited for, nothing is handed to a caller whose access ended meanwhile, so
/// such a handler needs no question of its own before it answers. A task that
/// acts is not covered, and asks before it acts: refused here it would hide what
/// it did. Where one failed because a question inside it was refused, that is
/// what it says, with what its handler reported kept.
async fn answer_for(
    auth: &AuthClaims,
    head: &TrustTask<Value>,
    type_uri: &str,
    outcome: TrustTaskOutcome,
) -> TrustTaskOutcome {
    use crate::policy::{Discloses, SideEffectLevel};
    use trust_tasks_rs::{StandardCode, TrustTaskCode};
    let reads = class_for(type_uri).is_some_and(|class| {
        class.side_effects == SideEffectLevel::None && class.exposure.discloses != Discloses::None
    });
    let failed = !outcome.status.is_success();
    let Err(e) = standing::before_answer(auth, reads, failed).await else {
        return outcome;
    };
    if reads {
        return no_longer_admitted(head, e);
    }
    let reported: Value = serde_json::from_slice(&outcome.body).unwrap_or(Value::Null);
    let reported = &reported["payload"];
    let refused = no_longer_admitted(head, e);
    let denied = StandardCode::PermissionDenied;
    if reported["code"].as_str() == Some(&TrustTaskCode::Standard(denied).to_string()) {
        return outcome;
    }
    let message = format!(
        "the caller's access changed while this request was under way; it had reported: {}: {}",
        reported["code"].as_str().unwrap_or("taskFailed"),
        reported["message"].as_str().unwrap_or_default(),
    );
    let details = reported.get("details").filter(|d| d.is_object()).cloned();
    let mut answer =
        helpers::reject_with_code(head, TrustTaskCode::Standard(denied), message, details);
    answer.status = refused.status;
    answer
}

/// The answer to a caller that lost its access while its request was under way.
/// A bearer's is 401, as for a request that starts now, so that its client signs
/// in again; the document says `permissionDenied` on every transport.
fn no_longer_admitted(doc: &TrustTask<Value>, e: AppError) -> TrustTaskOutcome {
    let signs_in_again = matches!(e, AppError::Unauthorized(_));
    let mut outcome = helpers::app_error_to_reject(doc, e);
    if signs_in_again {
        outcome.status = axum::http::StatusCode::UNAUTHORIZED;
    }
    outcome
}

/// What a dispatched document needs recorded, captured before it is consumed.
///
/// Two dispositions, and the split is deliberate:
///
/// * **Vault family** — recorded on every outcome, success and refusal alike.
///   This is the pre-existing blanket audit, unchanged in behaviour; the vault
///   is the one family whose reads are worth a row on their own.
/// * **Everything else consequential** — recorded on **refusal only**. A
///   successful non-vault task is audited by its own handler, so recording it
///   here too would double every row in the trail. A refused one is audited by
///   nobody, which is the gap this closes.
///
/// Reads (`SideEffectLevel::None`) outside the vault family are not recorded.
/// Requiring a row for every `whoami` poll buries the signal the trail exists
/// to preserve.
struct DispatchAudit {
    /// `Some` for the vault family — the action string its blanket audit uses.
    vault_action: Option<String>,
    /// The URI as dispatched, for the refusal row's `resource`.
    type_uri: String,
    /// Whether a refusal is worth a row: consequential, or unclassified.
    ///
    /// An unrecognised URI counts as consequential. `class_for` returning
    /// `None` means this build knows no classification, and treating "we don't
    /// know" as "harmless" is the reading that loses the row that mattered.
    consequential: bool,
    resource: Option<String>,
    context_id: Option<String>,
    detail: Option<String>,
}

impl DispatchAudit {
    fn capture(doc: &TrustTask<Value>) -> Self {
        let type_uri = doc.type_uri.for_routing().to_string();
        let consequential = class_for(&type_uri)
            .map(|class| class.side_effects != crate::policy::SideEffectLevel::None)
            .unwrap_or(true);
        Self {
            vault_action: vault_audit_action(&type_uri),
            resource: vault_audit_resource(&doc.payload),
            context_id: doc
                .payload
                .get("contextId")
                .and_then(Value::as_str)
                .map(str::to_string),
            // Operator-supplied rationale (the `reason` field that delete/
            // archive/restore/purge carry) — persisted so "audit the reason"
            // is satisfied.
            detail: doc
                .payload
                .get("reason")
                .and_then(Value::as_str)
                .map(str::to_string),
            type_uri,
            consequential,
        }
    }

    async fn record(&self, state: &AppState, actor: &str, outcome: &TrustTaskOutcome) {
        let label = vault_audit_outcome_label(outcome);

        // A refusal outside the vault family is recorded under one action
        // rather than the operation's own name, and the reason is honesty
        // rather than convenience.
        //
        // The handlers' action vocabulary is hand-chosen and does not follow
        // the URI: `acl/grant/0.3` audits as `acl.create`, `keys/create/0.1` as
        // `key.create`, `auth/revoke-session/0.2` as `session.revoke`. There is
        // no derivation, so matching it would need a table keyed by URI — 84
        // entries that go stale invisibly the first time someone adds a task.
        //
        // And a table would be recording the wrong thing anyway. These
        // refusals happen *before* dispatch: no ACL was consulted, no key was
        // touched, the operation never ran. Filing the row under `acl.create`
        // would put an event in the ACL's history that the ACL never saw.
        // `task.refused` with the URI as the resource says what actually
        // happened, and answers the question an incident review asks in one
        // query: what was turned away, and by whom.
        let (action, resource) = match (&self.vault_action, outcome.status.is_success()) {
            // Its handler wrote the success row before releasing the
            // signature, failing closed (VTI-VTA-006); a second here would
            // double it.
            (Some(action), true) if action == vault::SIGN_TRUST_TASK_ACTION => return,
            (Some(action), _) => (action.as_str(), self.resource.as_deref()),
            (None, false) if self.consequential => ("task.refused", Some(self.type_uri.as_str())),
            // A non-vault success: its handler owns the row. Recording here
            // too would duplicate every consequential task in the trail.
            (None, _) => return,
        };

        if let Err(e) = crate::audit::record_with_detail(
            &state.audit_sink,
            action,
            actor,
            resource,
            &label,
            Some(helpers::TRANSPORT_TRUST_TASK),
            self.context_id.as_deref(),
            self.detail.as_deref(),
        )
        .await
        {
            // Audit is best-effort: a failed write must never fail the op.
            tracing::warn!(error = %e, action, "dispatch audit record failed");
        }
    }
}

/// Audit action string for a vault-family Trust Task, or `None` for any task
/// outside the vault family (those audit through their own handlers/ops).
///
/// `…/spec/vault/<verb>/<ver>` → `vault.<verb>` (e.g. `vault.delete`);
/// `…/spec/vault/credentials/<verb>/<ver>` → `vault.cred.<verb>`. Version is
/// ignored, so a 0.2 password-vault URI and its 0.1 form audit identically.
fn vault_audit_action(type_uri: &str) -> Option<String> {
    let rest = type_uri.split("/spec/vault/").nth(1)?;
    let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    match segs.as_slice() {
        ["credentials", verb, ..] => Some(format!("vault.cred.{verb}")),
        [verb, ..] => Some(format!("vault.{verb}")),
        _ => None,
    }
}

/// Best-effort resource id for the audit row, pulled generically from the
/// request payload (`id` / `entryId` / `credentialId`). `None` for list/query
/// tasks that carry no single-entry id.
fn vault_audit_resource(payload: &Value) -> Option<String> {
    for key in ["id", "entryId", "credentialId"] {
        if let Some(v) = payload.get(key).and_then(Value::as_str) {
            return Some(v.to_string());
        }
    }
    None
}

/// Map a dispatch outcome to an audit outcome label: `"success"` on a 2xx,
/// otherwise `"denied:<code>"` with the framework reject code lifted from the
/// error document (falling back to `"denied"` if it can't be read). The audit
/// sink keys INFO vs ERROR on the `"success"` prefix.
fn vault_audit_outcome_label(outcome: &TrustTaskOutcome) -> String {
    if outcome.status.is_success() {
        return "success".to_string();
    }
    if let Ok(v) = serde_json::from_slice::<Value>(&outcome.body)
        && let Some(code) = v
            .get("payload")
            .and_then(|p| p.get("code"))
            .and_then(Value::as_str)
    {
        return format!("denied:{code}");
    }
    "denied".to_string()
}

/// Build a Trust-Task rejection `Response` for a request whose envelope
/// bytes are in `body`, WITHOUT dispatching it.
///
/// The DIDComm trust-task handler uses this when it can't authorize the
/// transport peer (no ACL entry), so the reply is still a proper
/// Trust-Task error document — not a DIDComm problem-report, which a
/// conformant Trust-Task client can't read. (On REST the JWT extractor
/// rejects unauthenticated callers before dispatch, so this gap is
/// DIDComm-only — hence the feature gate.)
// Either inbound transport rejects malformed work the same way — TSP frames
// arrive on the same mediator socket and go through the same spine.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
pub(crate) fn reject_trust_task(body: &[u8], reason: RejectReason) -> TrustTaskOutcome {
    match serde_json::from_slice::<TrustTask<Value>>(body) {
        Ok(doc) => reject_with(&doc, reason),
        Err(e) => body_parse_error_response(&e.to_string()),
    }
}

// Note: `passkey-login-{start,finish}/1.0` and the pre-session auth family
// (`challenge/0.1`, `authenticate/{0.2,0.3}`, `refresh/0.2`) are NOT in this
// table. Passkey login is UNAUTHENTICATED, served as a dedicated REST route
// (`/auth/passkey-login/*`). The auth family IS a Trust-Task envelope on
// `/trust-tasks`, but a pre-session one — the user has no session JWT, so it
// can't pass `AuthClaims` through this table's `dispatch_typed`, and is
// dispatched instead by `trust_tasks::auth::owns`/`dispatch_pre_session`
// ahead of the ACL-gated pipeline this table belongs to. The parity harness's
// `REST_ROUTED` allowlist tracks both.
dispatch_table! {
    // ─── Auth slice (authenticated operations) ───────────────────
    vta_sdk::trust_tasks::TASK_AUTH_REVOKE_SESSION_0_2 => auth::handle_revoke_session
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_AUTH_REVOKE_SESSION_0_3 => auth::handle_revoke_session
        [ Mutating None false ],
    // 0.4: a `subject` of up to 8,192 characters (trust-tasks-tf #1648), so a
    // post-quantum `did:peer:2` client's sessions can be revoked.
    vta_sdk::trust_tasks::TASK_AUTH_REVOKE_SESSION_0_4 => auth::handle_revoke_session
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_AUTH_WHOAMI_0_1 => auth::handle_whoami
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_AUTH_SESSIONS_LIST_0_1 => auth::handle_sessions_list
        [ None Metadata false ],
    // All three versions route to the same typed handler, which normalises the
    // `evidence.kind` discriminator on a copy (the signed document is never
    // mutated). Not edge-transformed in `wire_v0_2` because the payload carries
    // the approver's signature.
    //
    // A bound approval is acknowledged `recorded` and elevates nothing.
    vta_sdk::trust_tasks::TASK_AUTH_STEP_UP_APPROVE_RESPONSE_0_7
        => step_up::handle_approve_response
        [ Mutating None false ],
    // 0.7 with the approver's proof made for `authentication` (VTI-KEY-089):
    // served beside 0.7 so an approver at key level 2 or 3 can answer
    // (VTI-KEY-234). Same handler; the verifier picks the relationship by
    // version.
    vta_sdk::trust_tasks::TASK_AUTH_STEP_UP_APPROVE_RESPONSE_0_8
        => step_up::handle_approve_response
        [ Mutating None false ],
    // ─── Policy slice (runtime PDP management) ────────────────────
    // Deliberately NOT exempt from the gate: an operator who wants two-person
    // control over changes to the gate itself writes a consent rule for
    // `policy/upsert`. The lockout that risks is answered by the offline
    // break-glass, not by making this surface ungateable.
    vta_sdk::trust_tasks::TASK_POLICY_LIST_0_3 => policy::handle_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_POLICY_GET_0_1 => policy::handle_get
        [ None Metadata false ],
    // Destructive: rewriting policy can remove every gate on this VTA.
    vta_sdk::trust_tasks::TASK_POLICY_UPSERT_0_3 => policy::handle_upsert
        [ Destructive None false ],
    vta_sdk::trust_tasks::TASK_POLICY_DELETE_0_1 => policy::handle_delete
        [ Destructive None false ],
    // ─── Consent slice ────────────────────────────────────────────
    vta_sdk::trust_tasks::TASK_CONSENT_REQUEST_1_0 => consent::handle_request
        [ None None false ],
    vta_sdk::trust_tasks::TASK_CONSENT_DECISION_1_0 => consent::handle_decision
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_CONSENT_REVOKE_1_0 => consent::handle_revoke
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_CONSENT_LIST_1_1 => consent::handle_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_CONSENT_APPROVER_SET_1_0 => consent::handle_approver_set
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_CONSENT_APPROVER_LIST_1_0 => consent::handle_approver_list
        [ None Metadata false ],
    // Task-execution consent decision (PDP requireConsent). Records approver
    // signatures; the gate exempts it from re-gating (see policy_gate) so
    // approving a task can't itself require consent.
    vta_sdk::trust_tasks::TASK_TASK_CONSENT_DECISION_0_2 => task_consent::handle_decision
        [ Mutating None false ],
    // 0.2 signed for `authentication` (VTI-KEY-089, VTI-KEY-234).
    vta_sdk::trust_tasks::TASK_TASK_CONSENT_DECISION_0_3 => task_consent::handle_decision
        [ Mutating None false ],
    // ─── ACL slice ────────────────────────────────────────────────
    vta_sdk::trust_tasks::TASK_ACL_LIST_0_4 => acl::handle_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_ACL_GRANT_0_3 => acl::handle_create
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_ACL_SHOW_0_3 => acl::handle_get
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_ACL_UPDATE_0_3 => acl::handle_update
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_ACL_CHANGE_ROLE_0_3 => acl::handle_change_role
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_ACL_REVOKE_0_3 => acl::handle_delete
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_ACL_REVOKE_0_4 => acl::handle_revoke_v0_4
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_ACL_SHOW_0_5 => acl::handle_show_v0_5
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_ACL_SUSPENDED_LIST_0_1 => acl::handle_suspended_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_ACL_SUSPENDED_REESTABLISH_0_1 => acl::handle_suspended_reestablish
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_ACL_SWAP_KEY_0_1 => acl::handle_swap_key
        [ Destructive None false ],
    vta_sdk::trust_tasks::TASK_ACL_REVOKE_0_5 => acl::handle_revoke_v0_5
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_ACL_SHOW_0_6 => acl::handle_show_v0_6
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_ACL_LIST_0_7 => acl::handle_list_v0_7
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_ACL_SUSPENDED_LIST_0_2 => acl::handle_suspended_list_v0_2
        [ None Metadata false ],
    // ─── Device slice ─────────────────────────────────────────────
    vta_sdk::trust_tasks::TASK_DEVICE_REGISTER_0_2 => device::handle_register
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_DEVICE_HEARTBEAT_0_3 => device::handle_heartbeat
        [ None None false ],
    vta_sdk::trust_tasks::TASK_DEVICE_LIST_0_3 => device::handle_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_DEVICE_DISABLE_0_1 => device::handle_disable
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_DEVICE_WIPE_0_2 => device::handle_wipe
        [ Destructive None false ],
    vta_sdk::trust_tasks::TASK_DEVICE_SET_WAKE_0_2 => device::handle_set_wake
        [ Mutating None false ],
    // ─── Messaging slice ──────────────────────────────────────────
    vta_sdk::trust_tasks::TASK_MESSAGING_PING_0_2 => messaging::handle_ping
        [ None None false ],
    // ─── Services slice ──────────────────────────────────────────
    //
    // Metadata mirrors what each verb actually does to the agent's DID
    // document. `drain/cancel` is Destructive rather than Mutating: it discards
    // messages still in flight through the mediator, which is precisely what
    // the drain window existed to prevent.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_SERVICES_LIST_1_1 => services::handle_list
        [ None Metadata false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_SERVICES_GET_1_1 => services::handle_get
        [ None Metadata false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_SERVICES_ENABLE_1_1 => services::handle_enable
        [ Mutating None false ],
    // 1.0 and 1.1 share the handler: 1.1 only adds the optional drain window.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_SERVICES_UPDATE_1_2
        => services::handle_update
        [ Mutating None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_SERVICES_DISABLE_1_1 => services::handle_disable
        [ Mutating None false ],
    // 1.0 and 1.1 share the handler: 1.1 only adds the optional drain window.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_SERVICES_ROLLBACK_1_2
        => services::handle_rollback
        [ Mutating None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_SERVICES_DRAIN_LIST_1_1 => services::handle_drain_list
        [ None Metadata false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_SERVICES_DRAIN_CANCEL_1_0 => services::handle_drain_cancel
        [ Destructive None false ],
    // A contact log of other parties' DIDs — metadata, read-only.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_SERVICES_REPORT_0_2 => services::handle_report
        [ None Metadata false ],
    // ─── Contexts slice ──────────────────────────────────────────
    vta_sdk::trust_tasks::TASK_CONTEXTS_LIST_1_0 => contexts::handle_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_CONTEXTS_CREATE_1_0 => contexts::handle_create
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_CONTEXTS_GET_1_0 => contexts::handle_get
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_CONTEXTS_UPDATE_1_0 => contexts::handle_update
        [ Mutating None false ],
    // `Secret`, not `Metadata`: the response carries private keys in the clear, and
    // this classification — not the published registry — is what the PDP feeds into
    // `PolicyInput`. Declaring it as a metadata read would lower the consent bar on the
    // single most disclosing task in the surface. `None` side effects is right: it reads
    // existing keys and mints, rotates and revokes nothing.
    vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_1_0 => contexts::handle_secrets
        [ None Secret false ],
    // 2.0: sealed v3 to the request's `sealingKey`, under
    // `context-secrets-release` (VTI-CTX-030 – 038).
    vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_2_0 => context_secrets_v2::handle_secrets
        [ None Secret false ],
    // A holder of record's answer to a key-change notice, which lets the
    // change take its next step (VTI-KEY-228, VTI-KEY-229).
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_ADOPTED_0_2 => held_changes::handle_adopted
        [ Mutating None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_ADOPTED_0_3 => held_changes::handle_adopted
        [ Mutating None false ],
    // 1.1 lets `did` be `null` (clear it).
    vta_sdk::trust_tasks::TASK_CONTEXTS_UPDATE_DID_1_2 => contexts::handle_update_did
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_CONTEXTS_PREVIEW_DELETE_2_0 => contexts::handle_preview_delete
        [ None Metadata false ],
    // 1.1 settles every host copy before any local record goes, and refuses
    // (`hostCleanupFailed`) unless the caller chose `abandonHostCopies`.
    vta_sdk::trust_tasks::TASK_CONTEXTS_DELETE_1_2 => contexts::handle_delete
        [ Destructive None false ],
    // ─── Keys slice ──────────────────────────────────────────────
    vta_sdk::trust_tasks::TASK_KEYS_LIST_0_2 => keys::handle_list
        [ None Metadata false ],
    // The same task under owner namespaces (VTI-B084).
    vta_sdk::trust_tasks::TASK_KEYS_LIST_0_3 => keys::handle_list
        [ None Metadata false ],
    // Over `keys/_shared/0.3`: lists `mldsa87` keys, which 0.2 / 0.3 leave out.
    vta_sdk::trust_tasks::TASK_KEYS_LIST_0_4 => keys::handle_list
        [ None Metadata false ],
    // Over `keys/_shared/0.4`: lists `mlkem1024` keys, which 0.2 – 0.4 leave out.
    vta_sdk::trust_tasks::TASK_KEYS_LIST_0_5 => keys::handle_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_1 => keys::handle_create
        [ Mutating None false ],
    // The same task under owner namespaces (VTI-B084).
    vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_2 => keys::handle_create
        [ Mutating None false ],
    // Over `keys/_shared/0.3`: an `mldsa87` key may be created.
    vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_3 => keys::handle_create
        [ Mutating None false ],
    // Over `keys/_shared/0.4`: an `mlkem1024` key may be created.
    vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_4 => keys::handle_create
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_KEYS_IMPORT_0_1 => keys::handle_import
        [ Mutating None false ],
    // The same task under owner namespaces (VTI-B084).
    vta_sdk::trust_tasks::TASK_KEYS_IMPORT_0_2 => keys::handle_import
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_KEYS_IMPORT_0_3 => keys::handle_import
        [ Mutating None false ],
    // 0.3 over `keys/_shared/0.3`.
    vta_sdk::trust_tasks::TASK_KEYS_IMPORT_0_4 => keys::handle_import
        [ Mutating None false ],
    // 0.4 over `keys/_shared/0.4`.
    vta_sdk::trust_tasks::TASK_KEYS_IMPORT_0_5 => keys::handle_import
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_KEYS_IMPORT_WRAPPING_KEY_0_1 => keys::handle_import_wrapping_key
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_KEYS_IMPORT_WRAPPING_KEY_0_2 => keys::handle_import_wrapping_key
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_KEYS_IMPORT_WRAPPING_KEY_0_3 => keys::handle_import_wrapping_key
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_KEYS_SHOW_0_1 => keys::handle_get
        [ None Metadata false ],
    // The same task under owner namespaces (VTI-B084).
    vta_sdk::trust_tasks::TASK_KEYS_SHOW_0_2 => keys::handle_get
        [ None Metadata false ],
    // Over `keys/_shared/0.3`: shows an `mldsa87` key.
    vta_sdk::trust_tasks::TASK_KEYS_SHOW_0_3 => keys::handle_get
        [ None Metadata false ],
    // Over `keys/_shared/0.4`: shows an `mlkem1024` key.
    vta_sdk::trust_tasks::TASK_KEYS_SHOW_0_4 => keys::handle_get
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_KEYS_RENAME_0_1 => keys::handle_rename
        [ Mutating None false ],
    // The same task under owner namespaces (VTI-B084).
    vta_sdk::trust_tasks::TASK_KEYS_RENAME_0_2 => keys::handle_rename
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_KEYS_REVOKE_0_1 => keys::handle_revoke
        [ Destructive None false ],
    // The same task under owner namespaces (VTI-B084).
    vta_sdk::trust_tasks::TASK_KEYS_REVOKE_0_2 => keys::handle_revoke
        [ Destructive None false ],
    // `Mutating` and `Metadata`: it changes one member of a key record and
    // discloses only the record. It never reads or releases key material — the
    // task decides whether a *future* export may happen, and does not perform
    // one.
    vta_sdk::trust_tasks::TASK_KEYS_SET_EXPORTABILITY_0_1 => keys::handle_set_exportability
        [ Mutating Metadata false ],
    // The same task under owner namespaces (VTI-B084).
    vta_sdk::trust_tasks::TASK_KEYS_SET_EXPORTABILITY_0_2 => keys::handle_set_exportability
        [ Mutating Metadata false ],
    // Over `keys/_shared/0.3`.
    vta_sdk::trust_tasks::TASK_KEYS_SET_EXPORTABILITY_0_3 => keys::handle_set_exportability
        [ Mutating Metadata false ],
    // Over `keys/_shared/0.4`.
    vta_sdk::trust_tasks::TASK_KEYS_SET_EXPORTABILITY_0_4 => keys::handle_set_exportability
        [ Mutating Metadata false ],
    // `None Secret false`: it reads existing material and changes nothing, and
    // what it discloses is a private key. Same classification as
    // `vta/contexts/secrets`, for the same reason — the act is disclosure.
    vta_sdk::trust_tasks::TASK_KEYS_EXPORT_SECRET_0_1 => keys::handle_export_secret
        [ None Secret false ],
    // The same task under owner namespaces (VTI-B084).
    vta_sdk::trust_tasks::TASK_KEYS_EXPORT_SECRET_0_2 => keys::handle_export_secret
        [ None Secret false ],
    // Over `keys/_shared/0.3`.
    vta_sdk::trust_tasks::TASK_KEYS_EXPORT_SECRET_0_3 => keys::handle_export_secret
        [ None Secret false ],
    // Over `keys/_shared/0.4`.
    vta_sdk::trust_tasks::TASK_KEYS_EXPORT_SECRET_0_4 => keys::handle_export_secret
        [ None Secret false ],
    // ─── Health + restore slice ─────────────────────────────────
    // The public flags (any caller, `vta_sdk::trust_tasks::PUBLIC_URIS`) and
    // the administrator-only version + restore record. They replace
    // `GET /health/details`.
    vta_sdk::trust_tasks::TASK_VTA_HEALTH_DETAILS_0_1 => health::handle_health_details
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_RESTORE_STATUS_0_1 => health::handle_restore_status
        [ None Metadata false ],
    // ─── Attestation slice ──────────────────────────────────────
    // The mnemonic export (end-to-end only) and the three public reads, which
    // any caller may send with no identity (`vta_sdk::trust_tasks::PUBLIC_URIS`).
    #[cfg(feature = "tee")]
    vta_sdk::trust_tasks::TASK_ATTESTATION_MNEMONIC_EXPORT_1_1 => attestation::handle_mnemonic_export
        [ Mutating Secret false ],
    #[cfg(feature = "tee")]
    vta_sdk::trust_tasks::TASK_ATTESTATION_MNEMONIC_EXPORT_1_2 => attestation::handle_mnemonic_export
        [ Mutating Secret false ],
    #[cfg(feature = "tee")]
    vta_sdk::trust_tasks::TASK_ATTESTATION_MNEMONIC_EXPORT_1_3 => attestation::handle_mnemonic_export
        [ Mutating Secret false ],
    #[cfg(feature = "tee")]
    vta_sdk::trust_tasks::TASK_ATTESTATION_STATUS_0_1 => attestation::handle_status
        [ None Metadata false ],
    #[cfg(feature = "tee")]
    vta_sdk::trust_tasks::TASK_ATTESTATION_REPORT_0_1 => attestation::handle_report
        [ None Metadata false ],
    #[cfg(feature = "tee")]
    vta_sdk::trust_tasks::TASK_ATTESTATION_CONFIG_REPORT_0_1 => attestation::handle_config_report
        [ None Metadata false ],
    // Super-admin only, same as the export it watches over; carries no
    // secret itself.
    #[cfg(feature = "tee")]
    vta_sdk::trust_tasks::TASK_ATTESTATION_MNEMONIC_STATUS_0_2 => attestation::handle_mnemonic_status
        [ None Metadata false ],
    // ─── Metrics slice ────────────────────────────────────────────
    // Admin only: operational counters, not a public read. Was
    // `GET /metrics`, a documented `REST_EXCEPTIONS` keep, until this spec
    // landed.
    vta_sdk::trust_tasks::TASK_METRICS_SHOW_0_1 => metrics::handle_show
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_0_1 => keys::handle_sign
        [ None None true ],
    // The same task under owner namespaces (VTI-B084).
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_0_2 => keys::handle_sign
        [ None None true ],
    // Over `keys/_shared/0.3`: an ML-DSA-87 key signs as `ML-DSA-87`.
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_0_3 => keys::handle_sign
        [ None None true ],
    // Matches the spec's declarations (none / none / actsAsSubject), as
    // `keys/sign` beside it does.
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_SSHSIG_0_1 => keys::handle_sign_sshsig
        [ None None true ],
    // The same task under owner namespaces (VTI-B084).
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_SSHSIG_0_2 => keys::handle_sign_sshsig
        [ None None true ],
    // Both declare sideEffects none, discloses none, actsAsSubject.
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_JWS_0_1 => keys::handle_sign_jws
        [ None None true ],
    // The same task under owner namespaces (VTI-B084).
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_JWS_0_2 => keys::handle_sign_jws
        [ None None true ],
    // Over `keys/_shared/0.3`: an ML-DSA-87 key signs with `alg` `ML-DSA-87`.
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_JWS_0_3 => keys::handle_sign_jws
        [ None None true ],
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_CSR_0_1 => keys::handle_sign_csr
        [ None None true ],
    // The same task under owner namespaces (VTI-B084).
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_CSR_0_2 => keys::handle_sign_csr
        [ None None true ],
    // An RFC 9421 HTTP message signature, the base built by the VTA.
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_HTTP_MESSAGE_0_1 => keys::handle_sign_http_message
        [ None None true ],
    // sideEffects none, discloses none, actsAsSubject — the proof is the
    // signer DID's own assertion.
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_1 => keys::handle_sign_document
        [ None None true ],
    // The same task under owner namespaces (VTI-B084).
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_2 => keys::handle_sign_document
        [ None None true ],
    // An ML-DSA-87 key signs as `mldsa87-jcs-2024` too.
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_3 => keys::handle_sign_document
        [ None None true ],
    // An ML-DSA-44 or -65 key signs as `mldsa44-jcs-2024` / `mldsa65-jcs-2024`
    // too, `proofValue` base64url. 0.4 does not extend 0.3, so it is its own row.
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_4 => keys::handle_sign_document
        [ None None true ],
    // 0.5 extends 0.4: `signerDid` admits 4,096 characters, so an ML-DSA-65 or
    // -87 key's own `did:key` signs. Same handler, same class.
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_5 => keys::handle_sign_document
        [ None None true ],
    // 0.6 extends 0.5: `signerDid` admits 8,192 characters (trust-tasks-tf
    // #1648). Same handler, same class.
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_6 => keys::handle_sign_document
        [ None None true ],
    vta_sdk::trust_tasks::TASK_KEYS_DERIVE_AND_SIGN_0_1 => keys::handle_derive_and_sign
        [ Mutating None true ],
    vta_sdk::trust_tasks::TASK_KEYS_DERIVE_AND_SIGN_DOCUMENT_0_1 => keys::handle_derive_and_sign_document
        [ Mutating None true ],
    // ─── Seeds slice ─────────────────────────────────────────────
    vta_sdk::trust_tasks::TASK_SEEDS_LIST_1_0 => seeds::handle_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_SEEDS_ROTATE_1_0 => seeds::handle_rotate
        [ Destructive None false ],
    // ─── Audit slice ─────────────────────────────────────────────
    vta_sdk::trust_tasks::TASK_AUDIT_LIST_0_2 => audit::handle_list_logs
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_AUDIT_VERIFY_0_1 => audit::handle_verify_chain
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_AUDIT_GET_RETENTION_1_0 => audit::handle_get_retention
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_AUDIT_UPDATE_RETENTION_1_0 => audit::handle_update_retention
        [ Mutating None false ],
    // ─── Discovery ───────────────────────────────────────────────
    // Carries the acceptance window this VTA applies (VTI-TRN-047): 0.4 with
    // its expiry horizon, the superseded 0.3 without.
    vta_sdk::trust_tasks::TASK_TRUST_TASK_DISCOVERY_0_4 => discovery::handle_trust_task_discovery
        [ None None false ],
    vta_sdk::trust_tasks::TASK_TRUST_TASK_DISCOVERY_0_3 => discovery::handle_trust_task_discovery
        [ None None false ],
    // ─── Credential-exchange: the holder's steps ─────────────────
    //
    // What an issuer or verifier sends this holder. Counterparty tasks: they
    // dispatch on a zero-authority claim when the ACL does not know the sender
    // (`credential_exchange::is_counterparty_task`), and act with this VTA's
    // own authority. Classed by what *this* handler does, which is more than
    // the registry declares: answering an offer signs a key-binding proof as
    // the holder, and answering a query discloses held credentials.
    vta_sdk::protocols::credential_exchange::OFFER
        => credential_exchange::handle_offer
        [ Mutating None true ],
    vta_sdk::protocols::credential_exchange::ISSUE
        => credential_exchange::handle_issue
        [ Mutating Secret false ],
    vta_sdk::protocols::credential_exchange::QUERY
        => credential_exchange::handle_query
        [ Mutating Secret true ],
    // ─── Credential-exchange: deferred-presentation approval ─────
    //
    // The holder operator's out-of-band surface over deferred presentations.
    // The `credential-exchange/*` family keeps its URIs in
    // `vta_sdk::protocols::credential_exchange`, not the central `trust_tasks`
    // registry — so these sit outside the `ALL_URIS` parity harness, but are
    // still tracked by `dispatched_uris()` (harmless extra entries).
    vta_sdk::protocols::credential_exchange::PENDING_LIST
        => credential_exchange::handle_pending_list
        [ None Metadata false ],
    vta_sdk::protocols::credential_exchange::PENDING_APPROVE
        => credential_exchange::handle_pending_approve
        [ Mutating None true ],
    vta_sdk::protocols::credential_exchange::PENDING_DENY
        => credential_exchange::handle_pending_deny
        [ Mutating None false ],
    // ─── Vault slice ───────────────────────────────────────────
    vta_sdk::trust_tasks::TASK_VAULT_LIST_0_4 => vault::handle_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VAULT_GET_0_3 => vault::handle_get
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VAULT_UPSERT_0_4 => vault::handle_upsert
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VAULT_DELETE_0_1 => vault::handle_delete
        [ Destructive None false ],
    vta_sdk::trust_tasks::TASK_VAULT_RELEASE_0_2 => vault::handle_release
        [ Mutating Secret false ],
    vta_sdk::trust_tasks::TASK_VAULT_PROXY_LOGIN_0_2 => vault::handle_proxy_login
        [ Mutating Secret true ],
    vta_sdk::trust_tasks::TASK_VAULT_SIGN_TRUST_TASK_0_2 => vault::handle_sign_trust_task
        [ Mutating None true ],
    vta_sdk::trust_tasks::TASK_VAULT_SIGN_TRUST_TASK_0_4 => vault::handle_sign_trust_task_v0_4
        [ Mutating None true ],
    // Vault archival lifecycle (openvtc extension). `delete` above is now soft.
    vta_sdk::trust_tasks::TASK_VAULT_ARCHIVE_0_1 => vault::handle_archive
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VAULT_UNARCHIVE_0_1 => vault::handle_unarchive
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VAULT_RESTORE_0_1 => vault::handle_restore
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VAULT_PURGE_0_1 => vault::handle_purge
        [ Destructive None false ],

    vta_sdk::trust_tasks::TASK_VAULT_CREDENTIALS_RECEIVE_0_1 => cred_vault::handle_receive
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VAULT_CREDENTIALS_QUERY_0_1 => cred_vault::handle_query
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VAULT_CREDENTIALS_GET_0_2 => cred_vault::handle_get
        [ None Secret false ],
    // Signs as the credential's subject and records the disclosure (the
    // specification's `mutating` / `secret` / acts-as-subject).
    vta_sdk::trust_tasks::TASK_VAULT_CREDENTIALS_PRESENT_0_1 => cred_vault::handle_present
        [ Mutating Secret true ],
    // Credential archival lifecycle (openvtc extension; CredentialWrite-gated).
    vta_sdk::trust_tasks::TASK_VAULT_CREDENTIALS_ARCHIVE_0_1 => cred_vault::handle_archive
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VAULT_CREDENTIALS_UNARCHIVE_0_1 => cred_vault::handle_unarchive
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VAULT_CREDENTIALS_DELETE_0_1 => cred_vault::handle_delete
        [ Destructive None false ],
    vta_sdk::trust_tasks::TASK_VAULT_CREDENTIALS_RESTORE_0_1 => cred_vault::handle_restore
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VAULT_CREDENTIALS_PURGE_0_1 => cred_vault::handle_purge
        [ Destructive None false ],
    // ─── Issued-credential lifecycle (spec/vta/credentials/*) ────
    // Mint + revoke VTA-signed VCs; Admin-gated + operator step-up (AAL2).
    vta_sdk::trust_tasks::TASK_VTA_CREDENTIALS_ISSUE_0_2 => credentials::handle_issue
        [ Mutating None true ],
    vta_sdk::trust_tasks::TASK_VTA_CREDENTIALS_REVOKE_0_1 => credentials::handle_revoke
        [ Destructive None false ],
    // A read. `None` side-effect and no step-up: gated on `require_manage`
    // like `acl/list`, because "what has my agent issued" is the same category
    // of question as "who may act at it". It discloses who holds what this agent
    // issued, never a credential's body: metadata.
    vta_sdk::trust_tasks::TASK_VTA_CREDENTIALS_LIST_0_2 => credentials::handle_list
        [ None Metadata false ],
    // ─── Agent-memory slice (spec/vta/memory/*) ──────────────────
    // Per-context key/value store; gated on context access (require_context),
    // NOT operator step-up.
    // ─── External accounts (`external/*`) ──────────────────────────
    // Classes match each specification's own declarations.
    vta_sdk::trust_tasks::TASK_EXTERNAL_ACCOUNTS_LIST_0_2 => external::handle_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_EXTERNAL_ACCOUNTS_GET_0_2 => external::handle_get
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_EXTERNAL_ACCOUNTS_SETUP_0_1 => external::handle_setup
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_EXTERNAL_ACCOUNTS_CREATE_0_2 => external::handle_create
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_EXTERNAL_ACCOUNTS_UPDATE_0_2 => external::handle_update
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_EXTERNAL_ACCOUNTS_SECRET_SET_0_1 => external::handle_secret_set
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_EXTERNAL_ACCOUNTS_BINDINGS_GRANT_0_2 => external::handle_bindings_grant
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_EXTERNAL_ACCOUNTS_BINDINGS_REVOKE_0_2 => external::handle_bindings_revoke
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_EXTERNAL_ACCOUNTS_PROBE_0_2 => external::handle_probe
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_EXTERNAL_ACCOUNTS_KEYS_ROTATE_0_2 => external::handle_keys_rotate
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_EXTERNAL_ACCOUNTS_SUSPEND_0_2 => external::handle_suspend
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_EXTERNAL_ACCOUNTS_RESUME_0_2 => external::handle_resume
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_EXTERNAL_ACCOUNTS_ARCHIVE_0_2 => external::handle_archive
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_EXTERNAL_ACCOUNTS_RESTORE_0_2 => external::handle_restore
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_EXTERNAL_ACCOUNTS_DELETE_0_1 => external::handle_delete
        [ Destructive Metadata false ],
    vta_sdk::trust_tasks::TASK_EXTERNAL_CREDENTIALS_ISSUE_0_3 => external::handle_issue
        [ Mutating Secret true ],
    vta_sdk::trust_tasks::TASK_EXTERNAL_CREDENTIALS_ISSUE_0_4 => external::handle_issue
        [ Mutating Secret true ],
    vta_sdk::trust_tasks::TASK_EXTERNAL_CREDENTIALS_ISSUE_0_5 => external::handle_issue
        [ Mutating Secret true ],
    // ─── Hidden-vetting PCS engine (`vta/pcs/*`) ───────────────────
    // Classes match each specification's own declarations. `actsAsSubject` is
    // true wherever the engine exercises the member's PCS key.
    vta_sdk::trust_tasks::TASK_VTA_PCS_APPLICATIONS_CREATE_0_1 => pcs::handle_applications_create
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_APPLICATIONS_SHOW_0_1 => pcs::handle_applications_show
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_APPLICATIONS_DELETE_0_1 => pcs::handle_applications_delete
        [ Destructive None false ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VERIFY_ATTESTATION_0_1 => pcs::handle_verify_attestation
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_PROVE_0_1 => pcs::handle_prove
        [ None Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_ROOT_REQUEST_0_1 => pcs::handle_root_request
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_ROOT_ACCEPT_0_1 => pcs::handle_root_accept
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TOKENS_REQUEST_0_1 => pcs::handle_tokens_request
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TOKENS_ACCEPT_0_1 => pcs::handle_tokens_accept
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TOKENS_ABANDON_0_1 => pcs::handle_tokens_abandon
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_ATTEST_0_1 => pcs::handle_attest
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VETTER_SHOW_0_1 => pcs::handle_vetter_show
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VETTER_RECOVER_0_1 => pcs::handle_vetter_recover
        [ Mutating Metadata false ],
    // The voter role (`vta/pcs/voter/*`, `vta/pcs/vote`, trust-tasks-tf #834).
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTER_REGISTER_0_7 => pcs::handle_voter_register
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTER_REGISTER_0_6 => pcs::handle_voter_register
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTER_REGISTER_0_5 => pcs::handle_voter_register
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTER_REGISTER_0_3 => pcs::handle_voter_register
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTER_REGISTER_0_2 => pcs::handle_voter_register
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTER_READ_0_9 => pcs::handle_voter_read
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTER_READ_0_8 => pcs::handle_voter_read
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTER_READ_0_7 => pcs::handle_voter_read
        [ None Metadata false ],
    // The member's events engine (`vta/pcs/member/*`, VTI-EVT-212 – 215, 230).
    vta_sdk::trust_tasks::TASK_VTA_PCS_MEMBER_ENROL_REQUEST_0_1 => pcs::handle_member_enrol_request
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_MEMBER_ENROL_REQUEST_0_2 => pcs::handle_member_enrol_request_v0_2
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_MEMBER_ENROL_ACCEPT_0_1 => pcs::handle_member_enrol_accept
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_MEMBER_ENROL_ACCEPT_0_2 => pcs::handle_member_enrol_accept_v0_2
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_MEMBER_ATTEST_0_1 => pcs::handle_member_attest
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_MEMBER_ATTEST_0_2 => pcs::handle_member_attest_v0_2
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTER_READ_0_6 => pcs::handle_voter_read
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTER_READ_0_3 => pcs::handle_voter_read
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTER_READ_0_2 => pcs::handle_voter_read
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTER_ACCEPT_0_1 => pcs::handle_voter_accept
        [ Mutating None true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTE_0_7 => pcs::handle_vote
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTE_0_6 => pcs::handle_vote
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTE_0_4 => pcs::handle_vote
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTE_0_3 => pcs::handle_vote
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTE_0_2 => pcs::handle_vote
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTER_RECEIPT_0_2 => pcs::handle_voter_receipt
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTER_RECEIPT_0_1 => pcs::handle_voter_receipt
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTER_RECEIPTS_LIST_0_1 => pcs::handle_voter_receipts_list
        [ None Metadata false ],
    // The encrypted levels (`vta/pcs/vote-encrypted`, `vta/pcs/trustee/*`,
    // trust-tasks-tf #845): each signs one document as the voter's one-time key or
    // the trustee persona.
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTE_ENCRYPTED_0_7 => pcs::handle_vote_encrypted
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTE_ENCRYPTED_0_6 => pcs::handle_vote_encrypted
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTE_ENCRYPTED_0_5 => pcs::handle_vote_encrypted
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTE_ENCRYPTED_0_4 => pcs::handle_vote_encrypted
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_VOTE_ENCRYPTED_0_3 => pcs::handle_vote_encrypted
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_ENROL_0_5 => pcs::handle_trustee_enrol
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_ENROL_0_4 => pcs::handle_trustee_enrol
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_ENROL_0_3 => pcs::handle_trustee_enrol
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_ENROL_0_2 => pcs::handle_trustee_enrol
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_DEAL_0_6 => pcs::handle_trustee_deal
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_DEAL_0_5 => pcs::handle_trustee_deal
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_DEAL_0_4 => pcs::handle_trustee_deal
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_DEAL_0_3 => pcs::handle_trustee_deal
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_KEYS_0_6 => pcs::handle_trustee_keys
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_KEYS_0_5 => pcs::handle_trustee_keys
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_KEYS_0_4 => pcs::handle_trustee_keys
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_KEYS_0_3 => pcs::handle_trustee_keys
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_6 => pcs::handle_trustee_justify
        [ None Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_5 => pcs::handle_trustee_justify
        [ None Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_4 => pcs::handle_trustee_justify
        [ None Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_3 => pcs::handle_trustee_justify
        [ None Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_DECRYPT_0_3 => pcs::handle_trustee_decrypt
        [ None Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_DECRYPT_0_2 => pcs::handle_trustee_decrypt
        [ None Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_READ_0_5 => pcs::handle_trustee_read
        [ None Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_READ_0_4 => pcs::handle_trustee_read
        [ None Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_READ_0_3 => pcs::handle_trustee_read
        [ None Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_PCS_TRUSTEE_READ_0_2 => pcs::handle_trustee_read
        [ None Metadata true ],
    // ─── Witnessed party (`vta/witness/*`) ─────────────────────────
    // Classes match each specification's own declarations: the VTA acts as the
    // relationship DID at open and present; accept stores what the witness said.
    vta_sdk::trust_tasks::TASK_VTA_WITNESS_OPEN_0_2 => witness::handle_open
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_WITNESS_PRESENT_0_2 => witness::handle_present
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_VTA_WITNESS_ACCEPT_0_2 => witness::handle_accept
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_WITNESS_LIST_0_2 => witness::handle_list
        [ None Metadata false ],
    // ─── Notifications (`notifications/*`, `vta/notifications/*`) ─
    // notify / relay are counterparty tasks (`notifications::is_counterparty_task`):
    // the acceptance policy, not the ACL, decides what is kept (VTI-NTF-030). The
    // reads disclose who originated and relayed each notification — metadata.
    // ─── Rooms: a watch's signal (`rooms/changed/0.1`) ────────────
    // A counterparty task (`room_changed::is_counterparty_task`): a room's host signals
    // the address a member armed a watch with. One-way and content-free. A watch this
    // VTA arms names an address of its own and is signalled there
    // (`messaging::watch_addresses`); one addressed to this VTA's DID matches no watch and
    // is dropped, answered with nothing.
    vta_sdk::trust_tasks::TASK_ROOMS_CHANGED_0_1 => room_changed::handle_changed
        [ None None false ],
    // ─── DID hosting: this VTA's self-registered account ──────────
    // A counterparty task (`hosting_account::is_counterparty_task`): the host this
    // VTA registered with warns of disable / purge. Kept only from that host;
    // one-way, answered with nothing.
    #[cfg(feature = "webvh")]
    hosting_account::TASK_ACCOUNT_EXPIRY_NOTICE_0_1 => hosting_account::handle_expiry_notice
        [ Mutating None false ],
    // The VTA's principal reads that account (state, dates, last notice, last
    // error). Read-only; `refresh` reads the host's view without renewing.
    #[cfg(feature = "webvh")]
    hosting_account::TASK_VTA_HOSTING_ACCOUNT_GET_0_1 => hosting_account::handle_get
        [ None Metadata false ],
    // ─── Rooms: watching for a client (`rooms/keys/watch/0.1`) ────
    // `actsAsSubject`: arms `rooms/watch` at the host as the member, presenting the
    // member's own `read`. Mutating: keeps one record per armed watch until it fires, is
    // cancelled or lapses. Discloses nothing: whether each watch is armed and until when.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_WATCH_0_1 => room_key_watch::handle_watch
        [ Mutating None true ],
    // 0.2: and `live: true`, every signal passed on while the client renews it
    // (trust-tasks-tf #1087). Same handler; the type picks the version.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_WATCH_0_2 => room_key_watch::handle_watch
        [ Mutating None true ],
    // trust-tasks-tf #1552: its DID members admit 4,096 characters (an ML-DSA-65 or -87 did:key).
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_WATCH_0_3 => room_key_watch::handle_watch
        [ Mutating None true ],
    vta_sdk::trust_tasks::TASK_NOTIFICATIONS_NOTIFY_0_1 => notifications::handle_notify
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_NOTIFICATIONS_RELAY_0_1 => notifications::handle_relay
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VTA_NOTIFICATIONS_LIST_0_1 => notifications::handle_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_NOTIFICATIONS_SHOW_0_1 => notifications::handle_show
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_NOTIFICATIONS_DISMISS_0_1 => notifications::handle_dismiss
        [ Mutating None false ],
    // A client hands over what it received for a persona DID (VTI-NTF-054 – 056); held
    // exactly as a direct delivery would be.
    vta_sdk::trust_tasks::TASK_VTA_NOTIFICATIONS_DEPOSIT_0_1 => notifications::handle_deposit
        [ Mutating None false ],
    // ─── The member's calendar (`vta/calendar/*`, VTI-CAL-001 – 071) ────
    // Classes as each specification declares them; a feed's address is a bearer
    // credential, so `feeds/create` discloses a secret.
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_LIST_0_1 => calendar::handle_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_LIST_0_3 => calendar::handle_list_0_3
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_LIST_0_4 => calendar::handle_list_0_4
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_AGENDA_ADD_0_1 => calendar::handle_agenda_add
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_AGENDA_REMOVE_0_1 => calendar::handle_agenda_remove
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_AGENDA_LIST_0_1 => calendar::handle_agenda_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_SYNC_0_1 => calendar::handle_sync
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_SETTINGS_SHOW_0_1 => calendar::handle_settings_show
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_SETTINGS_UPDATE_0_1 => calendar::handle_settings_update
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_ALERTS_SET_0_1 => calendar::handle_alerts_set
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_ALERTS_CLEAR_0_1 => calendar::handle_alerts_clear
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_FEEDS_CREATE_0_1 => calendar::handle_feeds_create
        [ Mutating Secret false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_FEEDS_LIST_0_1 => calendar::handle_feeds_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_FEEDS_REVOKE_0_1 => calendar::handle_feeds_revoke
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_EXPORT_0_1 => calendar::handle_export
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_RECEIPTS_LIST_0_1 => calendar::handle_receipts_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_RECEIPTS_DEPOSIT_0_1 => calendar::handle_receipts_deposit
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_BUSY_SHARE_0_1 => calendar::handle_busy_share
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_POLLS_SETTINGS_SET_0_1 => calendar::handle_polls_settings_set
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_POLLS_SETTINGS_SHOW_0_1 => calendar::handle_polls_settings_show
        [ None Metadata false ],
    // ─── Calendar connectors (`vta/calendar/connectors/*`, VTI-CAL-100 – 118) ─────
    // Create and update ingest a sealed secret (a CalDAV password); authorize/complete a code
    // useless without the verifier the VTA alone holds; nothing answered carries a secret.
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_1 => calendar_connectors::handle_create
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_AUTHORIZE_COMPLETE_0_1 => calendar_connectors::handle_authorize_complete
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_LIST_0_1 => calendar_connectors::handle_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_1 => calendar_connectors::handle_show
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_1 => calendar_connectors::handle_update
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_1 => calendar_connectors::handle_remove
        [ Mutating None false ],
    // 0.2 (VTI-CAL-119 – 126): create and update also ingest a sealed iCalendar address and
    // open a device authorization whose user code is answered once (`BEARER_RESPONSES`);
    // providers/list answers what this VTA offers, never a client id or secret.
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_2 => calendar_connectors::handle_create_v2
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_LIST_0_2 => calendar_connectors::handle_list_v2
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_2 => calendar_connectors::handle_show_v2
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_2 => calendar_connectors::handle_update_v2
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_2 => calendar_connectors::handle_remove_v2
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_PROVIDERS_LIST_0_1 => calendar_connectors::handle_providers_list
        [ None Metadata false ],
    // 0.3 (VTI-CAL-127 – 131): one connector for several contexts, a calendar per context;
    // classed as 0.2 is. providers/list 0.2 also answers why (VTI-CAL-132).
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_3 => calendar_connectors::handle_create_v3
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_LIST_0_3 => calendar_connectors::handle_list_v3
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_3 => calendar_connectors::handle_show_v3
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_3 => calendar_connectors::handle_update_v3
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_3 => calendar_connectors::handle_remove_v3
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_PROVIDERS_LIST_0_2 => calendar_connectors::handle_providers_list_v2
        [ None Metadata false ],
    // ─── Events hosted by a person (`vta/events/*`, VTI-PEV-001 – 043) ────
    // The principal's client manages the events this VTA holds under a persona; classes as
    // each specification declares them. An event discloses its own metadata.
    vta_sdk::trust_tasks::TASK_VTA_EVENTS_CREATE_0_1 => hosted_events::handle_create
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_EVENTS_UPDATE_0_1 => hosted_events::handle_update
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_EVENTS_PUBLISH_0_1 => hosted_events::handle_publish
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_EVENTS_CANCEL_0_1 => hosted_events::handle_cancel
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_EVENTS_DELETE_0_1 => hosted_events::handle_delete
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_EVENTS_LIST_0_1 => hosted_events::handle_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_EVENTS_SHOW_0_1 => hosted_events::handle_show
        [ None Metadata false ],
    // Invitations and decisions on registrations (VTI-PEV-010 – 013, 024). The invitees' own
    // operations (`invitee/*`) are not here: they reach the VTA only through the host's
    // collected identifier (`collection::answer_collected`, VTI-NTF-087's exception).
    vta_sdk::trust_tasks::TASK_VTA_EVENTS_INVITATIONS_SEND_0_1 => hosted_invitations::handle_invitations_send
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_EVENTS_INVITATIONS_REVOKE_0_1 => hosted_invitations::handle_invitations_revoke
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_EVENTS_REGISTRATIONS_LIST_0_1 => hosted_invitations::handle_registrations_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_EVENTS_REGISTRATIONS_DECIDE_0_1 => hosted_invitations::handle_registrations_decide
        [ Mutating Metadata false ],
    // Answering a person's invitation (VTI-PEV-032 – 036): the invitee's side. `list` reads
    // what the VTA holds and sends nothing; `show` and `respond` send to the host as the
    // invited identifier, so both are mutating — opening an invitation tells its host.
    vta_sdk::trust_tasks::TASK_VTA_EVENTS_INVITED_LIST_0_1 => invited_events::handle_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_EVENTS_INVITED_SHOW_0_1 => invited_events::handle_show
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_EVENTS_INVITED_RESPOND_0_1 => invited_events::handle_respond
        [ Mutating Metadata false ],
    // ─── Finding a time with contacts (`vta/findtime/*`, VTI-PEV-050 – 063) ────
    // The host's client manages its requests; the invitee's client lists what the VTA holds
    // (sends nothing), and reads or answers one from its host as the invited identifier — so
    // both are mutating: the host learns it was read. The invitees' own operations
    // (`invitee/*`) reach the VTA only through the host's collected identifier
    // (`collection::answer_collected`, VTI-NTF-087's exception).
    vta_sdk::trust_tasks::TASK_VTA_FINDTIME_CREATE_0_1 => findtime::handle_create
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_FINDTIME_SHOW_0_1 => findtime::handle_show
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_FINDTIME_LIST_0_1 => findtime::handle_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_FINDTIME_CLOSE_0_1 => findtime::handle_close
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_FINDTIME_DELETE_0_1 => findtime::handle_delete
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_FINDTIME_INVITED_LIST_0_1 => findtime::handle_invited_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_FINDTIME_INVITED_SHOW_0_1 => findtime::handle_invited_show
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_FINDTIME_INVITED_ANSWER_0_1 => findtime::handle_invited_answer
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_FINDTIME_SETTINGS_SET_0_1 => findtime::handle_settings_set
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VTA_FINDTIME_SETTINGS_SHOW_0_1 => findtime::handle_settings_show
        [ None Metadata false ],
    // ─── Collection (`vta/collection/*`, VTI-NTF-080 – 098) ────────
    // Who holds each persona DID's one mediator connection. Served whether or
    // not collection by default is on (VTI-NTF-097); the listing discloses
    // which client collects for which persona — metadata.
    vta_sdk::trust_tasks::TASK_VTA_COLLECTION_CLAIM_0_1 => collection::handle_claim
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VTA_COLLECTION_RELEASE_0_1 => collection::handle_release
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VTA_COLLECTION_LIST_0_1 => collection::handle_list
        [ None Metadata false ],
    // Each context's collection-by-default setting (VTI-NTF-094 – 096): read
    // with standing, changed with administrative authority over the context.
    // Both disclose who last changed it — metadata.
    vta_sdk::trust_tasks::TASK_VTA_COLLECTION_SETTINGS_SHOW_0_1 => collection::handle_settings_show
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_COLLECTION_SETTINGS_SET_0_1 => collection::handle_settings_set
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_MEMORY_PUT_0_1 => memory::handle_put
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VTA_MEMORY_LIST_0_1 => memory::handle_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_MEMORY_DELETE_0_1 => memory::handle_delete
        [ Mutating None false ],
    // Versioned memory (#2115), on the same store as 0.1. A conflict hands back
    // the current value, so put and delete disclose stored memory as list does.
    vta_sdk::trust_tasks::TASK_VTA_MEMORY_PUT_0_2 => memory::handle_put_v0_2
        [ Mutating Secret false ],
    vta_sdk::trust_tasks::TASK_VTA_MEMORY_DELETE_0_2 => memory::handle_delete_v0_2
        [ Destructive Secret false ],
    vta_sdk::trust_tasks::TASK_VTA_MEMORY_LIST_0_2 => memory::handle_list_v0_2
        [ None Secret false ],
    vta_sdk::trust_tasks::TASK_VTA_MEMORY_GET_0_1 => memory::handle_get_v0_1
        [ None Secret false ],
    // Purpose of use (#2120, VTI-ACL-100 – 110): 0.2's (get 0.1's) payloads
    // plus the `purpose` a read is made for. Every version is purpose-bound;
    // the older ones read as naming none.
    vta_sdk::trust_tasks::TASK_VTA_MEMORY_PUT_0_3 => memory::handle_put_v0_3
        [ Mutating Secret false ],
    vta_sdk::trust_tasks::TASK_VTA_MEMORY_DELETE_0_3 => memory::handle_delete_v0_3
        [ Destructive Secret false ],
    vta_sdk::trust_tasks::TASK_VTA_MEMORY_LIST_0_3 => memory::handle_list_v0_3
        [ None Secret false ],
    vta_sdk::trust_tasks::TASK_VTA_MEMORY_GET_0_2 => memory::handle_get_v0_2
        [ None Secret false ],
    // 0.3's (get 0.2's) reads, each item naming its read-only `writer`.
    vta_sdk::trust_tasks::TASK_VTA_MEMORY_LIST_0_4 => memory::handle_list_v0_4
        [ None Secret false ],
    vta_sdk::trust_tasks::TASK_VTA_MEMORY_GET_0_3 => memory::handle_get_v0_3
        [ None Secret false ],
    // ─── Room oracle (spec/rooms/keys/*) ─────────────────────────
    // An agent asks for a scoped presentation over its principal's room
    // credentials. Gated on the `roomPresent` capability plus context access
    // for the principal's key — NOT on `Sign`, which would grant far more.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_PRESENT_0_2 => room_keys::handle_present
        [ None Metadata false ],
    // 0.2, plus an optional earlier end for the leaf and an opaque grant identifier for the
    // audit row; neither enters the authorization decision.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_PRESENT_0_3 => room_keys::handle_present_v0_3
        [ None Metadata false ],
    // Group custody: how a group reaches this VTA, and what it does with one.
    // Three inbound (a room's owner reaching us) and one outbound-facing; only
    // `open` is capability-gated, because only it is our own principal asking.
    // 0.2: the outstanding KeyPackage for the same room, member and invitation is
    // returned rather than replaced, so any surface can finish an acceptance.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_KEY_PACKAGE_0_2 => room_group::handle_key_package_v0_2
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_WELCOME_0_1 => room_group::handle_welcome
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_COMMIT_0_1 => room_group::handle_commit
        [ Mutating None false ],
    // 0.2: `unknownEpoch` says why — `notDelivered`, `beyondChain` or `removed`.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_OPEN_0_2 => room_group::handle_open_v0_2
        [ None Metadata false ],
    // 0.3: the `purpose` an opening is made for (VTI-ACL-100 – 110).
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_OPEN_0_3 => room_group::handle_open_v0_3
        [ None Metadata false ],
    // Releases one file's key — `None Secret false`: a pure derivation that
    // stores nothing, returning key material for one file and nothing else.
    // 0.2: a removed member's file is `unknownEpoch` reason `removed`, never
    // `notDelivered`.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_FILE_KEY_0_2 => room_group::handle_file_key_v0_2
        [ None Secret false ],
    // 0.3: the `purposeOfUse` an opening key is released for.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_FILE_KEY_0_3 => room_group::handle_file_key_v0_3
        [ None Secret false ],
    // 0.2: and the room's epoch floor, applied — this VTA forgets what it holds below it.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_CHAIN_0_2 => room_group::handle_chain_v0_2
        [ Mutating None false ],
    // `actsAsSubject`, unlike every other `rooms/keys/*`: this one presents the
    // principal's credentials to a third party as them. The response discloses
    // only how far back the agent can now read.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_BACKFILL_0_2 => room_group::handle_backfill_v0_2
        [ Mutating Metadata true ],
    // 0.3: the floor raised only on the room admin's prune request, verified.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_CHAIN_0_3 => room_group::handle_chain_v0_3
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_BACKFILL_0_3 => room_group::handle_backfill_v0_3
        [ Mutating Metadata true ],
    // Returns a record's plaintext — on a sealed tier, material the room
    // withholds from its own host — after presenting the principal's
    // credentials to a party the caller names.
    // Publishes a witnessed log entry in the room's name, which cannot be
    // withdrawn — only superseded.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_ROOMS_OWNER_ANCHOR_0_1 => room_owner::handle_anchor
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_READ_0_1 => room_group::handle_read
        [ None Secret true ],
    // 0.2 adds the host's `createdAt` / `createdBy` / `bodyStoredAt` and the batch form.
    // `Mutating`, as its specification declares: a repair applies the commits and keeps
    // the links the host relays, which changes this VTA's key state.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_READ_0_2 => room_read::handle_read_v0_2
        [ Mutating Secret true ],
    // 0.3: the `purpose` a read is made for, passed on as get/0.4's.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_READ_0_3 => room_read::handle_read_v0_3
        [ Mutating Secret true ],
    // trust-tasks-tf #1552: its DID members admit 4,096 characters (an ML-DSA-65 or -87 did:key).
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_READ_0_4 => room_read::handle_read_v0_4
        [ Mutating Secret true ],
    // Metadata only, and still `actsAsSubject`: the presentation names a member
    // of the room to the host it is shown to. 0.3 adds the room's `lastPrune` (as
    // `prunedAt`), passed through from list 0.5; 0.1 and 0.2 are not served.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_BROWSE_0_3 => room_group::handle_browse_v0_3
        [ None Metadata true ],
    // 0.4: list/0.6's `RecordMetadataV3` rows, passed through exactly as served.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_BROWSE_0_4 => room_group::handle_browse_v0_4
        [ None Metadata true ],
    // 0.5: `order` passed through to list/0.7, `maxPages`, and `cursor` / `nextCursor`.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_BROWSE_0_5 => room_group::handle_browse_v0_5
        [ None Metadata true ],
    // 0.6: 0.5, and `beforeVersion` passed through to list/0.8 (trust-tasks-tf #1289).
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_BROWSE_0_6 => room_group::handle_browse_v0_6
        [ None Metadata true ],
    // trust-tasks-tf #1552: its DID members admit 4,096 characters (an ML-DSA-65 or -87 did:key).
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_BROWSE_0_7 => room_group::handle_browse_v0_7
        [ None Metadata true ],
    // `actsAsSubject`: under `signAsPrincipal` it signs the record body as the member.
    // 0.3 accepts the members a room's `recordMembers` governs, which 0.2 refuses.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_SEAL_0_2 => room_act::handle_seal_v0_2
        [ None Metadata true ],
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_SEAL_0_3 => room_act::handle_seal_v0_3
        [ None Metadata true ],
    // Signs a host-bound document as the member and presents their authority; stores
    // nothing and sends nothing — the caller sends what comes back. 0.11, whose table adds
    // `rooms/records/put/0.5`, `rooms/records/list/0.6` and `rooms/records/get/0.3`; 0.10, whose community
    // types add `vtc/rooms/memberships/list/0.2`; 0.9, whose table adds
    // `rooms/records/put/0.4`; and 0.8, which `pnm-browser-plugin` sends — each with its own
    // closed table; 0.1–0.7 are not served.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_8 => room_act::handle_act_v0_8
        [ None Metadata true ],
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_9 => room_act::handle_act_v0_9
        [ None Metadata true ],
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_10 => room_act::handle_act_v0_10
        [ None Metadata true ],
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_11 => room_act::handle_act_v0_11
        [ None Metadata true ],
    // 0.12: 0.11, with `rooms/watch/0.1` (`read`) in the table.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_12 => room_act::handle_act_v0_12
        [ None Metadata true ],
    // trust-tasks-tf #1552: its DID members admit 4,096 characters (an ML-DSA-65 or -87 did:key).
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_13 => room_act::handle_act_v0_13
        [ None Metadata true ],
    // 0.2: each entry names its member; `includePersonal` adds the member's own label.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_LIST_0_2 => room_label::handle_list_v0_2
        [ None Metadata false ],
    // The member's own label for a room: written to this VTA's storage only, sent
    // nowhere, its text never logged or audited (`rooms/keys/label/0.1` items 9–10).
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_LABEL_0_1 => room_label::handle_label
        [ Mutating Metadata false ],
    // trust-tasks-tf #1552: its DID members admit 4,096 characters (an ML-DSA-65 or -87 did:key).
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_LABEL_0_2 => room_label::handle_label
        [ Mutating Metadata false ],
    // 0.3: 0.2, with `includePersonal` adding the member's read marker.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_LIST_0_3 => room_label::handle_list_v0_3
        [ None Metadata false ],
    // trust-tasks-tf #1552: its DID members admit 4,096 characters (an ML-DSA-65 or -87 did:key).
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_LIST_0_4 => room_label::handle_list_v0_4
        [ None Metadata false ],
    // The member's read marker for a room: this VTA's storage only, told to the member's
    // other watching clients and nobody else, never logged or audited
    // (`rooms/keys/read-marker/set/0.1` items 6-9).
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_READ_MARKER_SET_0_1 => room_read_marker::handle_set
        [ Mutating Metadata false ],
    // trust-tasks-tf #1552: its DID members admit 4,096 characters (an ML-DSA-65 or -87 did:key).
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_READ_MARKER_SET_0_2 => room_read_marker::handle_set
        [ Mutating Metadata false ],
    // The room's own profile. `actsAsSubject` both ways: the reads and writes reach the
    // room's host as the member, presenting their grant. `read` returns what a sealed room
    // withholds from its host, so `Secret`, as `rooms/keys/read` is.
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_PROFILE_READ_0_1 => room_profile::handle_read
        [ None Secret true ],
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_PROFILE_WRITE_0_1 => room_profile::handle_write
        [ Mutating Metadata true ],
    // trust-tasks-tf #1552: its DID members admit 4,096 characters (an ML-DSA-65 or -87 did:key).
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_PROFILE_READ_0_2 => room_profile::handle_read
        [ None Secret true ],
    // trust-tasks-tf #1552: its DID members admit 4,096 characters (an ML-DSA-65 or -87 did:key).
    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_PROFILE_WRITE_0_2 => room_profile::handle_write
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_ROOMS_OWNER_INVITE_0_1 => room_owner::handle_invite
        [ Mutating Metadata false ],
    // `actsAsSubject`, unlike the issuance verbs beside it: those sign as the
    // room and return the credential to the caller, while this one speaks to a
    // third party as its principal.
    // 0.2: a registration the host accepted answers success whatever became of the room's
    // revocation list, which `revocation` reports; a `pending` list is redelivered by
    // `room_list_delivery`, the one retry owner (trust-tasks-tf #821).
    vta_sdk::trust_tasks::TASK_ROOMS_OWNER_REGISTER_0_2 => room_owner::handle_register_v0_2
        [ Mutating Metadata true ],
    // 0.3: 0.2, with `recordRetention` and `signalDelay` passed through to the host's
    // `rooms/create` 0.3, refused `hostRefused` where the host will not take them
    // (trust-tasks-tf #1084).
    vta_sdk::trust_tasks::TASK_ROOMS_OWNER_REGISTER_0_3 => room_owner::handle_register_v0_3
        [ Mutating Metadata true ],
    vta_sdk::trust_tasks::TASK_ROOMS_OWNER_ISSUE_MEMBERSHIP_0_1 => room_owner::handle_issue_membership
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_ROOMS_OWNER_ISSUE_AUTHORITY_0_2 => room_owner::handle_issue_authority
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_ROOMS_OWNER_ISSUE_AUTHORITY_0_3 => room_owner::handle_issue_authority_v0_3
        [ Mutating Metadata false ],
    // Founding a room's group keeps everything inside this agent.
    vta_sdk::trust_tasks::TASK_ROOMS_OWNER_GROUP_CREATE_0_1 => room_owner_group::handle_create
        [ Mutating Metadata false ],
    // trust-tasks-tf #1552: its DID members admit 4,096 characters (an ML-DSA-65 or -87 did:key).
    vta_sdk::trust_tasks::TASK_ROOMS_OWNER_GROUP_CREATE_0_2 => room_owner_group::handle_create
        [ Mutating Metadata false ],
    // `actsAsSubject`, like register: it advances the room at its host in the
    // principal's name, presenting their `admin` authority.
    // 0.2: a repeated admission is answered with its kept Welcome (item 8).
    // 0.3: an earlier removal it settles is reported as its own `earlierRemovalRefused`,
    // `hostUnreachable` carries its `stage` (trust-tasks-tf #824).
    vta_sdk::trust_tasks::TASK_ROOMS_OWNER_GROUP_ADD_0_3 => room_owner_group::handle_add_v0_3
        [ Mutating Metadata true ],
    // trust-tasks-tf #1552: its DID members admit 4,096 characters (an ML-DSA-65 or -87 did:key).
    vta_sdk::trust_tasks::TASK_ROOMS_OWNER_GROUP_ADD_0_4 => room_owner_group::handle_add_v0_3
        [ Mutating Metadata true ],
    // The mirror of add: same host, same authority, the other direction. On an attributed
    // room the member's credentials are withdrawn at the host first, signed with the room's
    // key (trust-tasks-tf #804, #821); on a private room the leaf alone, `withdrawn: false`
    // (0.4, trust-tasks-tf #975). 0.1 and 0.3 are superseded by 0.4 and not served.
    vta_sdk::trust_tasks::TASK_ROOMS_OWNER_GROUP_REMOVE_0_4 => room_owner_group::handle_remove_v0_4
        [ Mutating Metadata true ],
    // trust-tasks-tf #1552: its DID members admit 4,096 characters (an ML-DSA-65 or -87 did:key).
    vta_sdk::trust_tasks::TASK_ROOMS_OWNER_GROUP_REMOVE_0_5 => room_owner_group::handle_remove_v0_4
        [ Mutating Metadata true ],
    // Signs as the room and delivers to every host serving it, presenting the
    // principal's `admin` authority — `actsAsSubject`, like the group verbs.
    vta_sdk::trust_tasks::TASK_ROOMS_OWNER_REVOKE_0_1 => room_owner_revoke::handle_revoke
        [ Mutating Metadata true ],
    // trust-tasks-tf #1552: its DID members admit 4,096 characters (an ML-DSA-65 or -87 did:key).
    vta_sdk::trust_tasks::TASK_ROOMS_OWNER_REVOKE_0_2 => room_owner_revoke::handle_revoke
        [ Mutating Metadata true ],
    // Destructive (VTI-VTA-021, VTI-KEY-064): ends the room for good — its final list, its
    // identifier deactivated, its keys destroyed. Acts as the room's owner, like revoke.
    vta_sdk::trust_tasks::TASK_ROOMS_OWNER_RETIRE_0_1 => room_owner_retire::handle_retire
        [ Destructive Metadata true ],
    // And renewal: same host, same authority, no membership change.
    // 0.2: settles an earlier removal as add 0.3 does (trust-tasks-tf #824).
    vta_sdk::trust_tasks::TASK_ROOMS_OWNER_GROUP_RENEW_0_2 => room_owner_group::handle_renew_v0_2
        [ Mutating Metadata true ],
    // trust-tasks-tf #1552: its DID members admit 4,096 characters (an ML-DSA-65 or -87 did:key).
    vta_sdk::trust_tasks::TASK_ROOMS_OWNER_GROUP_RENEW_0_3 => room_owner_group::handle_renew_v0_2
        [ Mutating Metadata true ],
    // ─── Application-state slice (spec/vta/app-state/*) ──────────
    // Versioned, namespaced per-context JSON the VTA stores but never
    // interprets. Gated on context access (require_context), NOT operator
    // step-up — same boundary as the memory slice. `discloses: Metadata` on
    // the reads because the values are application data rather than secrets;
    // secret material belongs in the vault, and the published specs say so
    // normatively. `delete` is Destructive: the value goes immediately and,
    // once the tombstone is reaped, nothing records the record ever existed.
    vta_sdk::trust_tasks::TASK_VTA_APP_STATE_GET_1_0 => app_state::handle_get
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_APP_STATE_PUT_1_1 => app_state::handle_put
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_VTA_APP_STATE_LIST_1_1 => app_state::handle_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_APP_STATE_DELETE_1_0 => app_state::handle_delete
        [ Destructive None false ],
    vta_sdk::trust_tasks::TASK_VTA_APP_STATE_GET_MANY_1_0 => app_state::handle_get_many
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_APP_STATE_PUT_MANY_1_1 => app_state::handle_put_many
        [ Mutating None false ],
    // ─── Persona slice (spec/persona/*) ──────────────────────────
    // The holder's own identity. Eleven of the family's tasks are gated on an
    // UNSCOPED HOLDER credential rather than context access — see
    // `trust_tasks::persona::authorize`, where the classification lives and a
    // census pins it. `attribute/put` is Mutating and `delete` Destructive;
    // both reads disclose Metadata because they return the holder's own data
    // to the holder.
    vta_sdk::trust_tasks::TASK_PERSONA_ATTRIBUTE_PUT_1_1 => persona::handle_attribute_put
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_PERSONA_ATTRIBUTE_LIST_1_0 => persona::handle_attribute_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_PERSONA_ATTRIBUTE_DELETE_1_0 => persona::handle_attribute_delete
        [ Destructive None false ],
    // Destroys kept earlier values for good; names ids and versions only.
    vta_sdk::trust_tasks::TASK_PERSONA_ATTRIBUTE_PURGE_VERSION_1_0 => persona::handle_attribute_purge_version
        [ Destructive None false ],
    // Moves a local face into the pool: creates attributes, replaces the face,
    // rebinds. Identifiers and positions only on the wire.
    vta_sdk::trust_tasks::TASK_PERSONA_ATTRIBUTE_PROMOTE_1_1 => persona::handle_attribute_promote
        [ Mutating None false ],
    // Values arrive in new claims; the response is identifiers and counts.
    vta_sdk::trust_tasks::TASK_PERSONA_PROFILE_COMPOSE_1_1 => persona::handle_profile_compose
        [ Mutating None false ],
    // The same task, a DID member admitting 4,096 characters (an ML-DSA
    // `did:key`); extends its predecessor, so the same handler and class.
    vta_sdk::trust_tasks::TASK_PERSONA_PROFILE_COMPOSE_1_2 => persona::handle_profile_compose
        [ Mutating None false ],
    // Clears every binding to a face and marks it retired; reversible, and
    // nothing is removed. Identifiers only.
    vta_sdk::trust_tasks::TASK_PERSONA_PROFILE_RETIRE_1_0 => persona::handle_profile_retire
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_PERSONA_PROFILE_REINSTATE_1_0 => persona::handle_profile_reinstate
        [ Mutating None false ],
    // Holder-only reads of where a face is worn and what it has done.
    vta_sdk::trust_tasks::TASK_PERSONA_PROFILE_USAGE_1_0 => persona::handle_profile_usage
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_PERSONA_PROFILE_TIMELINE_1_1 => persona::handle_profile_timeline
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_PERSONA_PROFILE_PUT_1_1 => persona::handle_profile_put
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_PERSONA_PROFILE_GET_1_0 => persona::handle_profile_get
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_PERSONA_PROFILE_LIST_1_0 => persona::handle_profile_list
        [ None Metadata false ],
    // A world arranges records; it never touches one. `put` is Mutating because
    // it writes a record of its own, and `delete` Destructive for the same
    // reason — neither reaches a profile or an attribute, which is the property
    // `deleting_a_world_deletes_nothing_it_named` pins in vta-persona.
    vta_sdk::trust_tasks::TASK_PERSONA_WORLD_PUT_1_1 => persona::handle_world_put
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_PERSONA_WORLD_LIST_1_0 => persona::handle_world_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_PERSONA_WORLD_DELETE_1_0 => persona::handle_world_delete
        [ Destructive None false ],
    vta_sdk::trust_tasks::TASK_PERSONA_ATTRIBUTE_GET_1_0 => persona::handle_attribute_get
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_PERSONA_PROFILE_DELETE_1_0 => persona::handle_profile_delete
        [ Destructive None false ],
    // The critical gate. Holder-only, and Mutating because it materialises a
    // projection into a context — a push across the trust boundary.
    vta_sdk::trust_tasks::TASK_PERSONA_BINDING_SET_1_0 => persona::handle_binding_set
        [ Mutating Metadata false ],
    // The same task, a DID member admitting 4,096 characters (an ML-DSA
    // `did:key`); extends its predecessor, so the same handler and class.
    vta_sdk::trust_tasks::TASK_PERSONA_BINDING_SET_1_1 => persona::handle_binding_set
        [ Mutating Metadata false ],
    // Context-callable and deliberately thin: whether bound, the label, a
    // claim count. Never contents.
    vta_sdk::trust_tasks::TASK_PERSONA_BINDING_GET_1_0 => persona::handle_binding_get
        [ None Metadata false ],
    // The same task, a DID member admitting 4,096 characters (an ML-DSA
    // `did:key`); extends its predecessor, so the same handler and class.
    vta_sdk::trust_tasks::TASK_PERSONA_BINDING_GET_1_1 => persona::handle_binding_get
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_PERSONA_BINDING_LIST_1_0 => persona::handle_binding_list
        [ None Metadata false ],
    // Contacts are a third party's disclosed data held for the holder.
    // With the holder's own annotations, and their lists. Never sent anywhere.
    vta_sdk::trust_tasks::TASK_PERSONA_CONTACT_PUT_1_2 => persona::handle_contact_put
        [ Mutating None false ],
    // The same task, a DID member admitting 4,096 characters (an ML-DSA
    // `did:key`); extends its predecessor, so the same handler and class.
    vta_sdk::trust_tasks::TASK_PERSONA_CONTACT_PUT_1_3 => persona::handle_contact_put
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_PERSONA_CONTACT_GET_1_1 => persona::handle_contact_get
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_PERSONA_CONTACT_LIST_1_1 => persona::handle_contact_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_PERSONA_CONTACT_DELETE_1_0 => persona::handle_contact_delete
        [ Destructive None false ],
    vta_sdk::trust_tasks::TASK_PERSONA_CONTACT_LISTS_PUT_1_1 => persona::handle_contact_lists_put
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_PERSONA_CONTACT_LISTS_LIST_1_0 => persona::handle_contact_lists_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_PERSONA_CONTACT_LISTS_SHOW_1_0 => persona::handle_contact_lists_show
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_PERSONA_CONTACT_LISTS_DELETE_1_0 => persona::handle_contact_lists_delete
        [ Destructive None false ],
    // Holder-only: both span every context, which is the view a context-scoped
    // caller must not have.
    vta_sdk::trust_tasks::TASK_PERSONA_DISCLOSURE_HISTORY_1_0 => persona::handle_disclosure_history
        [ None Metadata false ],
    // The same task, a DID member admitting 4,096 characters (an ML-DSA
    // `did:key`); extends its predecessor, so the same handler and class.
    vta_sdk::trust_tasks::TASK_PERSONA_DISCLOSURE_HISTORY_1_1 => persona::handle_disclosure_history
        [ None Metadata false ],
    // Two calls that cannot be collapsed: present consumes a single-use token
    // only preview can mint. preview is Mutating despite looking like a read,
    // because that token is durable state — and it is what makes the summary
    // unskippable.
    vta_sdk::trust_tasks::TASK_PERSONA_DISCLOSURE_PREVIEW_1_0 => persona::handle_disclosure_preview
        [ Mutating Metadata false ],
    // The same task, a DID member admitting 4,096 characters (an ML-DSA
    // `did:key`); extends its predecessor, so the same handler and class.
    vta_sdk::trust_tasks::TASK_PERSONA_DISCLOSURE_PREVIEW_1_1 => persona::handle_disclosure_preview
        [ Mutating Metadata false ],
    // The only task in the family that releases personal data to a third party.
    vta_sdk::trust_tasks::TASK_PERSONA_DISCLOSURE_PRESENT_1_0 => persona::handle_disclosure_present
        [ Mutating Secret true ],
    vta_sdk::trust_tasks::TASK_PERSONA_CORRELATION_ANALYZE_1_2 => persona::handle_correlation_analyze
        [ None Metadata false ],
    // Describes the agent's capabilities, not the holder. Discloses nothing.
    vta_sdk::trust_tasks::TASK_PERSONA_RENDERERS_LIST_1_0 => persona::handle_renderers_list
        [ None None false ],
    // Describes the agent's vocabulary, not the holder. Discloses nothing.
    vta_sdk::trust_tasks::TASK_PERSONA_CLAIM_TYPES_LIST_1_0 => persona::handle_claim_types_list
        [ None None false ],
    // The context-local surface. Context-callable because authoring below the
    // boundary is safe; the rule exists to stop reading across it.
    vta_sdk::trust_tasks::TASK_PERSONA_LOCAL_PROFILE_PUT_1_1 => persona::handle_local_profile_put
        [ Mutating Metadata false ],
    vta_sdk::trust_tasks::TASK_PERSONA_LOCAL_PROFILE_GET_1_0 => persona::handle_local_profile_get
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_PERSONA_LOCAL_PROFILE_LIST_1_0 => persona::handle_local_profile_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_PERSONA_LOCAL_PROFILE_DELETE_1_0 => persona::handle_local_profile_delete
        [ Destructive None false ],
    vta_sdk::trust_tasks::TASK_PERSONA_LOCAL_BINDING_SET_1_0 => persona::handle_local_binding_set
        [ Mutating None false ],
    // The same task, a DID member admitting 4,096 characters (an ML-DSA
    // `did:key`); extends its predecessor, so the same handler and class.
    vta_sdk::trust_tasks::TASK_PERSONA_LOCAL_BINDING_SET_1_1 => persona::handle_local_binding_set
        [ Mutating None false ],
    // ─── Config slice ────────────────────────────────────────────
    vta_sdk::trust_tasks::TASK_CONFIG_SHOW_0_1 => config::handle_get
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_CONFIG_PATCH_0_1 => config::handle_update
        [ Mutating None false ],
    // ─── Management slice ────────────────────────────────────────
    vta_sdk::trust_tasks::TASK_MANAGEMENT_RELOAD_SERVICES_1_0 => management::handle_reload_services
        [ Mutating None false ],
    // ─── Backup slice (descriptor pattern) ───────────────────────
    vta_sdk::trust_tasks::TASK_BACKUP_COMPLETE_EXPORT_1_0 => backup::handle_complete_export
        [ Mutating Secret false ],
    vta_sdk::trust_tasks::TASK_BACKUP_ABORT_1_0 => backup::handle_abort
        [ Mutating None false ],
    // The 1.1 initiators serve `stream` and the `chunkedTrustTask` algorithm. `get-chunk` releases part of the encrypted export,
    // so it discloses Secret like `complete-export`; it is Mutating because it
    // records the index as served and slides the bundle's expiry. `put-chunk`
    // stages inert bytes checked against a pre-committed manifest.
    vta_sdk::trust_tasks::TASK_BACKUP_INITIATE_EXPORT_1_1 => backup::handle_initiate_export_1_1
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_BACKUP_INITIATE_IMPORT_1_1 => backup::handle_initiate_import_1_1
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_BACKUP_FINALIZE_IMPORT_1_1 => backup::handle_finalize_import_1_1
        [ Destructive None false ],
    vta_sdk::trust_tasks::TASK_BACKUP_GET_CHUNK_1_0 => backup::handle_get_chunk
        [ Mutating Secret false ],
    vta_sdk::trust_tasks::TASK_BACKUP_PUT_CHUNK_1_0 => backup::handle_put_chunk
        [ Mutating None false ],
    // ─── DID-templates slice (optional contextId selects the scope).
    // `delete` and `render` carry no template shape, so they stay on 2.0;
    // the four that do are served at 3.1 ──
    // 3.2 is the same four, widened for a key-role template (`schemaVersion`
    // 3, CONVENTIONS §4); each handler holds a template to what its own URI's
    // version can say (`max_template_schema_version`).
    vta_sdk::trust_tasks::TASK_DID_TEMPLATES_LIST_3_1
        | vta_sdk::trust_tasks::TASK_DID_TEMPLATES_LIST_3_2
        | vta_sdk::trust_tasks::TASK_DID_TEMPLATES_LIST_3_3
        | vta_sdk::trust_tasks::TASK_DID_TEMPLATES_LIST_3_4 => did_templates::handle_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_DID_TEMPLATES_CREATE_3_1
        | vta_sdk::trust_tasks::TASK_DID_TEMPLATES_CREATE_3_2
        | vta_sdk::trust_tasks::TASK_DID_TEMPLATES_CREATE_3_3
        | vta_sdk::trust_tasks::TASK_DID_TEMPLATES_CREATE_3_4 => did_templates::handle_create
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_DID_TEMPLATES_GET_3_1
        | vta_sdk::trust_tasks::TASK_DID_TEMPLATES_GET_3_2
        | vta_sdk::trust_tasks::TASK_DID_TEMPLATES_GET_3_3
        | vta_sdk::trust_tasks::TASK_DID_TEMPLATES_GET_3_4 => did_templates::handle_get
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_DID_TEMPLATES_UPDATE_3_1
        | vta_sdk::trust_tasks::TASK_DID_TEMPLATES_UPDATE_3_2
        | vta_sdk::trust_tasks::TASK_DID_TEMPLATES_UPDATE_3_3
        | vta_sdk::trust_tasks::TASK_DID_TEMPLATES_UPDATE_3_4 => did_templates::handle_update
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_DID_TEMPLATES_DELETE_2_0 => did_templates::handle_delete
        [ Mutating None false ],
    vta_sdk::trust_tasks::TASK_DID_TEMPLATES_RENDER_2_0 => did_templates::handle_render
        [ None Metadata false ],
    // ─── Passkey-VMs slice (feature-gated: webvh + didcomm) ─────
    //
    // The pre-spec 1.0 aliases were removed (the browser plugin migrated to
    // 0.1; a 1.0 doc now gets UnsupportedType). enroll-challenge is served at
    // 0.2 (the response states the attestation conveyance) and at the 0.1 it
    // supersedes, whose response carries no conveyance.
    #[cfg(all(feature = "webvh", feature = "didcomm"))]
    vta_sdk::trust_tasks::TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_2
        => passkey_vms::handle_enroll_challenge
        [ None None false ],
    #[cfg(all(feature = "webvh", feature = "didcomm"))]
    vta_sdk::trust_tasks::TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_1
        => passkey_vms::handle_enroll_challenge
        [ None None false ],
    #[cfg(all(feature = "webvh", feature = "didcomm"))]
    vta_sdk::trust_tasks::TASK_PASSKEY_VMS_ENROLL_SUBMIT_0_2 => passkey_vms::handle_enroll_submit
        [ Mutating None false ],
    #[cfg(all(feature = "webvh", feature = "didcomm"))]
    vta_sdk::trust_tasks::TASK_PASSKEY_VMS_LIST_0_1 => passkey_vms::handle_list
        [ None Metadata false ],
    #[cfg(all(feature = "webvh", feature = "didcomm"))]
    vta_sdk::trust_tasks::TASK_PASSKEY_VMS_REVOKE_0_1 => passkey_vms::handle_revoke
        [ Destructive None false ],
    // ─── Provision-integration (feature-gated: webvh) ────────────
    // 0.3 only. 0.2 required a bare-hex `digest` and forbade
    // `digestMultibase`; 0.3 is the reverse, and both close their response with
    // `additionalProperties: false` — so no single response satisfies the two,
    // and dual-accepting them would mean a version-aware response shape for one
    // renamed member. Cut over instead.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_PROVISION_INTEGRATION_0_3
        => provision_integration::handle_request
        [ Mutating Secret false ],
    // 0.4: 0.3 plus the holder's `kemKey` (sealed transfer v2). The response is
    // 0.3's, so both are served from one handler.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_PROVISION_INTEGRATION_0_4
        => provision_integration::handle_request
        [ Mutating Secret false ],
    // 0.5: 0.4 plus the holder's `mlKem1024Key` (sealed transfer v3). The
    // response is 0.3's, so it is served from the same handler.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_PROVISION_INTEGRATION_0_5
        => provision_integration::handle_request
        [ Mutating Secret false ],
    // ─── WebVH-DID-lifecycle slice (feature-gated: webvh) ────────
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_SERVERS_LIST_1_0 => webvh::handle_servers_list
        [ None Metadata false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_SERVERS_REGISTER_1_0 => webvh::handle_servers_register
        [ Mutating None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_SERVERS_REMOVE_1_0 => webvh::handle_servers_remove
        [ Mutating None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_SERVERS_DOMAINS_0_1 => webvh::handle_servers_domains
        [ None Metadata false ],
    // Reads two listings and compares them — no side effects, same class as
    // the domains read beside it.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_SERVERS_RECONCILE_0_1 => webvh::handle_servers_reconcile
        [ None Metadata false ],
    // Destructive rather than Mutating: it stops a published identifier
    // resolving, with no undo, and every relying party that held the DID sees
    // it go — they cannot distinguish retirement from compromise or an outage.
    // Reconcile above it is the read that finds these; this is the only write
    // in the pair, and the asymmetry in class is the point.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_SERVERS_RETIRE_ORPHAN_0_1 => webvh::handle_servers_retire_orphan
        [ Destructive None false ],
    // ─── Method-neutral DIDs (every method, every level) ──────────
    // The question `webvh/dids/list` and `webs/dids/list` answered one method
    // at a time (docs/05-design-notes/did-management.md).
    vta_sdk::trust_tasks::TASK_VTA_DIDS_LIST_0_1 => dids::handle_list
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_DIDS_GET_0_1 => dids::handle_get
        [ None Metadata false ],
    // 0.2 admits a 4,096-character `did` (an ML-DSA-65 or -87 `did:key`);
    // same handler, which reads the request at the version asked.
    vta_sdk::trust_tasks::TASK_VTA_DIDS_GET_0_2 => dids::handle_get
        [ None Metadata false ],
    // 0.3 admits an 8,192-character `did` (a post-quantum `did:peer:2`,
    // trust-tasks-tf #1648); same handler.
    vta_sdk::trust_tasks::TASK_VTA_DIDS_GET_0_3 => dids::handle_get
        [ None Metadata false ],
    vta_sdk::trust_tasks::TASK_VTA_DIDS_METHODS_LIST_0_1 => dids::handle_methods_list
        [ None Metadata false ],
    // Any DID, not one the VTA holds: fetched under the egress policy for a
    // holder whose client cannot vet DNS answers (did_resolve.rs). A read
    // with no state change; discloses public DID material (the spec's
    // `exposure.discloses: metadata`).
    vta_sdk::trust_tasks::TASK_VTA_DIDS_RESOLVE_0_1 => did_resolve::handle_resolve
        [ None Metadata false ],
    // 0.2: a 4,096-character `did` and a 32,768-byte request, so an ML-DSA-87
    // `did:key` resolves and a request it signs fits. Same handler.
    vta_sdk::trust_tasks::TASK_VTA_DIDS_RESOLVE_0_2 => did_resolve::handle_resolve
        [ None Metadata false ],
    // 0.3: an 8,192-character `did` and a 65,536-byte request (trust-tasks-tf
    // #1648), so a post-quantum `did:peer:2` resolves. Same handler.
    vta_sdk::trust_tasks::TASK_VTA_DIDS_RESOLVE_0_3 => did_resolve::handle_resolve
        [ None Metadata false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_CREATE_1_2 => webvh::handle_dids_create
        [ Mutating None false ],
    // A key-role identity (key-roles plan, step 7): mints keys, publishes a
    // DID. Held for a step-up bound to its preview at level 2.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_CREATE_1_2 => dids_create::handle_create
        [ Mutating None false ],
    // 1.2 over `vta/dids/_shared/0.3`: a signing role may hold `mldsa87`.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_CREATE_1_3 => dids_create::handle_create
        [ Mutating None false ],
    // 1.3 over `vta/dids/_shared/0.4`: `messaging` may hold `mlkem1024`.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_CREATE_1_4 => dids_create::handle_create
        [ Mutating None false ],
    // 1.5 over `vta/dids/_shared/0.5`: `posture` (CONVENTIONS §21).
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_CREATE_1_5 => dids_create::handle_create
        [ Mutating None false ],
    // A key-role identity's keys, role by role (key-roles plan, step 8): a
    // read of its log and custodian records. The custody projection discloses
    // the custody layout to the identity's administrators only (CONVENTIONS
    // §11), hence Metadata.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_LIST_1_1 => dids_keys::handle_keys_list
        [ None Metadata false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_LIST_1_2 => dids_keys::handle_keys_list
        [ None Metadata false ],
    // An attestation artefact signed as a key-role identity, with every active
    // `attestation` key (VTI-VTA-009): the one door an attestation key signs
    // through. Mutating (the signing record), acting as the subject.
    vta_sdk::trust_tasks::TASK_VTA_DIDS_ATTEST_0_1 => dids_attest::handle_attest
        [ Mutating None true ],
    // 0.2 admits an 8,192-character `did`; same handler, which reads the
    // request at the version asked.
    vta_sdk::trust_tasks::TASK_VTA_DIDS_ATTEST_0_2 => dids_attest::handle_attest
        [ Mutating None true ],
    // A key-role identity's non-key members (key-roles plan, step 8b): one
    // did:webvh log entry, which also moves the update key to its committed
    // successor — the specification's `destructive`, as the level-1 update
    // above is. Held for a step-up bound to its preview.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_UPDATE_1_1 => dids_update::handle_update
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_UPDATE_1_2 => dids_update::handle_update
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_UPDATE_1_3 => dids_update::handle_update
        [ Destructive None false ],
    // A key joins a role of a key-role identity (key-roles plan, step 8c):
    // one did:webvh log entry, which also moves the update key — the
    // specification's `destructive`. Held for a step-up bound to its preview.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ADD_1_1 => dids_keys_add::handle_keys_add
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ADD_1_2 => dids_keys_add::handle_keys_add
        [ Destructive None false ],
    // An identity's key assurance level raised (key-roles plan, step 8c-iii):
    // one did:webvh log entry that replaces its keys and moves its update
    // authority. Super-admin only; held for a step-up bound to its preview.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_1 => dids_upgrade::handle_upgrade
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_2 => dids_upgrade::handle_upgrade
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_3 => dids_upgrade::handle_upgrade
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ADD_1_3 => dids_keys_add::handle_keys_add
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ADD_1_4 => dids_keys_add::handle_keys_add
        [ Destructive None false ],
    // An identity moved to a cryptographic posture (CONVENTIONS §21.7): one
    // did:webvh log entry minting or retiring role keys and rewriting the
    // DIDComm `accept` lists, held for a step-up bound to its preview.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_POSTURE_SET_1_0 => dids_posture::handle_posture_set
        [ Destructive None false ],
    // A role of a key-role identity rotated (key-roles plan, step 9): one
    // did:webvh log entry that moves the update key, and for every role but
    // `update` stages a successor switched in at the cache horizon — the
    // specification's `destructive`. Held for a step-up bound to its preview.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_1 => dids_keys_rotate::handle_keys_rotate
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_2 => dids_keys_rotate::handle_keys_rotate
        [ Destructive None false ],
    // A key of a key-role identity retired on schedule (key-roles plan, step
    // 10): one did:webvh log entry that removes the method and moves the
    // update key, completing or aborting a rotation; a retired attestation or
    // messaging key is destroyed — the specification's `destructive`. Held
    // for a step-up bound to its preview.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_1 => dids_keys_retire::handle_keys_retire
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_2 => dids_keys_retire::handle_keys_retire
        [ Destructive None false ],
    // A key of a key-role identity revoked for compromise (key-roles plan,
    // step 10c): one did:webvh log entry that keeps the method with
    // `revoked`, aborts any rotation it is on, mints an emergency replacement
    // where needed and moves the update key, past every plan in flight
    // (VTI-KEY-182). Held for a step-up bound to its preview.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_1 => dids_keys_revoke::handle_keys_revoke
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_2 => dids_keys_revoke::handle_keys_revoke
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_3 => dids_keys_rotate::handle_keys_rotate
        [ Destructive None false ],
    // 1.6 is the version that rotates a role a service holds: the new keys go
    // to it first (VTI-KEY-228, VTI-KEY-229).
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_6 => dids_keys_rotate::handle_keys_rotate
        [ Destructive None false ],
    // Following, advancing and ending such a rotation (CONVENTIONS §22.8).
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_CHANGES_LIST_0_1 => dids_changes::handle_list
        [ None Metadata false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_CHANGES_LIST_0_3 => dids_changes::handle_list
        [ None Metadata false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_CHANGES_ADVANCE_0_1 => dids_changes::handle_advance
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_CHANGES_ADVANCE_0_3 => dids_changes::handle_advance
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_CHANGES_ABORT_0_1 => dids_changes::handle_abort
        [ Destructive None false ],
    // Over `vta/dids/_shared/0.4`: an `mlkem1024` key may be retired or
    // revoked, which 1.1 and 1.2 refuse (`vta/dids:unsupportedKeyType`).
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_3 => dids_keys_retire::handle_keys_retire
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_3 => dids_keys_revoke::handle_keys_revoke
        [ Destructive None false ],
    // `vta/dids/_shared/0.6` §22 (keys held outside the VTA): each the
    // version before with `acknowledgeHolderBreak` (none on revoke: a held
    // last key is revoked offline only) and the declared held-key codes; the
    // same handlers and class.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_5 => dids_upgrade::handle_upgrade
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_5 => dids_keys_retire::handle_keys_retire
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_5 => dids_keys_revoke::handle_keys_revoke
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_VTA_DIDS_POSTURE_SET_1_1 => dids_posture::handle_posture_set
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_GET_1_0 => webvh::handle_dids_get
        [ None Metadata false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_DELETE_1_0 => webvh::handle_dids_delete
        [ Destructive None false ],
    // Destructive, not mutating — and the line below is why. A document update
    // ROTATES the DID's update key: the key that could authorize changes before
    // this entry cannot afterwards. SPEC §7.3 item 13 names exactly that —
    // "rotation of a sole controlling key" — as authority-shifting, and
    // authority-shifting is destructive.
    //
    // `dids/rotate-keys` two lines down has always been Destructive. It rotates
    // the same key. Classing an update as merely `Mutating` said that the same
    // effect was destructive when you asked for it and recoverable when you got
    // it as a side effect, which is precisely backwards: the side effect is the
    // dangerous one, because it is the one nobody asked for.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_0 => webvh::handle_dids_update
        [ Destructive None false ],
    // 1.1 extends 1.0 (`scidAlsoKnownAs`) and is the same handler and the same
    // class. Listing or
    // removing the did:scid alias is a document change, so it rotates the
    // update key exactly as 1.0's `document` does.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_1 => webvh::handle_dids_update
        [ Destructive None false ],
    // 1.4 (`mlKem1024KeyAgreement`, `pqHybridDidcomm`, and
    // `xwingKeyAgreement`, whose `true` this VTA refuses): the same
    // handler and class. Each member is a document change and
    // rotates the update key. 1.2 and 1.3 are not served: their X-Wing key is
    // derived from the DID's X25519 secret, which protects nothing against a
    // quantum adversary.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_4 => webvh::handle_dids_update
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0 => webvh::handle_dids_rotate_keys
        [ Destructive None false ],
    // `vta/dids/_shared/0.6` §22 (keys held outside the VTA): 1.5 and 1.1
    // are 1.4 and 1.0 with `acknowledgeHolderBreak` and the declared
    // `vta/webvh:heldElsewhere` / `wouldStrandTransport`; the same handlers and
    // class.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_5 => webvh::handle_dids_update
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_ROTATE_KEYS_1_1 => webvh::handle_dids_rotate_keys
        [ Destructive None false ],
    // ─── did:webs DIDs (feature-gated: webs) ─────────────────────
    // Classes are each specification's own: rotate-keys replaces the DID's sole
    // controlling key, and delete ends the AID, so both are Destructive.
    #[cfg(feature = "webs")]
    vta_sdk::trust_tasks::TASK_VTA_WEBS_DIDS_CREATE_0_1 => webs::handle_create
        [ Mutating Metadata false ],
    #[cfg(feature = "webs")]
    vta_sdk::trust_tasks::TASK_VTA_WEBS_DIDS_CREATE_0_2 => webs::handle_create_0_2
        [ Mutating Metadata false ],
    #[cfg(feature = "webs")]
    vta_sdk::trust_tasks::TASK_VTA_WEBS_DIDS_GET_0_1 => webs::handle_get
        [ None Metadata false ],
    #[cfg(feature = "webs")]
    vta_sdk::trust_tasks::TASK_VTA_WEBS_DIDS_UPDATE_0_1 => webs::handle_update
        [ Mutating Metadata false ],
    #[cfg(feature = "webs")]
    vta_sdk::trust_tasks::TASK_VTA_WEBS_DIDS_ROTATE_KEYS_0_1 => webs::handle_rotate_keys
        [ Destructive Metadata false ],
    #[cfg(feature = "webs")]
    vta_sdk::trust_tasks::TASK_VTA_WEBS_DIDS_DELETE_0_1 => webs::handle_delete
        [ Destructive None false ],
    // Mutating rather than Destructive, unlike its two neighbours above: a
    // realign renames records, and the key material behind them is untouched.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_REALIGN_KEYS_1_0 => webvh::handle_dids_realign_keys
        [ Mutating None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_REGISTER_WITH_SERVER_1_0
        => webvh::handle_dids_register_with_server
        [ Mutating None false ],
    // Agent-name bind/release/park/resume. All four publish a new signed
    // version (and so rotate the update key exactly like any update), and all
    // four change a public name binding — Destructive, like `dids/update`,
    // per the rationale above. Classifying them Destructive is what makes the
    // wallet force a cross-device type-to-confirm, which is the elevation
    // for these ops (the hosting endpoint is deliberately not step-up-gated
    // — the VTA can't hold an aal2 session).
    //
    // `remove` earns the classification most directly: it releases the name
    // for anyone to reclaim, so unlike `disable` it is not recoverable by
    // this DID alone.
    // Read-only: no side effect, metadata-class. A parked name is invisible
    // in the DID document, so `list` is the only way to see one — and `check`
    // is what lets a client report a collision before it signs a new version.
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_AGENT_NAME_LIST_1_1 => webvh::handle_agent_name_list
        [ None Metadata false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_AGENT_NAME_CHECK_1_0 => webvh::handle_agent_name_check
        [ None Metadata false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_AGENT_NAME_SET_1_0 => webvh::handle_agent_name_set
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_AGENT_NAME_REMOVE_1_0 => webvh::handle_agent_name_remove
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_AGENT_NAME_DISABLE_1_0 => webvh::handle_agent_name_disable
        [ Destructive None false ],
    #[cfg(feature = "webvh")]
    vta_sdk::trust_tasks::TASK_WEBVH_AGENT_NAME_ENABLE_1_0 => webvh::handle_agent_name_enable
        [ Destructive None false ],
    // ─── The Human Context Protocol (`hcp/*`, feature `hcp`) ─────
    // docs/05-design-notes/hcp.md; the spine's half is `hcp`. The agent sends
    // `grants/request`, `entries/query` and, under a write grant,
    // `entries/create` with no ACL entry (`hcp::is_context_client_task`);
    // Keyring sends the rest as the admin DID.
    // `grants/revoked` is sent, never served. `grants/request` mints an access
    // token, a bearer secret, so its response is never recorded.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_REQUEST_0_1 => hcp::handle_grants_request
        [ Mutating Secret false ],
    // 0.2 (C9): the response also says how a persistence election ended.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_REQUEST_0_2 => hcp::handle_grants_request_0_2
        [ Mutating Secret false ],
    // 0.3 (the suite's question 74): with no Management Client to ask, the
    // request is refused as `managementClientNotConfigured`; a hold awaiting
    // election names its `electBy`.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_REQUEST_0_3 => hcp::handle_grants_request_0_3
        [ Mutating Secret false ],
    // The suite's question 77: the Management Client asks the provider to
    // fetch a site's signed grant request after the person scanned its code;
    // the provider holds it for consent and answers its `threadId`.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_FETCH_REQUEST_0_1 => hcp::handle_grants_fetch_request
        [ Mutating Metadata false ],
    // 0.2: the same task with its DIDs bounded at 4,096 characters (trust-tasks-tf
    // #1543); 0.1 is still answered, and never with a DID it cannot carry.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_FETCH_REQUEST_0_2 => hcp::handle_grants_fetch_request
        [ Mutating Metadata false ],
    // C9: the person's election of persistence, from the Management Client.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_ELECT_0_1 => hcp::handle_grants_elect
        [ Mutating None false ],
    // C9: a new token under a held grant, from the agent client; the token
    // is a bearer secret, so the response is never recorded.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_RENEW_0_1 => hcp::handle_grants_renew
        [ Mutating Secret false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_QUERY_0_1 => hcp::handle_entries_query
        [ None Metadata false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_CREATE_0_1 => hcp::handle_entries_create
        [ Mutating Metadata false ],
    // 0.2 (HCP 324c4ee): `purpose` required, checked against a client's
    // grant and recorded for the Management Client (question 70); the answer
    // may be the completion-only result (HCP 5.6, question 71).
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_CREATE_0_2 => hcp::handle_entries_create_0_2
        [ Mutating Metadata false ],
    // Never conditioned or limited (HCP 6.2.1, 6.2.3), so not `Destructive`:
    // the class must not invite a rule a person's revocation would wait on.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_REVOKE_0_1 => hcp::handle_grants_revoke
        [ Mutating None false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_AUDIT_READ_0_1 => hcp::handle_audit_read
        [ None Metadata false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_DISCLOSURES_SUMMARY_0_1 => hcp::handle_disclosures_summary
        [ None Metadata false ],
    // 0.2 (the suite's question 76): each revoked grant's notice delivery.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_DISCLOSURES_SUMMARY_0_2 => hcp::handle_disclosures_summary_0_2
        [ None Metadata false ],
    // The person's Management Client (the suite's question 74, hcp.md §4.4):
    // read by any admin, set by an admin unrestricted in scope.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_GET_0_1 => hcp::handle_management_client_get
        [ None Metadata false ],
    // 0.2: the same task with its DIDs bounded at 4,096 characters (trust-tasks-tf
    // #1543); 0.1 is still answered, and never with a DID it cannot carry.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_GET_0_2 => hcp::handle_management_client_get
        [ None Metadata false ],
    // 0.3: 0.2 with its DIDs bounded at 8,192 characters (trust-tasks-tf #1648).
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_GET_0_3 => hcp::handle_management_client_get
        [ None Metadata false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_SET_0_1 => hcp::handle_management_client_set
        [ Mutating None false ],
    // 0.2: the same task with its DIDs bounded at 4,096 characters (trust-tasks-tf
    // #1543); 0.1 is still answered, and never with a DID it cannot carry.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_SET_0_2 => hcp::handle_management_client_set
        [ Mutating None false ],
    // 0.3: 0.2 with its DIDs bounded at 8,192 characters (trust-tasks-tf #1648).
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_SET_0_3 => hcp::handle_management_client_set
        [ Mutating None false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_DIRECTIVES_SET_0_1 => hcp::handle_directives_set
        [ Mutating Metadata false ],
    // Standing rules (HCP 6.3): governance, the Management Client's only.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_RULES_SET_0_1 => hcp::handle_rules_set
        [ Mutating Metadata false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_RULES_LIST_0_1 => hcp::handle_rules_list
        [ None Metadata false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_RULES_REMOVE_0_1 => hcp::handle_rules_remove
        [ Mutating Metadata false ],
    // A governance read (HCP 5.4.1): the person's own export, by Keyring. It
    // changes nothing but the `context.exported` row, as a query does.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_EXPORT_0_1 => hcp::handle_export
        [ None Metadata false ],
    // The Management Client loads an export (HCP 5.4.3): entries added, standing
    // rules applied, nothing held overwritten.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_IMPORT_0_1 => hcp::handle_import
        [ Mutating Metadata false ],
    // 0.2 (HCP 324c4ee): 0.1, its result able to be the completion-only one.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_IMPORT_0_2 => hcp::handle_import_0_2
        [ Mutating Metadata false ],
    // Chunked export and import (trust-tasks-tf #1486), each bound to the
    // Management Client that opened it. Initiating an export stages a copy of
    // the context and records `context.exported`, as `hcp/export` does.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_EXPORT_INITIATE_0_1 => hcp::transfer::handle_export_initiate
        [ Mutating Metadata false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_IMPORT_INITIATE_0_1 => hcp::transfer::handle_import_initiate
        [ Mutating Metadata false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_TRANSFER_PUT_CHUNK_0_1 => hcp::transfer::handle_put_chunk
        [ Mutating None false ],
    // `Secret`, as `vta/backup/get-chunk`: a chunk is part of the person's
    // whole context, so its response is never kept in the duplicate-execution
    // record (and so never outlives a hard delete there).
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_TRANSFER_GET_CHUNK_0_1 => hcp::transfer::handle_get_chunk
        [ Mutating Secret false ],
    // Runs exactly `hcp/import/0.1`'s import on the assembled upload.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_IMPORT_FINALIZE_0_1 => hcp::transfer::handle_import_finalize
        [ Mutating Metadata false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_TRANSFER_END_0_1 => hcp::transfer::handle_transfer_end
        [ Destructive None false ],
    // The person's HCP context over agent memory (trust-tasks-tf #1503):
    // set by the Management Client only; read by it or any administrator.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_CONTEXT_SOURCES_SET_0_1 => hcp::handle_context_sources_set
        [ Mutating Metadata false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_CONTEXT_SOURCES_GET_0_1 => hcp::handle_context_sources_get
        [ None Metadata false ],
    // The Management Client's governance over one entry (HCP 5.4.2, 3.8,
    // 4.2.1, 4.2.6): Keyring, DID-proven or with a management token.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_HARD_DELETE_0_1 => hcp::handle_entries_hard_delete
        [ Mutating Metadata false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_CONFIRM_0_1 => hcp::handle_entries_confirm
        [ Mutating Metadata false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_SET_CATEGORIES_0_1 => hcp::handle_entries_set_categories
        [ Mutating Metadata false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_RESTRICT_PURPOSES_0_1 => hcp::handle_entries_restrict_purposes
        [ Mutating Metadata false ],
    // Governance reads (HCP 9.4.6, 9.4.15): the person's grants, and their
    // directives, by Keyring. Neither records an event; a Context Client
    // presenting its own token is listed its own grant (question 19).
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_LIST_0_1 => hcp::handle_grants_list
        [ None Metadata false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_DIRECTIVES_LIST_0_1 => hcp::handle_directives_list
        [ None Metadata false ],
    // A governance write (HCP 6.4): the directive is forgotten after
    // `directive.removed` is recorded.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_DIRECTIVES_REMOVE_0_1 => hcp::handle_directives_remove
        [ Mutating Metadata false ],
    // H1, the context plane: all from the agent client under its token, with
    // no ACL entry (`hcp::is_context_client_task`).
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_GET_0_1 => hcp::handle_entries_get
        [ None Metadata false ],
    // 0.2: with no token, the Management Client by `entryId` (question 56).
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_GET_0_2 => hcp::handle_entries_get_0_2
        [ None Metadata false ],
    // 0.3: as 0.2, and the Management Client's read may omit `purpose`
    // (question 60).
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_GET_0_3 => hcp::handle_entries_get_0_3
        [ None Metadata false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_REVISE_0_1 => hcp::handle_entries_revise
        [ Mutating Metadata false ],
    // 0.2: with no token, the Management Client by `entryId` (question 56).
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_REVISE_0_2 => hcp::handle_entries_revise_0_2
        [ Mutating Metadata false ],
    // 0.3 (HCP 324c4ee): `purpose` required (question 70), and the
    // completion-only result (HCP 5.6, question 71).
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_REVISE_0_3 => hcp::handle_entries_revise_0_3
        [ Mutating Metadata false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_WITHDRAW_0_1 => hcp::handle_entries_withdraw
        [ Mutating Metadata false ],
    // 0.2: with no token, the Management Client by `entryId` (question 56).
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_WITHDRAW_0_2 => hcp::handle_entries_withdraw_0_2
        [ Mutating Metadata false ],
    // 0.3 (HCP 324c4ee): `purpose` required (question 70), and the
    // completion-only result (HCP 5.6).
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_ENTRIES_WITHDRAW_0_3 => hcp::handle_entries_withdraw_0_3
        [ Mutating Metadata false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_READ_OWN_0_1 => hcp::handle_grants_read_own
        [ None Metadata false ],
    // A revocation (HCP 5.2.7): never conditioned, as `grants/revoke`.
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_GRANTS_RELINQUISH_0_1 => hcp::handle_grants_relinquish
        [ Mutating None false ],
    #[cfg(feature = "hcp")]
    vta_sdk::trust_tasks::TASK_HCP_SHARES_REPORT_0_1 => hcp::handle_shares_report
        [ Mutating None false ],
}

#[cfg(test)]
mod tests {
    //! Smoke tests for the dispatcher's wire-shape contracts + the
    //! cross-crate URI parity harness. Each arm's actual handler
    //! logic is tested in its owning operations module (or by the
    //! Phase 5 integration suite once full AppState scaffolding is
    //! in place).

    use trust_tasks_rs::TrustTask;

    use super::*;

    /// **The public exception stays narrow.** A task in
    /// `vta_sdk::trust_tasks::PUBLIC_URIS` runs for a caller with no identity —
    /// anonymously over HTTPS, and **unsigned** over DIDComm and TSP, where every
    /// other document must carry a proof bound to its sender
    /// ([`bind_document_to_sender`]). That is sound only for a task whose own
    /// specification makes the request proof optional and which changes and
    /// discloses nothing: a public fact, answered in this agent's signed
    /// response. This census fails the moment a task that is not one is added to
    /// the list — which would hand an unauthenticated caller a privileged task.
    #[test]
    fn every_public_task_is_proof_optional_and_read_only() {
        assert!(
            !vta_sdk::trust_tasks::PUBLIC_URIS.is_empty(),
            "no public tasks — the census is vacuous"
        );
        for uri in vta_sdk::trust_tasks::PUBLIC_URIS {
            let policy = vti_specs::schema_index::spec_policy_for(uri)
                .unwrap_or_else(|| panic!("{uri} is public but has no published specification"));
            assert!(
                !policy.is_proof_required,
                "{uri} is public, but its specification requires a request proof: a caller \
                 with no identity cannot send it, so it does not belong in PUBLIC_URIS"
            );
            // The dispatch class is this service's own statement of what the
            // handler does — what the PDP reads — and so the one that has to be
            // harmless. Only a build that dispatches the task has a class for it.
            #[cfg(feature = "tee")]
            {
                let class = class_for(uri)
                    .unwrap_or_else(|| panic!("{uri} is public but not dispatched here"));
                assert_eq!(
                    class.side_effects,
                    crate::policy::SideEffectLevel::None,
                    "{uri} is public but changes state"
                );
                assert_ne!(
                    class.exposure.discloses,
                    crate::policy::Discloses::Secret,
                    "{uri} is public but discloses secret material"
                );
                assert!(
                    !class.exposure.acts_as_subject,
                    "{uri} is public but acts as its subject"
                );
            }
        }
    }

    /// **A success response carries this agent's proof.**
    ///
    /// SPEC §7.3 item 7: a specification declaring a single
    /// `proofRequirement: REQUIRED` binds its *response* as well as its request
    /// — "an omission can never weaken a variant" — and 265 published
    /// specifications declare exactly that. This agent attached a proof to none
    /// of them until the spine started signing, and nothing caught it because no
    /// consumer verifies one either.
    ///
    /// Tests the cryptographic path rather than the plumbing: a booted agent is
    /// not needed to answer "does this produce a verifiable proof", and the
    /// question that needs answering is that one.
    #[tokio::test]
    async fn a_success_response_is_signed() {
        let secret = test_secret();
        let body =
            br#"{"id":"urn:uuid:x","type":"https://example.org/t#response","payload":{"ok":true}}"#;

        let signed = super::attach_proof(&secret, body)
            .await
            .expect("a well-formed response signs");
        let doc: Value = serde_json::from_slice(&signed).expect("signed document parses");

        let proof = doc
            .get("proof")
            .expect("a success response with no proof is unattributable");
        assert_eq!(
            proof.get("cryptosuite").and_then(Value::as_str),
            Some("eddsa-jcs-2022")
        );
        assert!(proof.get("proofValue").and_then(Value::as_str).is_some());
        assert_eq!(
            proof.get("verificationMethod").and_then(Value::as_str),
            Some(secret.id.as_str()),
            "the proof must name the key that signed it"
        );
        // The payload is untouched — signing attests to the answer, it does not
        // change it.
        assert_eq!(doc["payload"]["ok"], Value::Bool(true));
    }

    /// A proof never covers itself. Re-signing a document that already carries
    /// one must replace it, not sign over it — otherwise the second proof
    /// attests to a document containing the first, and neither verifies against
    /// what a consumer canonicalises.
    #[tokio::test]
    async fn an_existing_proof_is_replaced_not_nested() {
        let secret = test_secret();
        let body = br#"{"id":"urn:uuid:x","type":"https://example.org/t#response","proof":{"stale":true},"payload":{}}"#;

        let signed = super::attach_proof(&secret, body).await.expect("signs");
        let doc: Value = serde_json::from_slice(&signed).expect("parses");
        assert!(
            doc["proof"].get("stale").is_none(),
            "the stale proof survived: {}",
            doc["proof"]
        );
    }

    /// A body that is not a JSON object cannot be signed, and that must degrade
    /// to an unsigned answer rather than a panic — the operation already
    /// succeeded.
    #[tokio::test]
    async fn an_unsignable_body_degrades_rather_than_panicking() {
        assert!(
            super::attach_proof(&test_secret(), b"not json")
                .await
                .is_none()
        );
        assert!(
            super::attach_proof(&test_secret(), b"[1,2,3]")
                .await
                .is_none()
        );
    }

    /// **The spine calls the signer.**
    ///
    /// The behavioural tests above cover the cryptographic path and pass
    /// perfectly well with the call deleted from `dispatch_trust_task_core` —
    /// which is precisely the shape of the bug they exist to prevent, so on its
    /// own that coverage is a comfort rather than a guard. This reads the source
    /// of the spine and asserts the call is there, in the same spirit as
    /// `vta-sdk`'s `connect_with_transport` body check.
    ///
    /// A source assertion rather than a behavioural one because the alternative
    /// needs a booted agent with a resident signing secret, and the property is
    /// one line: does every answer pass through the signer on its way out.
    /// **One inbound path, and it stays one.**
    ///
    /// Every transport this service accepts Trust Tasks on — REST, DIDComm, TSP
    /// — reaches [`dispatch_trust_task_core`], and each does only what its own
    /// binding requires on the way: REST's binding is the request path, DIDComm's
    /// is the message `type`, TSP's is the payload wrapper
    /// (`vta_sdk::tsp_binding`). None of them parses a Trust-Task document
    /// itself.
    ///
    /// That is true today. This is what keeps it true: a fourth transport is
    /// meant to be a binding module plus a thin entry, and the way that goes
    /// wrong is not dramatic — someone deserialises the document in their
    /// handler to read one field, then branches on it, and a second spine grows
    /// with its own idea of validation, replay and signing. By the time it is
    /// visible it is a rewrite.
    ///
    /// Source-level, because the property is about *where* parsing happens, and
    /// a behavioural test cannot see that: a second spine that does all the same
    /// checks passes every round-trip test there is.
    #[test]
    fn only_the_spine_parses_a_trust_task_document() {
        /// Transport modules that legitimately parse a document, with the
        /// reason. May only shrink.
        ///
        /// Empty: pre-login auth (`auth/challenge`, `auth/authenticate`,
        /// `auth/refresh`) used to earn `routes/auth.rs` an entry here — it
        /// parsed a `TrustTask<Value>` document by hand on a dedicated REST
        /// route to reach the extractor's `AuthClaims` couldn't carry. It is a
        /// Trust-Task family dispatched from `trust_tasks::auth` now (parsed
        /// once, in `trust_tasks/auth.rs` — not scanned; this sweep covers
        /// `messaging` and `routes` only), so the exception no longer applies.
        const ALLOWED: &[(&str, &str)] = &[];

        fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    rust_files(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        for area in ["messaging", "routes"] {
            rust_files(&root.join(area), &mut files);
        }
        assert!(
            !files.is_empty(),
            "the sweep found no transport sources — it has stopped checking anything"
        );

        let mut offenders: Vec<String> = Vec::new();
        let mut allowed_seen: Vec<&str> = Vec::new();
        for file in &files {
            let rel = file
                .strip_prefix(&root)
                .unwrap_or(file)
                .to_string_lossy()
                .replace('\\', "/");
            let src = std::fs::read_to_string(file).expect("read a transport source");
            // Test code is exempt: a test constructing a document to feed the
            // spine is the spine being tested, not a second one. Only test
            // modules are exempt — not everything below the first
            // `#[cfg(test)]`, which may sit on a function (#3344 review).
            for (n, line) in super::source_scan::production_lines(&src) {
                let line = line.trim_end_matches('\n');
                let parses = line.contains("TrustTask<")
                    && (line.contains("from_slice")
                        || line.contains("from_str")
                        || line.contains("from_value"));
                if !parses {
                    continue;
                }
                if ALLOWED.iter().any(|(f, _)| *f == rel) {
                    if !allowed_seen.contains(&rel.as_str()) {
                        allowed_seen.push(Box::leak(rel.clone().into_boxed_str()));
                    }
                    continue;
                }
                offenders.push(format!("{rel}:{n}  {}", line.trim()));
            }
        }

        assert!(
            offenders.is_empty(),
            "these transport modules parse a Trust-Task document themselves:\n  {}\n\n\
             A transport opens its own binding and hands the bytes to \
             `dispatch_trust_task_core`; it does not read the document. Parsing one \
             here is how a second dispatch path starts — first to read a field, then \
             to branch on it, and then with its own idea of validation, replay and \
             signing. If this is genuinely a pre-dispatch surface like \
             `routes/auth.rs`, add it to ALLOWED with the reason.",
            offenders.join("\n  ")
        );

        for (file, _) in ALLOWED {
            assert!(
                allowed_seen.contains(file),
                "`{file}` is allow-listed but no longer parses a document — remove \
                 the entry so the list shrinks"
            );
        }
    }

    #[test]
    fn the_spine_signs_every_response_it_returns() {
        let src = include_str!("mod.rs");
        let body_of = |signature: &str| {
            let start = src.find(signature).expect("the spine is still named that");
            let body = &src[start..];
            let end = body.find("\n}\n").expect("the spine has an end");
            &body[..end]
        };
        // Both doors in — bytes, and a document a sender binding already
        // verified (#2624) — go through the one function that signs.
        for door in [
            "pub(crate) async fn dispatch_trust_task_core(",
            "pub(crate) async fn dispatch_verified_core(",
        ] {
            assert!(
                body_of(door).contains("dispatch_spine("),
                "`{door}` no longer goes through `dispatch_spine`, which signs"
            );
        }
        assert!(
            body_of("async fn dispatch_spine(").contains("sign_response("),
            "the dispatch spine no longer signs its responses. 265 published \
             specifications require a proof on the response (SPEC §7.3 item 7). \
             `VtaClient` verifies one since #1341, so dropping this would break \
             every round-trip test — but it would break them by blaming the \
             reply, which is a long way from the cause."
        );
    }

    /// The wiring from state to signature: a configured agent signs, and one
    /// with no resident secret answers unsigned rather than failing.
    #[tokio::test]
    async fn the_signer_reads_the_agents_resident_key() {
        use affinidi_secrets_resolver::ThreadedSecretsResolver;
        use affinidi_tdk::secrets_resolver::SecretsResolver as _;

        let (mut state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let outcome = || TrustTaskOutcome {
            status: axum::http::StatusCode::OK,
            body: br#"{"id":"urn:uuid:x","type":"https://example.org/t#response","payload":{}}"#
                .to_vec(),
            restart: false,
        };

        // No resident secret: the answer still goes out, unsigned. Cleared
        // explicitly — this fixture ships one, which is worth knowing rather
        // than relying on.
        state.secrets_resolver = None;
        state.own_keys = Default::default();
        let unsigned = super::sign_response(&state, outcome()).await;
        let doc: Value = serde_json::from_slice(&unsigned.body).expect("parses");
        assert!(doc.get("proof").is_none());
        assert!(
            unsigned.status.is_success(),
            "an unsigned answer is still an answer"
        );

        // Configured: the same answer, signed by the named key.
        let secret = test_secret();
        let vm_id = secret.id.clone();
        let (resolver, _task) = ThreadedSecretsResolver::new(None).await;
        resolver.insert(secret).await;
        state.secrets_resolver = Some(std::sync::Arc::new(resolver));
        state.own_keys = crate::operations::own_identity::LiveOwnKeys::new(
            crate::operations::own_identity::OwnKeyIds::new(Some(vm_id.clone()), None, []),
        );

        let signed = super::sign_response(&state, outcome()).await;
        let doc: Value = serde_json::from_slice(&signed.body).expect("parses");
        assert_eq!(
            doc["proof"]["verificationMethod"].as_str(),
            Some(vm_id.as_str()),
            "signed by the wrong key, or not at all: {doc}"
        );
    }

    /// Refusals are signed too, for `authentication`: a client that refuses
    /// unsigned replies must be able to attribute a `trust-task-error`.
    #[tokio::test]
    async fn an_error_response_is_signed_for_authentication() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let refused = super::sign_response(
            &state,
            super::reject_trust_task(
                br#"{"id":"urn:uuid:y","type":"https://trusttasks.org/spec/vta/contexts/list/1.0","payload":{}}"#,
                RejectReason::PermissionDenied {
                    reason: "no".into(),
                },
            ),
        )
        .await;
        assert!(!refused.status.is_success());
        let doc: Value = serde_json::from_slice(&refused.body).expect("parses");
        assert!(
            doc["type"]
                .as_str()
                .unwrap_or_default()
                .contains("trust-task-error"),
            "{doc}"
        );
        assert_eq!(doc["proof"]["proofPurpose"], "authentication", "{doc}");
        // The success path uses the same purpose.
        let ok = super::sign_response(
            &state,
            TrustTaskOutcome {
                status: axum::http::StatusCode::OK,
                body:
                    br#"{"id":"urn:uuid:z","type":"https://example.org/t#response","payload":{}}"#
                        .to_vec(),
                restart: false,
            },
        )
        .await;
        let doc: Value = serde_json::from_slice(&ok.body).expect("parses");
        assert_eq!(doc["proof"]["proofPurpose"], "authentication", "{doc}");
    }

    /// An Ed25519 `did:key` secret, which is what the agent's own signing key is
    /// on a `did:key` deployment and shaped the same everywhere else.
    fn test_secret() -> affinidi_secrets_resolver::secrets::Secret {
        use ed25519_dalek::SigningKey;
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let mut mc = vec![0xed, 0x01];
        mc.extend_from_slice(sk.verifying_key().as_bytes());
        let did = format!(
            "did:key:{}",
            multibase::encode(multibase::Base::Base58Btc, mc)
        );
        let secrets =
            vta_sdk::did_key::secrets_from_did_key(&did, &sk.to_bytes()).expect("did:key secrets");
        secrets.signing
    }

    /// The macro-generated `class_for` returns the authoritative §7.3
    /// classification declared inline next to each handler — the value the PDP
    /// feeds into PolicyInput, independent of the published registry. An
    /// unknown URI is unclassified so callers apply the fail-safe floor.
    #[test]
    fn class_for_carries_authoritative_classification() {
        use crate::policy::{Discloses, SideEffectLevel};

        let release = class_for(vta_sdk::trust_tasks::TASK_VAULT_RELEASE_0_2)
            .expect("vault/release is classified");
        assert_eq!(release.side_effects, SideEffectLevel::Mutating);
        assert_eq!(release.exposure.discloses, Discloses::Secret);
        assert!(!release.exposure.acts_as_subject);

        let proxy = class_for(vta_sdk::trust_tasks::TASK_VAULT_PROXY_LOGIN_0_2)
            .expect("proxy-login is classified");
        assert!(
            proxy.exposure.acts_as_subject,
            "proxy-login acts as the subject"
        );

        // Who holds what this agent issued, never a credential's body.
        let list = class_for(vta_sdk::trust_tasks::TASK_VTA_CREDENTIALS_LIST_0_2)
            .expect("credentials/list is classified");
        assert_eq!(list.side_effects, SideEffectLevel::None);
        assert_eq!(list.exposure.discloses, Discloses::Metadata);

        let export = class_for(vta_sdk::trust_tasks::TASK_KEYS_EXPORT_SECRET_0_1)
            .expect("key export is classified");
        assert_eq!(
            export.exposure.discloses,
            Discloses::Secret,
            "releasing a key's private half discloses a secret"
        );
        assert_eq!(
            export.side_effects,
            SideEffectLevel::None,
            "it reads one key and changes nothing — the act is disclosure, not mutation"
        );

        assert!(
            class_for("https://trusttasks.org/spec/does-not-exist/9.9").is_none(),
            "an unknown URI is unclassified — caller applies the floor"
        );
    }

    #[test]
    fn body_parse_error_wire_shape() {
        let resp = body_parse_error_response("expected `,`");
        // Function returns; full HTTP-shape assertions live in the
        // Phase 5 integration tests once the route is reachable
        // through a real router setup.
        let _ = resp;
    }

    /// Pins the framework's current `TypeUri::from_str` constraint:
    /// the wire-format `type` field MUST use the canonical
    /// `/spec/<slug>/<major.minor>` shape. Flat URIs are rejected.
    ///
    /// If the framework parser relaxes (accepts both), the test fails
    /// on the flat-rejection assert and we know Phase 3 can simplify.
    #[test]
    fn framework_requires_canonical_uri_in_wire_type_field() {
        // Canonical form parses — with HIERARCHICAL slug
        // (`vta/auth/revoke-session`) per SPEC.md slug grammar.
        let canonical = serde_json::json!({
            "id": "urn:uuid:00000000-0000-0000-0000-000000000001",
            "type": "https://trusttasks.org/spec/auth/revoke-session/0.1",
            "issuer": "did:example:alice",
            "recipient": "did:example:vta",
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": { "session_id": "sess-1" }
        });
        let bytes = serde_json::to_vec(&canonical).unwrap();
        let parsed: Result<TrustTask<Value>, _> = serde_json::from_slice(&bytes);
        assert!(
            parsed.is_ok(),
            "canonical URI must parse: {:?}",
            parsed.err()
        );

        // Flat form is rejected.
        let flat = serde_json::json!({
            "id": "urn:uuid:00000000-0000-0000-0000-000000000001",
            "type": "https://trusttasks.org/vta/auth/revoke-session/1.0",
            "issuer": "did:example:alice",
            "recipient": "did:example:vta",
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": { "session_id": "sess-1" }
        });
        let bytes = serde_json::to_vec(&flat).unwrap();
        let parsed: Result<TrustTask<Value>, _> = serde_json::from_slice(&bytes);
        assert!(
            parsed.is_err(),
            "flat URI must NOT parse — if this changes, the framework \
             relaxed its parser and Phase 3 design can simplify"
        );
    }

    #[test]
    fn phase_2_uri_registry_present() {
        // Compile-time check: every URI we route in `dispatch_typed`
        // is declared in `vta-sdk::trust_tasks`. If a URI gets renamed
        // or removed in vta-sdk, this stops compiling.
        let _ = vta_sdk::trust_tasks::TASK_AUTH_CHALLENGE_0_1;
        let _ = vta_sdk::trust_tasks::TASK_AUTH_AUTHENTICATE_0_3;
        let _ = vta_sdk::trust_tasks::TASK_AUTH_AUTHENTICATE_0_4;
        let _ = vta_sdk::trust_tasks::TASK_AUTH_AUTHENTICATE_0_5;
        let _ = vta_sdk::trust_tasks::TASK_AUTH_REFRESH_0_2;
        let _ = vta_sdk::trust_tasks::TASK_AUTH_REVOKE_SESSION_0_2;
        let _ = vta_sdk::trust_tasks::TASK_AUTH_REVOKE_SESSION_0_3;
        let _ = vta_sdk::trust_tasks::TASK_AUTH_REVOKE_SESSION_0_4;
        let _ = vta_sdk::trust_tasks::TASK_AUTH_WHOAMI_0_1;
        let _ = vta_sdk::trust_tasks::TASK_AUTH_SESSIONS_LIST_0_1;
        let _ = vta_sdk::trust_tasks::TASK_AUTH_PASSKEY_LOGIN_START_0_2;
        let _ = vta_sdk::trust_tasks::TASK_AUTH_PASSKEY_LOGIN_FINISH_0_2;
    }

    /// Cross-crate URI parity harness (mirrors webvh-service's T9
    /// invariant). Every URI declared in `vta-sdk::trust_tasks` must
    /// either:
    ///
    /// 1. Be tracked by `dispatched_uris()` (i.e. have a
    ///    [`dispatch_table!`] entry wiring its handler into `dispatch_typed`), OR
    /// 2. Be on the `REST_ROUTED` allowlist — not reachable through the
    ///    session-gated `dispatch_typed` pipeline: passkey login (a
    ///    dedicated unauth REST route) and the pre-session auth family
    ///    (challenge/authenticate/refresh — a family-owned bypass on
    ///    `/trust-tasks` itself; see `trust_tasks::auth`), OR
    /// 3. Be on the `KNOWN_FEATURE_GATED_URIS` allowlist (feature-
    ///    flagged in vta-service and not compiled in this build).
    ///
    /// See `docs/05-design-notes/trust-task-feature-gating.md` for
    /// the full convention.
    ///
    /// Adding a new URI to `vta-sdk::trust_tasks::ALL_URIS` without
    /// doing one of these three fails this test loudly with the
    /// offending URI in the message.
    #[test]
    fn dispatcher_handles_every_vta_sdk_uri() {
        let dispatched = dispatched_uris();

        for declared in vta_sdk::trust_tasks::ALL_URIS {
            let in_dispatched = dispatched.contains(declared);
            let in_rest_routed = REST_ROUTED.contains(declared);
            let in_feature_gated = KNOWN_FEATURE_GATED_URIS.contains(declared);

            assert!(
                in_dispatched || in_rest_routed || in_feature_gated,
                "vta-sdk declares URI `{declared}` but it is not tracked in this dispatcher — \
                 either (a) add a `dispatch_table!` entry (`URI => slice::handler`), \
                 (b) add it to `REST_ROUTED` if it lives on a dedicated REST route, \
                 or (c) add it to `KNOWN_FEATURE_GATED_URIS` with a comment explaining the gating"
            );
        }
    }

    /// Every `SUPERSEDED_TASKS` row must name a URI this spine dispatches.
    ///
    /// The table exists so a task can be retired on an observed zero, and the
    /// counter only moves when the spine sees the URI. A row for something the
    /// spine never routes — a REST-routed URI, a typo, a task already deleted —
    /// reads zero forever, which is precisely the "safe to delete" signal,
    /// produced about something that is already gone. That is the route-table
    /// defect from #1042 in the other half of the mechanism, and it is why the
    /// row and the handler have to be pinned to each other rather than each
    /// maintained by hand.
    ///
    /// Fixing a failure: if the task was retired, drop its row (the whole
    /// point of the row has been served). If the URI is a typo, correct it. If
    /// the operation is served by a dedicated REST route rather than the
    /// dispatcher, it belongs in `deprecation::SUPERSEDED` — the route table —
    /// not here.
    /// The schema index must answer for the versions this VTA serves.
    ///
    /// `validate_payload` and `spec_policy_for` both read
    /// `vti_specs::schema_index`, and both fail *open* when a spec is unknown:
    /// `validate_payload` dispatches unvalidated unless
    /// `require_payload_schema` is set, and `spec_policy_for` returning `None`
    /// skips SPEC §7.2 entirely. The index knows exactly the versions the
    /// `vti-specs-*` locks pin, so an empty or wrongly built index would turn
    /// both off with one `debug!` line between it and nobody noticing. (It once
    /// arrived by luck, from a transitive dependency's default features; it is
    /// generated from committed locks now.) `trust_tasks::spec_pin_census` holds
    /// every served URI; this holds the mechanism.
    #[test]
    fn the_spec_index_is_populated() {
        for uri in [
            "https://trusttasks.org/spec/acl/grant/0.3",
            "https://trusttasks.org/spec/auth/authenticate/0.3",
            "https://trusttasks.org/spec/vault/list/0.4",
        ] {
            assert!(
                vti_specs::schema_index::schema_for(uri).is_some(),
                "no schema for `{uri}` — the `vti-specs` index does not answer for it, \
                 so payload validation and SPEC §7.2 enforcement are both off"
            );
            assert!(
                vti_specs::schema_index::spec_policy_for(uri).is_some(),
                "no spec policy for `{uri}` — §7.2's recipient/proof/issuedAt checks \
                 cannot fire for it"
            );
        }
    }

    #[test]
    fn superseded_tasks_are_dispatched() {
        let dispatched = dispatched_uris();

        for task in crate::deprecation::superseded_tasks_table() {
            let served = dispatched.contains(&task.uri)
                // Feature-gated arms drop out of `dispatched_uris()` when their
                // cfg is off; the allowlist is where the parity harness tracks
                // them, so it is the right second source here too.
                || KNOWN_FEATURE_GATED_URIS.contains(&task.uri);
            assert!(
                served,
                "`{}` is marked superseded but nothing dispatches it, so its counter \
                 reads zero forever and would report the task as safe to retire when \
                 it has already been retired. Drop the row if the task is gone; fix \
                 the URI if it is a typo; move it to `deprecation::SUPERSEDED` if the \
                 operation is served by a REST route rather than this dispatcher.",
                task.uri
            );
        }
    }

    /// A successor must be something the client can actually send instead.
    ///
    /// A row pointing at a URI this VTA does not serve tells a client to
    /// migrate onto a 404 — worse than saying nothing, because the client acts
    /// on it. `REST_ROUTED` counts: the operation is reachable, just not
    /// through this dispatcher.
    #[test]
    fn superseded_task_successors_are_served() {
        let dispatched = dispatched_uris();

        for task in crate::deprecation::superseded_tasks_table() {
            let served = dispatched.contains(&task.successor)
                || KNOWN_FEATURE_GATED_URIS.contains(&task.successor)
                || REST_ROUTED.contains(&task.successor);
            assert!(
                served,
                "`{}` is advertised as the successor to `{}`, but this VTA does not \
                 serve it — the notice would send a migrating client onto an \
                 unsupported type",
                task.successor, task.uri
            );
        }
    }

    /// Reverse parity harness (#854) — the opposite direction of
    /// [`dispatcher_handles_every_vta_sdk_uri`]. Every URI this service
    /// *serves* — dispatched, REST-routed or feature-gated — must resolve to a published spec in the
    /// Trust-Tasks registry, as vendored by the generated
    /// `vti_specs::schema_index` this build validates payloads against.
    ///
    /// A URI with no published spec is a live wire contract with no schema,
    /// no registry page, no generated bindings, and no discovery entry. The
    /// known ones are acknowledged per-URI in [`UNSPECCED_DISPATCHED_URIS`]
    /// with their disposition recorded in
    /// `docs/05-design-notes/registry-drift-triage.md`; anything else fails
    /// here, so NEW drift cannot land silently.
    ///
    /// The allowlist is also checked for staleness in both directions: an
    /// entry whose spec has since been published upstream must be removed
    /// (the debt shrinks monotonically), and an entry no longer served is
    /// dead and must be removed too.
    #[test]
    fn every_served_uri_has_a_published_spec_or_is_tracked_debt() {
        let mut served: std::collections::BTreeSet<&str> = dispatched_uris().into_iter().collect();
        served.extend(REST_ROUTED);
        served.extend(KNOWN_FEATURE_GATED_URIS);

        let unspecced: Vec<&&str> = served
            .iter()
            .filter(|uri| {
                vti_specs::schema_index::schema_for(uri).is_none()
                    && !UNSPECCED_DISPATCHED_URIS.contains(uri)
            })
            .collect();
        assert!(
            unspecced.is_empty(),
            "this service serves URIs the published registry (trust-tasks-rs) \
             has no spec for, and they are not acknowledged in \
             UNSPECCED_DISPATCHED_URIS:\n  {}\n\n\
             Author the spec upstream in trustoverip/dtgwg-trust-tasks-tf and \
             bump trust-tasks-rs — growing the allowlist is the wrong fix \
             (see issue #854 and docs/05-design-notes/registry-drift-triage.md).",
            unspecced
                .iter()
                .map(|u| u.to_string())
                .collect::<Vec<_>>()
                .join("\n  ")
        );

        for uri in UNSPECCED_DISPATCHED_URIS {
            assert!(
                vti_specs::schema_index::schema_for(uri).is_none(),
                "`{uri}` is now published in the registry — remove it from \
                 UNSPECCED_DISPATCHED_URIS so the debt shrinks monotonically"
            );
            assert!(
                served.contains(uri),
                "`{uri}` is in UNSPECCED_DISPATCHED_URIS but this service no \
                 longer serves it — remove the stale entry"
            );
        }
    }

    /// Passkey-VMs: the canonical URIs are dispatched — `enroll-submit` at 0.2
    /// (`clientDataJSON`), `enroll-challenge` at 0.2 (the attestation
    /// conveyance) and the 0.1 it supersedes, the rest at 0.1. The pre-spec `…/1.0` aliases were
    /// removed (the browser plugin migrated), so a 1.0 document now falls
    /// through to `UnsupportedType`.
    #[test]
    fn passkey_vms_current_versions_dispatched() {
        let dispatched = dispatched_uris();
        let tracked = |u: &&str| dispatched.contains(u) || KNOWN_FEATURE_GATED_URIS.contains(u);
        for (uri, version) in [
            (
                vta_sdk::trust_tasks::TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_2,
                "/0.2",
            ),
            (
                vta_sdk::trust_tasks::TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_1,
                "/0.1",
            ),
            (
                vta_sdk::trust_tasks::TASK_PASSKEY_VMS_ENROLL_SUBMIT_0_2,
                "/0.2",
            ),
            (vta_sdk::trust_tasks::TASK_PASSKEY_VMS_LIST_0_1, "/0.1"),
            (vta_sdk::trust_tasks::TASK_PASSKEY_VMS_REVOKE_0_1, "/0.1"),
        ] {
            assert!(tracked(&uri), "canonical URI not dispatched: {uri}");
            assert!(uri.ends_with(version), "version-label mismatch for {uri}");
        }
    }

    /// The provisioning clients dispatch the version this service serves.
    ///
    /// This is the test that was missing when #1147 cut provision-integration
    /// over to 0.3. That change moved the server and the REST runner and left
    /// the TSP runner on 0.2 and the DIDComm runners on 0.1 — versions it had
    /// just *removed*, because 0.2 requires a bare-hex `digest` and forbids the
    /// `digestMultibase` 0.3 requires. Nothing failed in CI: each half was
    /// self-consistent, and the census tests below check that everything this
    /// service serves is specced, never that a client asks for it. Provisioning
    /// over TSP and DIDComm was dead from the release until an operator hit
    /// `unsupportedType` against a VTA that was otherwise healthy.
    ///
    /// `ProvisionSpecVersion::CURRENT` is now the single thing every client
    /// dispatch site reads, so this one assertion covers all of them: move the
    /// server to 0.4 without moving `CURRENT`, or the reverse, and this fails.
    #[test]
    fn provision_clients_dispatch_the_version_this_service_serves() {
        use vta_sdk::protocols::provision_integration_management::ProvisionSpecVersion;

        let uri = ProvisionSpecVersion::CURRENT.request_uri();
        let dispatched = dispatched_uris();
        assert!(
            dispatched.contains(&uri) || KNOWN_FEATURE_GATED_URIS.contains(&uri),
            "vta-sdk's provisioning clients dispatch `{uri}` \
             (`ProvisionSpecVersion::CURRENT`), but this service does not serve \
             it. A provision-integration version cut-over has to move both \
             halves: the `dispatch_table!` entry and `CURRENT`."
        );
    }

    /// Defensive guard against double-tracking. A URI should appear in
    /// exactly one of (`dispatched_uris()`, `REST_ROUTED`,
    /// `KNOWN_FEATURE_GATED_URIS`) — except that `KNOWN_FEATURE_GATED_URIS`
    /// redundantly mirrors a feature-gated `dispatch_table!` entry's URIs when
    /// the feature is on. That redundancy is allowed (the harness tolerates
    /// it); other overlaps would indicate confusion about which transport a URI
    /// uses.
    ///
    /// Specifically: a URI MUST NOT be in BOTH `dispatched_uris()`
    /// AND `REST_ROUTED`. That'd mean two handlers compete for it.
    #[test]
    fn no_uri_is_both_dispatched_and_rest_routed() {
        let dispatched = dispatched_uris();
        for uri in REST_ROUTED {
            assert!(
                !dispatched.contains(uri),
                "URI `{uri}` is in REST_ROUTED but also in a `dispatch_table!` entry — \
                 a URI must live on exactly one transport"
            );
        }
    }
}

#[cfg(all(test, feature = "webvh"))]
mod payload_validation_tests {
    //! Payload schema validation at the gate.
    //!
    //! The defect that put this here: a caller sent `expectedVersionId` — the
    //! optimistic-concurrency precondition — and the handler's type expected
    //! `expected_version_id`. Serde matched no field, nothing rejected the unknown
    //! member, and the precondition never applied. DID updates published with no
    //! lost-update protection, while the caller's own source read as though the
    //! danger were handled.
    //!
    //! The member was not *wrong*. It was **unrecognised**, and nothing was
    //! watching for that.

    use serde_json::{Value, json};
    use trust_tasks_rs::TrustTask;

    const WEBVH_UPDATE: &str = "https://trusttasks.org/spec/vta/webvh/dids/update/1.0";

    fn doc(payload: Value) -> TrustTask<Value> {
        serde_json::from_value(json!({
            "id": "urn:uuid:00000000-0000-0000-0000-000000000042",
            "type": WEBVH_UPDATE,
            "issuer": crate::test_support::test_admin_did().0,
            "recipient": "did:example:vta",
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": payload,
        }))
        .expect("valid trust task")
    }

    /// The bug, pinned. A safety precondition in the wrong case is now REFUSED,
    /// where before it was silently dropped.
    #[tokio::test]
    async fn a_precondition_in_the_wrong_case_is_refused_not_ignored() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let d = doc(json!({
            "did": "did:webvh:QmScid:example.com:acme",
            "expected_version_id": "3-QmPrior"
        }));

        let reject = super::validate_payload(&state, WEBVH_UPDATE, &d)
            .await
            .expect("an unrecognised member must be refused");

        let body: Value = serde_json::from_slice(&reject.body).unwrap();
        let msg = body.to_string();
        assert!(
            msg.contains("does not conform"),
            "expected a schema-conformance refusal, got: {msg}"
        );
    }

    /// The correct casing passes — the fix must refuse the typo without breaking
    /// the thing it was a typo of.
    #[tokio::test]
    async fn the_correct_casing_passes() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let d = doc(json!({
            "did": "did:webvh:QmScid:example.com:acme",
            "document": { "id": "did:webvh:QmScid:example.com:acme" },
            "expectedVersionId": "3-QmPrior"
        }));
        assert!(
            super::validate_payload(&state, WEBVH_UPDATE, &d)
                .await
                .is_none()
        );
    }

    /// The relay stamps the browser-attested origin into `payload.ext`. A closed
    /// payload that refused the framework's own extension slot would break it.
    #[tokio::test]
    async fn the_ext_slot_the_relay_stamps_an_origin_into_is_permitted() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let d = doc(json!({
            "did": "did:webvh:QmScid:example.com:acme",
            "ext": { "openvtc.origin": "https://control.example.com" }
        }));
        assert!(
            super::validate_payload(&state, WEBVH_UPDATE, &d)
                .await
                .is_none(),
            "closed payloads must still admit `ext`, or the relay cannot stamp an origin"
        );
    }

    /// `scidAlsoKnownAs` is a 1.1 member: the 1.0 schema refuses it, so a 1.0
    /// request can never reach the handler asking for the alias, and 1.1
    /// accepts it (VTI-KEY-164, `vta/webvh/dids/update/1.1`).
    #[tokio::test]
    async fn the_scid_alias_is_a_1_1_member_only() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let payload = json!({
            "did": "did:webvh:QmScid:example.com:acme",
            "scidAlsoKnownAs": true
        });
        assert!(
            super::validate_payload(&state, WEBVH_UPDATE, &doc(payload.clone()))
                .await
                .is_some(),
            "1.0 is closed and has no scidAlsoKnownAs"
        );
        let mut d = doc(payload);
        d.type_uri = vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_1
            .parse()
            .expect("1.1 uri");
        let reject =
            super::validate_payload(&state, vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_1, &d)
                .await;
        assert!(
            reject.is_none(),
            "1.1 accepts scidAlsoKnownAs, got: {:?}",
            reject.map(|r| String::from_utf8_lossy(&r.body).into_owned())
        );
    }

    /// The payload the CLI actually sends for a partial edit must validate.
    ///
    /// Built by **serialising the real wire type**, not by hand-writing the
    /// JSON. A literal here would only ever encode what the author believed
    /// the type emits, and the defect this pins was precisely a gap between
    /// those two: `UpdateDidWebvhBody` serialised every unset `Option` as an
    /// explicit `null`, and the schema types each member by what it holds —
    /// object, string, integer, array — with none of them nullable. So
    /// `pnm did-mgmt dids edit --label resync` was refused with one complaint
    /// per unset field, and no combination of flags helped: each one removed a
    /// single null and left the others.
    ///
    /// Every sibling body in `did_management` already skipped its `None`s.
    /// This one did not, which made the whole documented CLI edit path
    /// unusable over the trust-task transport.
    #[tokio::test]
    async fn a_partial_edit_from_the_cli_validates() {
        use vta_sdk::protocols::did_management::update::UpdateDidWebvhBody;

        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;

        // `--label resync --no-confirm`, exactly as the CLI builds it.
        let body = UpdateDidWebvhBody {
            label: Some("resync".into()),
            ..Default::default()
        };
        let mut payload = serde_json::to_value(&body).expect("serialises");
        // `UpdateDidWithDid` flattens the body alongside `did`.
        payload
            .as_object_mut()
            .expect("object")
            .insert("did".into(), json!("did:webvh:QmScid:example.com:acme"));

        assert!(
            !payload.to_string().contains("null"),
            "the CLI's own payload must carry no nulls: {payload}"
        );

        let reject = super::validate_payload(&state, WEBVH_UPDATE, &doc(payload.clone())).await;
        assert!(
            reject.is_none(),
            "a label-only edit must validate, got: {:?}",
            reject.map(|r| String::from_utf8_lossy(&r.body).into_owned())
        );
    }

    /// The same payload with the nulls put back is refused — so the test above
    /// pins the serialisation rather than passing incidentally.
    #[tokio::test]
    async fn the_null_form_that_broke_the_cli_is_still_refused() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let d = doc(json!({
            "did": "did:webvh:QmScid:example.com:acme",
            "document": Value::Null,
            "preRotationCount": Value::Null,
            "witnesses": Value::Null,
            "watchers": Value::Null,
            "ttl": Value::Null,
            "label": "resync",
            "expectedVersionId": Value::Null,
        }));
        assert!(
            super::validate_payload(&state, WEBVH_UPDATE, &d)
                .await
                .is_some(),
            "an explicit null is not a valid member value — if this passes, the \
             schema stopped typing its members and the fix above proves nothing"
        );
    }

    #[tokio::test]
    async fn an_invented_member_is_refused() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let d = doc(json!({ "did": "did:webvh:x", "skipApproval": true }));
        assert!(
            super::validate_payload(&state, WEBVH_UPDATE, &d)
                .await
                .is_some()
        );
    }

    /// A task with no published spec dispatches unvalidated by default — many do —
    /// but an operator can choose to fail closed.
    #[tokio::test]
    async fn an_unspecced_task_proceeds_by_default_and_can_be_refused() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        // No published spec — one of the remaining few, and the set keeps
        // shrinking. This fixture named `vta/webvh/dids/create/1.0` until
        // trust-tasks #240 specified it and trust-tasks-rs 0.11 made the schema
        // resolvable, at which point the task validated and the fail-closed
        // half of this test stopped proving anything. That is the growth the
        // comment here has always pointed at, arriving.
        //
        // So the fixture is now *derived* rather than named: whatever is still
        // unspecced at run time. Naming one is what rotted twice, and the fix
        // both times was to name a different one — which only sets the next
        // failure. Deriving it means the test follows the debt down instead of
        // breaking each time a spec lands, and the assertion never weakens.
        let Some(unspecced) = super::UNSPECCED_DISPATCHED_URIS
            .iter()
            .copied()
            .find(|u| vti_specs::schema_index::schema_for(u).is_none())
        else {
            // Every dispatched task is specced. That is the goal, and when it
            // arrives this test has nothing left to say — delete it, and the
            // `require_payload_schema` escape hatch it exercises with it.
            return;
        };
        // Payload shape is irrelevant: the task is unvalidatable by definition,
        // which is the property under test.
        let d = doc(json!({}));

        assert!(
            super::validate_payload(&state, unspecced, &d)
                .await
                .is_none(),
            "by default an unvalidatable task still dispatches — refusing it would \
             break the many tasks that have no spec yet"
        );

        state.config.write().await.policy.require_payload_schema = true;
        assert!(
            super::validate_payload(&state, unspecced, &d)
                .await
                .is_some(),
            "an operator who would rather fail closed can"
        );
    }
}

#[cfg(test)]
mod superseded_task_dispatch_tests {
    //! The Trust-Task deprecation signal, end to end through the spine.
    //!
    //! `deprecation.rs` covers the table and the annotation in isolation. What
    //! those cannot show is that the spine *reaches* them — and a signal that
    //! is silently not attached reads exactly like "nobody sends this any
    //! more", which is the reading the whole mechanism exists to trust. That is
    //! why the REST half has `superseded_route_advertises_its_trust_task_successor`
    //! against a live router rather than a unit test of `superseded()`.

    use serde_json::{Value, json};

    use crate::deprecation::DEPRECATION_MEMBER;
    use crate::test_support::{build_signing_test_app_state, super_admin_claims};
    use crate::trust_tasks::transport::TransportConfidentiality;

    /// Dispatch `type_uri` with `payload` and return the response document.
    async fn dispatch(type_uri: &str, payload: Value) -> Value {
        let (state, _dir) = build_signing_test_app_state().await;
        let vta_did = state
            .config
            .read()
            .await
            .vta_did
            .clone()
            .expect("the signing test state configures a vta_did");
        let body = serde_json::to_vec(&json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": type_uri,
            "issuer": crate::test_support::test_admin_did().0,
            "recipient": vta_did,
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": payload,
        }))
        .unwrap();

        let outcome = super::dispatch_trust_task_core(
            &state,
            &super_admin_claims(),
            &body,
            TransportConfidentiality::HopByHop,
        )
        .await;
        serde_json::from_slice(&outcome.body).expect("a response document")
    }

    #[tokio::test]
    // Against the test-only stand-in table (`deprecation::TEST_SUPERSEDED_TASKS`).
    async fn a_superseded_task_names_its_successor_in_the_response() {
        let uri = vta_sdk::trust_tasks::TASK_DID_TEMPLATES_LIST_3_1;
        let doc = dispatch(uri, json!({})).await;

        // Non-vacuity: a rejection document would also carry the notice (that
        // is deliberate — see the spine), but then this test would be
        // asserting nothing about the case that matters, which is a task that
        // still works and is on its way out.
        assert_eq!(
            doc["type"],
            format!("{uri}#response"),
            "expected a success response to annotate, got: {doc}"
        );

        let notice = &doc[DEPRECATION_MEMBER];
        assert_eq!(
            notice["supersededBy"],
            vta_sdk::trust_tasks::TASK_DID_TEMPLATES_GET_3_1,
            "the response must name what to send instead, so a client can act \
             rather than guess; got document: {doc}"
        );
        assert!(
            notice["reason"].as_str().is_some_and(|r| !r.is_empty()),
            "the notice must say why, got: {notice}"
        );
    }

    #[tokio::test]
    // Against the test-only stand-in table (`deprecation::TEST_SUPERSEDED_TASKS`).
    async fn a_rejected_superseded_task_still_names_its_successor() {
        // A client whose request was refused is the client most in need of the
        // successor: it is about to retry, and it can retry onto the right URI.
        // `vta/did-templates/create/3.1` requires members an empty payload
        // does not carry, so this is a schema rejection, not a handler failure.
        let uri = vta_sdk::trust_tasks::TASK_DID_TEMPLATES_CREATE_3_1;
        let doc = dispatch(uri, json!({})).await;

        assert_eq!(
            doc["payload"]["code"], "malformedRequest",
            "expected a rejection to annotate, got: {doc}"
        );
        assert_eq!(
            doc[DEPRECATION_MEMBER]["supersededBy"],
            vta_sdk::trust_tasks::TASK_DID_TEMPLATES_UPDATE_3_1,
            "a rejection must carry the successor too: {doc}"
        );
    }

    #[tokio::test]
    async fn a_current_task_carries_no_notice() {
        // The counterpart the route table learned to need: a signal attached to
        // everything is a signal about nothing. `auth/whoami/0.1` is current.
        let doc = dispatch(vta_sdk::trust_tasks::TASK_AUTH_WHOAMI_0_1, json!({})).await;
        assert!(
            doc.get(DEPRECATION_MEMBER).is_none(),
            "a task that is not superseded must not be advertised as one: {doc}"
        );
    }

    #[tokio::test]
    async fn the_payload_is_untouched_by_the_notice() {
        // The notice rides the document top level precisely so the payload
        // stays exactly what the spec says it is — every published payload
        // schema is `additionalProperties: false` and the generated `Response`
        // types are `deny_unknown_fields`. Assert it on a real dispatch, not
        // just on the annotation helper.
        let uri = vta_sdk::trust_tasks::TASK_DID_TEMPLATES_LIST_3_1;
        let doc = dispatch(uri, json!({})).await;

        let payload = doc.get("payload").expect("a response carries a payload");
        assert!(
            payload.get(DEPRECATION_MEMBER).is_none() && payload.get("ext").is_none(),
            "the notice must not reach the payload: {payload}"
        );
    }
}

/// Framework 0.5.0 Consumer Requirements item 13 — the freshness bounds.
#[cfg(test)]
mod freshness_bounds {
    use super::*;
    use crate::clock;
    use serde_json::json;
    use std::time::Duration;

    fn doc(issued_at: Option<&str>, expires_at: Option<&str>) -> TrustTask<Value> {
        let mut v = json!({
            "id": "urn:uuid:11111111-1111-1111-1111-111111111111",
            "type": vta_sdk::trust_tasks::TASK_AUTH_WHOAMI_0_1,
            "issuer": crate::test_support::test_admin_did().0,
            "payload": {},
        });
        // Previously always seeded a fresh default `issuedAt` here regardless
        // of this arg, so `doc(None, None)` never actually built a document
        // without one — see
        // `a_document_with_no_timestamps_is_malformed_not_expired`.
        if let Some(i) = issued_at {
            v["issuedAt"] = json!(i);
        }
        if let Some(e) = expires_at {
            v["expiresAt"] = json!(e);
        }
        serde_json::from_value(v).expect("a document")
    }

    #[test]
    fn a_document_inside_the_skew_window_is_accepted() {
        let now = clock::now();
        let soon = clock::rfc3339_offset(now + Duration::from_secs(30));
        assert!(
            doc(Some(&soon), None)
                .validate_freshness(now, &freshness_policy())
                .is_ok(),
            "a modestly fast producer clock is the ordinary case, not a defect"
        );
    }

    #[test]
    fn a_future_dated_document_is_malformed_not_expired() {
        let now = clock::now();
        let far = clock::rfc3339_offset(now + Duration::from_secs(600));
        let err = doc(Some(&far), None)
            .validate_freshness(now, &freshness_policy())
            .expect_err("beyond the skew tolerance must be refused");
        assert!(
            matches!(err, RejectReason::MalformedRequest { .. }),
            "it must be malformed, never expired: `expired` names a document \
             that was once acceptable and tells the producer to wait, when \
             what it must do is reissue. Got {err:?}"
        );
    }

    #[test]
    fn an_expiry_at_or_before_issuance_is_malformed() {
        let now = clock::now();
        let issued = clock::rfc3339_offset(now);
        for expiry in [now, now - Duration::from_secs(1)] {
            let err = doc(Some(&issued), Some(&clock::rfc3339_offset(expiry)))
                .validate_freshness(now, &freshness_policy())
                .expect_err("a validity interval containing no instant is malformed");
            assert!(
                matches!(err, RejectReason::MalformedRequest { .. }),
                "got {err:?}"
            );
        }
    }

    /// A document carrying **no timestamp at all** is refused as
    /// `malformedRequest`, not `expired`. `doc(None, None)` previously always
    /// seeded a fresh default `issuedAt` regardless of the `None` argument, so
    /// this case went unexercised for as long as the helper existed.
    ///
    /// The code is what matters. `expired` names a document that was once
    /// acceptable and tells the producer to wait; this one was never
    /// acceptable, so waiting and reissuing the same shape loops forever.
    /// Under a bare `with_max_age` the answer here *is* `expired`
    /// (`Stale { Unboundable }`), and it arrives ~250 lines before
    /// `spec_policy_for(..).enforce(..)` could name the missing member — so
    /// the spec's own `issuedAt` rule was unreachable for every spec that
    /// declares it. Same principle as
    /// `a_future_dated_document_is_malformed_not_expired` above.
    #[test]
    fn a_document_with_no_timestamps_is_malformed_not_expired() {
        let err = doc(None, None)
            .validate_freshness(affinidi_time::now(), &freshness_policy())
            .expect_err("an unbounded document cannot sit in a bounded window");
        assert!(
            matches!(
                &err,
                RejectReason::MalformedRequest { reason }
                    if reason == trust_tasks_rs::freshness::ISSUED_AT_REQUIRED
            ),
            "it must be malformed and must name the missing member, never \
             `expired`: a producer told to wait reissues the same unboundable \
             document and loops. Got {err:?}"
        );
    }

    /// An `expiresAt` alone bounds the *record*, which is why the library's
    /// default policy accepts it — but it does not bound this consumer's
    /// **acceptance window**, which is then whatever instant the producer
    /// chose. §7.2 makes the two one bound, so accepting it would let a
    /// producer decide unilaterally how long this VTA must remember its `id`.
    /// The difference between the two policies is the whole point of the test.
    #[test]
    fn an_expiry_alone_bounds_the_record_but_not_this_consumers_window() {
        let expires = clock::rfc3339_secs(clock::now() + Duration::from_mins(5));

        assert!(
            doc(None, Some(&expires))
                .validate_freshness(
                    affinidi_time::now(),
                    &trust_tasks_rs::FreshnessPolicy::default()
                )
                .is_ok(),
            "an `expiresAt` is enough to bound the record, so the library's \
             permissive default takes it"
        );

        let err = doc(None, Some(&expires))
            .validate_freshness(affinidi_time::now(), &freshness_policy())
            .expect_err("this service runs a replay guard, so it needs the window too");
        assert!(
            matches!(err, RejectReason::MalformedRequest { .. }),
            "got {err:?}"
        );
    }

    /// The two properties every assertion above rests on, pinned against the
    /// service's own policy rather than a library default it never uses.
    /// Without this, deleting either from [`freshness_policy`] leaves the
    /// module still passing.
    #[test]
    fn the_services_policy_bounds_both_the_window_and_the_member() {
        let policy = freshness_policy();
        assert_eq!(
            policy.max_age,
            Some(Duration::from_mins(10)),
            "the acceptance window is also the replay record's retention \
             (SPEC §7.2); dropping it makes the guard's horizon load-dependent"
        );
        assert!(
            policy.require_issued_at,
            "without it a timestamp-less document is answered `expired`, and \
             the spec's own `issuedAt` rule further down the spine never runs"
        );
    }
}

/// SPEC §7.2 (*Bounding the record*) — the retention derived from the window.
#[cfg(test)]
mod record_retention {
    use super::*;
    use crate::clock;
    use serde_json::json;
    use std::time::{Duration, SystemTime};

    /// The document's timestamps round-trip at second precision, so the
    /// instant compared against them has to sit on a second boundary too —
    /// otherwise every assertion here fails by a few hundred microseconds.
    fn now() -> SystemTime {
        vta_sdk::tt_time::truncate_to_seconds(clock::now())
    }

    fn doc(issued_at: SystemTime, expires_at: Option<&str>) -> TrustTask<Value> {
        let mut v = json!({
            "id": "urn:uuid:22222222-2222-2222-2222-222222222222",
            "type": vta_sdk::trust_tasks::TASK_AUTH_WHOAMI_0_1,
            "issuedAt": clock::rfc3339_secs(issued_at),
            "issuer": crate::test_support::test_admin_did().0,
            "payload": {},
        });
        if let Some(e) = expires_at {
            v["expiresAt"] = json!(e);
        }
        serde_json::from_value(v).expect("a document")
    }

    /// The retention the accepted-id record applies when a caller bounds
    /// nothing must not be shorter than the window this VTA accepts a document
    /// in — a record dropped while its document is still executable is a replay
    /// that executes twice.
    #[test]
    fn the_records_fallback_retention_covers_the_acceptance_window() {
        let policy = freshness_policy();
        let window = policy.max_age.expect("the window is set") + policy.skew;
        assert!(
            std::time::Duration::from_secs(vti_trust_task_server::FALLBACK_RETENTION_SECS)
                >= window,
            "FALLBACK_RETENTION_SECS must cover freshness_policy()'s window"
        );
    }

    /// **VTI-OPS-028 / VTI-OPS-029.** A far-future `expiresAt` is clamped to
    /// the horizon: the document is acceptable for thirty days, so the record
    /// is kept that long (plus the skew), and no longer.
    #[test]
    fn vti_ops_029_a_far_future_expiry_is_retained_to_the_horizon() {
        let now = now();
        let far = clock::rfc3339_secs(now + clock::days(3650));
        let d = doc(now, Some(&far));
        assert_eq!(
            retain_until(&d, now).expect("a bounded policy always yields one"),
            now + vti_common::trust_task::acceptance::EXPIRY_HORIZON + trust_tasks_rs::DEFAULT_SKEW,
        );
    }

    /// **VTI-OPS-029.** A stated expiry inside the horizon is the acceptance
    /// end, whatever the maximum age: a document that stands for a day is
    /// remembered for the day, plus the skew. A record kept for the ten-minute
    /// window would let a replay an hour later execute twice.
    #[test]
    fn vti_ops_029_a_stated_expiry_is_retained_past_the_maximum_age() {
        let now = now();
        let day = now + clock::days(1);
        let d = doc(now, Some(&clock::rfc3339_secs(day)));
        assert!(
            d.validate_freshness(now + Duration::from_hours(1), &freshness_policy())
                .is_ok(),
            "precondition: an hour on, the document is still acceptable"
        );
        assert_eq!(
            retain_until(&d, now).expect("a bounded policy always yields one"),
            day + trust_tasks_rs::DEFAULT_SKEW,
        );
    }

    /// A stated expiry shorter than the maximum age is the acceptance end too:
    /// the document is refused after it, so the record may go then (plus the
    /// skew), not at the end of the ten-minute window.
    #[test]
    fn a_near_expiry_ends_the_record() {
        let now = now();
        let soon = now + Duration::from_mins(2);
        let d = doc(now, Some(&clock::rfc3339_secs(soon)));
        assert_eq!(
            retain_until(&d, now).expect("a bounded policy always yields one"),
            soon + trust_tasks_rs::DEFAULT_SKEW,
        );
    }

    /// With no `expiresAt` the retention is the window itself: since
    /// trust-tasks-rs 0.33.2 `record_expiry` already includes the skew
    /// allowance the document is accepted inside.
    #[test]
    fn without_an_expiry_the_window_is_the_retention() {
        let now = now();
        assert_eq!(
            retain_until(&doc(now, None), now).expect("a bounded policy always yields one"),
            now + Duration::from_mins(10) + trust_tasks_rs::DEFAULT_SKEW,
            "`issuedAt + max_age + skew`, the bound acceptance runs to"
        );
    }
}

/// SPEC §7.2 item 11 — the duplicate-execution record, as the dispatch spine
/// applies it.
#[cfg(test)]
mod replay_guard {
    use super::*;
    use serde_json::json;

    /// Dispatch a document verbatim, twice, and return both outcomes.
    async fn twice(payload: Value, type_uri: &str) -> (TrustTaskOutcome, TrustTaskOutcome) {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        let body = serde_json::to_vec(&json!({
            "id": "urn:uuid:5eaf00d0-0000-4000-8000-00000000dead",
            "type": type_uri,
            "issuer": crate::test_support::test_admin_did().0,
            "recipient": vta_did,
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": payload,
        }))
        .expect("envelope");

        let claims = crate::test_support::super_admin_claims();
        let first = super::dispatch_trust_task_core(
            &state,
            &claims,
            &body,
            transport::TransportConfidentiality::HopByHop,
        )
        .await;
        // The *same document*, delivered again. A mediator redelivery looks
        // exactly like this: identical framework document, fresh transport
        // envelope. Nothing about the transport is passed to the guard, which
        // is the point — SPEC §7.2 forbids substituting a transport identifier
        // for the document `id`, and keying on one would let a redelivery
        // straight through and execute twice.
        let second = super::dispatch_trust_task_core(
            &state,
            &claims,
            &body,
            transport::TransportConfidentiality::HopByHop,
        )
        .await;
        (first, second)
    }

    #[tokio::test]
    async fn a_redelivered_document_is_absorbed_not_executed_again() {
        // `contexts/list`: a read that needs no session row, so the test is
        // about the guard rather than about fixture setup.
        let (first, second) = twice(json!({}), vta_sdk::trust_tasks::TASK_CONTEXTS_LIST_1_0).await;
        assert!(
            first.status.is_success(),
            "the first delivery must run: {}",
            String::from_utf8_lossy(&first.body)
        );
        assert!(
            second.status.is_success(),
            "a duplicate is not a failure — §7.2 is explicit that it is never \
             reported as `taskFailed`, because the task did not fail, it \
             already happened"
        );
        // Answered with the first execution's result, not merely absorbed:
        // that is what completing the claim with the response buys, and what a §8.4 retry needs.
        //
        // Compared as documents, not as bytes. `Claim::completed` takes an
        // `Option<&Value>`, so a recorded response makes a round trip
        // through `serde_json::Value` and comes back with its object keys in
        // alphabetical order rather than the handler's insertion order. The
        // spine keeps `TrustTaskOutcome.body` as raw bytes precisely to avoid
        // that round trip on the *first* answer; a duplicate is the one path
        // where it is unavoidable, and it is harmless — every proof in this
        // framework is computed over JCS, which is itself key-ordered, so a
        // re-ordered document verifies identically.
        //
        // And compared **without the proof**, which is the part that made this
        // test flaky: the claim is completed inside
        // `dispatch_trust_task_inner`, while `sign_response` runs in the
        // outer `dispatch_trust_task` — so the guard caches the *unsigned*
        // response and every delivery, first or duplicate, is signed afresh on
        // the way out. `proof.created` has one-second resolution, so two
        // signings that straddle a second produce two different proofs over the
        // same document and this assertion failed for a reason that had nothing
        // to do with the guard.
        //
        // Re-signing per delivery is the right behaviour, not a defect to work
        // around here: a replayed proof would carry a `created` drifting further
        // into the past on every retry, and §7.2 item 11 asks for the prior
        // *response*, which is the payload. So the payload is what is compared,
        // and that both answers are signed at all is asserted separately —
        // dropping the proof from the comparison must not quietly become
        // "nobody checks there is one".
        let (mut a, mut b): (Value, Value) = (
            serde_json::from_slice(&first.body).expect("first body"),
            serde_json::from_slice(&second.body).expect("second body"),
        );
        for doc in [&mut a, &mut b] {
            let proof = doc
                .as_object_mut()
                .expect("a response is an object")
                .remove("proof");
            assert!(
                proof.is_some(),
                "every response this spine returns carries a proof, duplicate or not"
            );
        }
        assert_eq!(
            a, b,
            "the duplicate must be answered with the prior response"
        );
    }

    /// A *different* document under an already-spent `id` is a conflict, not a
    /// retry. This is the case the retired `replay::check_and_record` could not
    /// see at all: it kept no digest, so it absorbed this silently — the one
    /// outcome §7.2 item 11 and §8.4 both rule out.
    #[tokio::test]
    async fn a_different_document_under_the_same_id_is_an_id_conflict() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        let claims = crate::test_support::super_admin_claims();
        let envelope = |issued: &str| {
            serde_json::to_vec(&json!({
                "id": "urn:uuid:5eaf00d0-0000-4000-8000-0000000c0nf1",
                "type": vta_sdk::trust_tasks::TASK_CONTEXTS_LIST_1_0,
                "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
                "issuer": crate::test_support::test_admin_did().0,
                "recipient": vta_did,
                // Differing only here is deliberate and is exactly §8.4's
                // example: "a producer that 'retries' by re-signing,
                // re-stamping `issuedAt`, or otherwise altering the bytes has
                // not retried — it has issued a different document under a
                // reused `id`".
                "issuedAt": issued,
                "payload": {},
            }))
            .expect("envelope")
        };

        let first = super::dispatch_trust_task_core(
            &state,
            &claims,
            &envelope(&vta_sdk::tt_time::now_rfc3339_offset()),
            transport::TransportConfidentiality::HopByHop,
        )
        .await;
        assert!(first.status.is_success());

        let second = super::dispatch_trust_task_core(
            &state,
            &claims,
            &envelope(&clock::rfc3339_offset(
                clock::now() - std::time::Duration::from_secs(5),
            )),
            transport::TransportConfidentiality::HopByHop,
        )
        .await;
        let doc: Value = serde_json::from_slice(&second.body).expect("a response document");
        assert_eq!(
            doc["payload"]["code"], "idConflict",
            "a different document under a spent id must be refused, not \
             absorbed as a retry: {doc}"
        );
    }
}

/// Exercise the happy path of tasks the suite otherwise never reaches.
///
/// These are not tests of handler *logic* — every arm has that in its owning
/// operations module. They exist so the response-conformance gate in
/// `test_support::response_conformance` gets to look at each task's real
/// success response at all.
///
/// The gap they close is the one `scripts/trust-task-coverage.sh` measures: the
/// gate was validating 29 of 109 checkable tasks, and the seventy-odd it had
/// never seen included the signing oracle. A gate that has never observed
/// `keys/sign` is not evidence about `keys/sign`.
///
/// Each test asserts a success document came back and lets the layer do the
/// schema work — a violation replaces the response, so the `type` assertion
/// below is what fails when a shape drifts.
#[cfg(test)]
mod response_coverage {
    use super::*;
    use base64::Engine;
    use serde_json::json;
    use vta_sdk::trust_tasks as t;

    use crate::test_support::build_signing_test_app_state;

    /// Serialise a signed super-admin document, ready for
    /// `dispatch_trust_task_core`.
    ///
    /// Every test here needs the same three things the spine now enforces — an
    /// in-band `recipient`, an `issuedAt`, and a `proof` from the same identity
    /// the claims carry — so they are built in one place rather than seven.
    pub(super) fn signed_body(uri: &str, vta_did: &str, payload: Value) -> Vec<u8> {
        let mut doc: TrustTask<Value> = serde_json::from_value(json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": uri,
            "issuer": crate::test_support::test_admin_did().0,
            "recipient": vta_did,
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": payload,
        }))
        .expect("envelope deserialises");
        crate::test_support::sign_as_test_admin(&mut doc);
        serde_json::to_vec(&doc).expect("envelope serialises")
    }

    /// Dispatch as a super-admin and require a success document back.
    ///
    /// Returns the response `payload` so a test can chain (e.g. take a key id
    /// out of `keys/create` and sign with it).
    async fn ok(state: &crate::server::AppState, uri: &str, payload: Value) -> Value {
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        let body = signed_body(uri, &vta_did, payload);

        let outcome = super::dispatch_trust_task_core(
            state,
            &crate::test_support::super_admin_claims(),
            &body,
            transport::TransportConfidentiality::HopByHop,
        )
        .await;
        let doc: Value = serde_json::from_slice(&outcome.body).expect("a response document");
        assert_eq!(
            doc["type"],
            format!("{uri}#response"),
            "expected a success response from {uri}, got: {doc}"
        );
        doc["payload"].clone()
    }

    /// `vta/services/{update,rollback}/1.1`: a drain window names a mediator,
    /// so on `rest` or `webauthn` it is `malformedRequest`, not silently
    /// ignored — the rule both 1.1 specifications state.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn services_refuses_a_drain_on_an_unmediated_transport() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        for (uri, service, payload) in [
            (
                t::TASK_SERVICES_UPDATE_1_2,
                "rest",
                json!({ "service": "rest", "config": { "url": "https://vta.example.com" },
                        "drainTtlSeconds": 60 }),
            ),
            (
                t::TASK_SERVICES_ROLLBACK_1_2,
                "rest",
                json!({ "service": "rest", "drainTtlSeconds": 60 }),
            ),
            (
                t::TASK_SERVICES_ROLLBACK_1_2,
                "webauthn",
                json!({ "service": "webauthn", "drainTtlSeconds": 60 }),
            ),
        ] {
            let body = signed_body(uri, &vta_did, payload);
            let outcome = super::dispatch_trust_task_core(
                &state,
                &crate::test_support::super_admin_claims(),
                &body,
                transport::TransportConfidentiality::HopByHop,
            )
            .await;
            let doc: Value = serde_json::from_slice(&outcome.body).expect("a response document");
            assert_eq!(
                doc["payload"]["code"], "malformedRequest",
                "{uri} with a drain on {service}: {doc}"
            );
        }
    }

    /// [`ok`], but on a transport that is confidential end to end.
    ///
    /// `keys/import` refuses a cleartext `privateKeyMultibase` on anything less
    /// — TLS terminates wherever the operator terminates it, so the key would
    /// exist in plaintext there. DIDComm authcrypt and TSP do not, and this is
    /// how a test says it is one of those.
    async fn ok_e2e(state: &crate::server::AppState, uri: &str, payload: Value) -> Value {
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        let body = signed_body(uri, &vta_did, payload);
        let outcome = super::dispatch_trust_task_core(
            state,
            &crate::test_support::super_admin_claims(),
            &body,
            transport::TransportConfidentiality::EndToEnd,
        )
        .await;
        let doc: Value = serde_json::from_slice(&outcome.body).expect("a response document");
        assert_eq!(
            doc["type"],
            format!("{uri}#response"),
            "expected a success response from {uri}, got: {doc}"
        );
        doc["payload"].clone()
    }

    /// Mint a key and return its id, so the read/sign/rename paths have a real
    /// subject rather than the VTA's own signing key (which they must not
    /// rename or revoke).
    async fn a_key(state: &crate::server::AppState, label: &str) -> String {
        let p = ok(
            state,
            t::TASK_KEYS_CREATE_0_1,
            json!({ "keyType": "ed25519", "derivationPath": "m/26'/2'/0'/0'", "label": label }),
        )
        .await;
        p["key"]["keyId"]
            .as_str()
            .or_else(|| p["keyId"].as_str())
            .unwrap_or_else(|| panic!("keys/create must name the key it made: {p}"))
            .to_owned()
    }

    /// A context to hang scoped state off. Also covers
    /// `vta/contexts/create/1.0`.
    /// A `did:key` this VTA holds in `context`: the key record whose id is the
    /// DID's own `did:key:<mb>#<mb>`, which is what `vta/dids` summarises and
    /// what `update-did/1.2` accepts as a context's DID.
    async fn a_held_did_key(state: &crate::server::AppState, context: &str, mb: &str) -> String {
        let did = format!("did:key:{mb}");
        vta_keys::save_key_record(
            &state.keys_ks,
            &format!("{did}#{mb}"),
            "m/26'/0'/9'",
            vta_sdk::keys::KeyType::Ed25519,
            mb,
            "",
            Some(context),
            None,
            vta_sdk::keys::KeyPurpose::DidKeyIdentity,
        )
        .await
        .expect("seed a held did:key");
        did
    }

    async fn a_context(state: &crate::server::AppState, id: &str) {
        ok(
            state,
            t::TASK_CONTEXTS_CREATE_1_0,
            json!({ "id": id, "name": id }),
        )
        .await;
    }

    // The `device/*` family is deliberately NOT covered here. It looks cheap —
    // register, heartbeat, set-wake, disable — and it is not: `device/register`
    // refuses a DID that is not already in the ACL ("complete
    // provision-integration + acl/swap-key first"), so every path behind it
    // needs a provisioned integration rather than a seeded row. That belongs
    // with the provision-integration tests.

    /// `auth/revoke-session/0.2`: `all: true` ends every session of the caller
    /// and counts them; `all: false` targets nothing and is `malformedRequest`,
    /// as the specification requires — it stays schema-valid only because 0.1
    /// admitted it.
    #[tokio::test]
    async fn revoke_all_ends_the_callers_sessions_and_all_false_is_malformed() {
        let (state, _dir) = build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        let caller = crate::test_support::test_admin_did().0;
        for n in 0..2 {
            let session = crate::auth::session::Session {
                session_id: format!("sess-all-{n}"),
                did: caller.clone(),
                challenge: String::new(),
                state: crate::auth::session::SessionState::Authenticated,
                created_at: crate::auth::session::now_epoch(),
                last_seen: crate::auth::session::now_epoch(),
                refresh_token: None,
                refresh_expires_at: None,
                tee_attested: false,
                amr: vec!["did".into()],
                acr: "aal1".into(),
                acr_expires_at: None,
                token_id: None,
                session_pubkey_b58btc: None,
                not_after: None,
            };
            crate::auth::session::store_session(&state.sessions_ks, &session)
                .await
                .expect("store session");
        }

        let dispatch = |payload: Value| {
            let body = signed_body(t::TASK_AUTH_REVOKE_SESSION_0_2, &vta_did, payload);
            let state = state.clone();
            async move {
                let outcome = super::dispatch_trust_task_core(
                    &state,
                    &crate::test_support::super_admin_claims(),
                    &body,
                    transport::TransportConfidentiality::HopByHop,
                )
                .await;
                serde_json::from_slice::<Value>(&outcome.body).expect("a response document")
            }
        };

        let doc = dispatch(json!({ "all": false })).await;
        assert_eq!(doc["payload"]["code"], "malformedRequest", "{doc}");

        let doc = dispatch(json!({ "all": true, "reason": "device-lost" })).await;
        assert_eq!(doc["payload"]["revokedCount"], 2, "{doc}");
        let doc = dispatch(json!({ "all": true })).await;
        assert_eq!(
            doc["payload"]["revokedCount"], 0,
            "a repeat converges on zero, a success: {doc}"
        );
    }

    /// Signing paths that derive a key rather than naming a stored one, plus
    /// the two liveness/session tasks that need no fixture at all.
    #[tokio::test]
    async fn derive_and_sign_ping_and_revoke_session() {
        let (state, _dir) = build_signing_test_app_state().await;
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"coverage");

        // Derive-and-sign never stores the key: it derives, signs and discards,
        // so there is no `keys/create` to pair it with. The path is in the
        // delegated-identity subtree `m/26'/9'`, the only place this oracle
        // signs (key custody rule 5).
        ok(
            &state,
            t::TASK_KEYS_DERIVE_AND_SIGN_0_1,
            json!({
                "keyType": "ed25519",
                "derivationPath": "m/26'/9'/7'",
                "payload": payload,
                "algorithm": "EdDSA",
            }),
        )
        .await;

        ok(&state, t::TASK_MESSAGING_PING_0_2, json!({})).await;
        // `auth/revoke-session` has its own test with real session rows:
        // `revoke_all_ends_the_callers_sessions_and_all_false_is_malformed`.
    }

    /// Issue then revoke, chained: revoke needs an id only an issue produces.
    #[tokio::test]
    async fn credentials_issue_then_revoke() {
        let (state, _dir) = build_signing_test_app_state().await;
        let issued = ok(
            &state,
            t::TASK_VTA_CREDENTIALS_ISSUE_0_2,
            json!({
                "holder": "did:key:z6MkCoverageHolder",
                "claims": { "role": "coverage" },
                "validitySeconds": 3600,
            }),
        )
        .await;
        let id = issued["credentialId"]
            .as_str()
            .or_else(|| issued["credential"]["id"].as_str())
            .unwrap_or_else(|| panic!("issue must name the credential: {issued}"))
            .to_owned();
        ok(
            &state,
            t::TASK_VTA_CREDENTIALS_REVOKE_0_1,
            json!({ "credentialId": id, "reason": "coverage" }),
        )
        .await;
    }

    /// A context's DID can be repointed after creation.
    #[tokio::test]
    async fn contexts_update_did() {
        let (state, _dir) = build_signing_test_app_state().await;
        a_context(&state, "cov-update-did").await;
        let did = a_held_did_key(&state, "cov-update-did", "z6MkCovContextDid").await;
        ok(
            &state,
            t::TASK_CONTEXTS_UPDATE_DID_1_2,
            json!({ "id": "cov-update-did", "did": did }),
        )
        .await;
    }

    /// `update-did/1.2`: a DID this VTA holds no identity for — or holds in
    /// another context — is `notHeld`, and the context keeps its DID.
    #[tokio::test]
    async fn contexts_update_did_refuses_a_did_the_context_does_not_hold() {
        let (state, _dir) = build_signing_test_app_state().await;
        a_context(&state, "cov-not-held").await;
        a_context(&state, "cov-elsewhere").await;
        let elsewhere = a_held_did_key(&state, "cov-elsewhere", "z6MkHeldElsewhere").await;
        for did in ["did:web:nobody-holds-this.example", elsewhere.as_str()] {
            let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
            let body = signed_body(
                t::TASK_CONTEXTS_UPDATE_DID_1_2,
                &vta_did,
                json!({ "id": "cov-not-held", "did": did }),
            );
            let outcome = super::dispatch_trust_task_core(
                &state,
                &crate::test_support::super_admin_claims(),
                &body,
                transport::TransportConfidentiality::HopByHop,
            )
            .await;
            let doc: Value = serde_json::from_slice(&outcome.body).expect("a response document");
            assert_eq!(
                doc["payload"]["code"], "vta/contexts/update-did:notHeld",
                "{did}: {doc}"
            );
        }
        let ctx = crate::contexts::get_context(&state.contexts_ks, "cov-not-held")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            ctx.did, None,
            "a refused update leaves the context as it was"
        );
    }

    /// `contexts/update/1.0` holds a `did` to the rule of `update-did/1.2`: a
    /// DID the context holds is set, one it does not hold is refused and the
    /// request changes nothing, its name included.
    #[tokio::test]
    async fn contexts_update_sets_only_a_did_the_context_holds() {
        let (state, _dir) = build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        a_context(&state, "cov-update-held").await;
        let held = a_held_did_key(&state, "cov-update-held", "z6MkCovUpdateHeld").await;
        for (did, accepted) in [
            ("did:web:nobody-holds-this.example", false),
            (held.as_str(), true),
        ] {
            let body = signed_body(
                t::TASK_CONTEXTS_UPDATE_1_0,
                &vta_did,
                json!({ "id": "cov-update-held", "name": did, "did": did }),
            );
            let outcome = super::dispatch_trust_task_core(
                &state,
                &crate::test_support::super_admin_claims(),
                &body,
                transport::TransportConfidentiality::HopByHop,
            )
            .await;
            let doc: Value = serde_json::from_slice(&outcome.body).expect("a response document");
            let ctx = crate::contexts::get_context(&state.contexts_ks, "cov-update-held")
                .await
                .unwrap()
                .unwrap();
            if accepted {
                assert_eq!(ctx.did.as_deref(), Some(did), "{doc}");
                assert_eq!(ctx.name, did, "{doc}");
            } else {
                assert_eq!(doc["payload"]["code"], "malformedRequest", "{did}: {doc}");
                assert_eq!(ctx.did, None, "{doc}");
                assert_eq!(ctx.name, "cov-update-held", "{doc}");
            }
        }
    }

    /// `update-did/1.1`: `did: null` clears the context's DID and the record
    /// comes back with `did` absent — not `null`, not `""` — and clearing again
    /// succeeds.
    #[tokio::test]
    async fn contexts_update_did_1_1_clears() {
        let (state, _dir) = build_signing_test_app_state().await;
        a_context(&state, "cov-clear-did").await;
        let first = a_held_did_key(&state, "cov-clear-did", "z6MkCovContextDid").await;
        let second = a_held_did_key(&state, "cov-clear-did", "z6MkCovSecondDid").await;
        ok(
            &state,
            t::TASK_CONTEXTS_UPDATE_DID_1_2,
            json!({ "id": "cov-clear-did", "did": first }),
        )
        .await;
        let set = ok(
            &state,
            t::TASK_CONTEXTS_UPDATE_DID_1_2,
            json!({ "id": "cov-clear-did", "did": second }),
        )
        .await;
        assert_eq!(set["did"], second.as_str());
        for round in ["first", "second"] {
            let cleared = ok(
                &state,
                t::TASK_CONTEXTS_UPDATE_DID_1_2,
                json!({ "id": "cov-clear-did", "did": null }),
            )
            .await;
            assert!(
                cleared.get("did").is_none(),
                "{round} clear must leave `did` absent: {cleared}"
            );
        }
    }

    /// `update-did/1.1` refuses a `did` that is not a DID, and a missing one —
    /// serde alone would read an absent `Option` as a clear.
    #[tokio::test]
    async fn contexts_update_did_1_1_refuses_a_non_did() {
        let (state, _dir) = build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        a_context(&state, "cov-bad-did").await;
        for payload in [
            json!({ "id": "cov-bad-did", "did": "" }),
            json!({ "id": "cov-bad-did", "did": "did:" }),
            json!({ "id": "cov-bad-did", "did": "hello" }),
            json!({ "id": "cov-bad-did" }),
        ] {
            let body = signed_body(t::TASK_CONTEXTS_UPDATE_DID_1_2, &vta_did, payload.clone());
            let outcome = super::dispatch_trust_task_core(
                &state,
                &crate::test_support::super_admin_claims(),
                &body,
                transport::TransportConfidentiality::HopByHop,
            )
            .await;
            let doc: Value = serde_json::from_slice(&outcome.body).expect("a response document");
            assert_eq!(
                doc["payload"]["code"], "malformedRequest",
                "{payload} must be refused: {doc}"
            );
        }
    }

    /// A swap with no `linkProof` names the policy, rather than calling a
    /// well-formed document malformed.
    ///
    /// `acl/swap-key/0.1` makes `linkProof` optional — "required by some
    /// maintainers … Producers omit this when the consumer's policy doesn't
    /// require it." This deployment requires it, which is exactly the split the
    /// specification describes; what was wrong was the answer. A producer that
    /// omitted it got `malformedRequest`, sending it to re-read a schema that
    /// would agree with it.
    ///
    /// The success path is not covered: it needs a real VP-JWT signed by the
    /// new subject, and `currentSubject` must equal the authenticated caller,
    /// so it wants a second keypair and a signing ceremony.
    #[tokio::test]
    async fn swap_key_without_a_link_proof_names_the_policy() {
        let (state, _dir) = build_signing_test_app_state().await;
        let claims = crate::test_support::super_admin_claims();
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        let body = signed_body(
            t::TASK_ACL_SWAP_KEY_0_1,
            &vta_did,
            json!({
                "currentSubject": claims.did,
                "newSubject": "did:key:z6MkCovNewSubject",
            }),
        );
        let outcome = super::dispatch_trust_task_core(
            &state,
            &claims,
            &body,
            transport::TransportConfidentiality::HopByHop,
        )
        .await;
        let doc: Value = serde_json::from_slice(&outcome.body).expect("a response document");
        assert_eq!(
            doc["payload"]["code"], "taskFailed",
            "a document the schema accepts must not be called malformed: {doc}"
        );
        assert!(
            doc["payload"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("link_proof_required")),
            "the refusal must name what this maintainer wants: {doc}"
        );
    }

    /// The device family.
    ///
    /// `device/register` refuses a DID that holds no ACL entry
    /// ("noPendingEnrolment — complete provision-integration + acl/swap-key
    /// first"), which reads as though the whole family needs a provisioned
    /// integration. It needs one *row*: the entry is the enrolment the device
    /// is completing, and seeding it is what a swapped-in long-term key leaves
    /// behind.
    #[tokio::test]
    async fn device_lifecycle() {
        let (state, _dir) = build_signing_test_app_state().await;
        let claims = crate::test_support::super_admin_claims();
        crate::test_support::seed_acl_entry(
            &state.acl_ks,
            &claims.did,
            crate::acl::Role::Admin,
            vec![],
        )
        .await;

        ok(
            &state,
            t::TASK_DEVICE_REGISTER_0_2,
            json!({
                "consumerKind": { "kind": "companion", "formFactor": "mobile" },
                "displayName": "Coverage Phone",
            }),
        )
        .await;
        ok(&state, t::TASK_DEVICE_HEARTBEAT_0_3, json!({})).await;
        ok(&state, t::TASK_DEVICE_SET_WAKE_0_2, json!({})).await;
    }

    /// SPEC §7.2 item 7, first clause: "If the document carries a `proof`
    /// member, verify it per §4.7 against the in-band `issuer` and reject the
    /// document with `proofInvalid` on verification failure."
    #[tokio::test]
    async fn a_proof_that_does_not_verify_is_refused() {
        let (state, _dir) = build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");

        // Signed by a *different* identity than the one it claims as issuer.
        let mut doc: TrustTask<Value> = serde_json::from_value(json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": t::TASK_AUTH_WHOAMI_0_1,
            "issuer": crate::test_support::test_admin_did().0,
            "recipient": vta_did,
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": {},
        }))
        .expect("envelope");
        crate::test_support::sign_as(0xEE, &mut doc);

        let outcome = super::dispatch_trust_task_core(
            &state,
            &crate::test_support::super_admin_claims(),
            &serde_json::to_vec(&doc).expect("bytes"),
            transport::TransportConfidentiality::HopByHop,
        )
        .await;
        let v: Value = serde_json::from_slice(&outcome.body).expect("a response");
        assert_eq!(
            v["payload"]["code"], "proofInvalid",
            "a proof from a key the issuer does not control must be refused: {v}"
        );
    }

    /// The `messaging/ping` request a JavaScript producer sends on a whole second:
    /// `.000Z` timestamps and a `null` `threadId`, signed as received.
    fn vti_45_javascript_ping(vta_did: &str) -> Value {
        let now = crate::test_support::javascript_whole_second_now();
        let mut doc = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": t::TASK_MESSAGING_PING_0_2,
            "issuer": crate::test_support::test_admin_did().0,
            "recipient": vta_did,
            "issuedAt": now,
            "threadId": null,
            "payload": {},
        });
        crate::test_support::sign_received_as(
            crate::test_support::TEST_ADMIN_SEED[0],
            "assertionMethod",
            &now,
            &mut doc,
        );
        doc
    }

    /// VTI-45, at the dispatch spine every transport converges on: the §7.2
    /// item 7 proof check verifies the document as received, so a correctly
    /// signed `.000Z` / `threadId: null` document is executed — and the same
    /// document re-serialised through `TrustTask` would not have verified.
    #[tokio::test]
    async fn vti_45_a_javascript_whole_second_document_passes_the_spine_proof_check() {
        let (state, _dir) = build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        let doc = vti_45_javascript_ping(&vta_did);

        let typed: TrustTask<Value> = serde_json::from_value(doc.clone()).unwrap();
        assert!(
            vti_common::auth::verify_trust_task_proof_with(&typed, &state.trust_task_vm_resolver())
                .await
                .is_err(),
            "the typed re-serialisation must be what this document breaks, or the \
             test below proves nothing"
        );

        let outcome = super::dispatch_trust_task_core(
            &state,
            &crate::test_support::super_admin_claims(),
            &serde_json::to_vec(&doc).unwrap(),
            transport::TransportConfidentiality::HopByHop,
        )
        .await;
        let v: Value = serde_json::from_slice(&outcome.body).expect("a response");
        assert_eq!(
            v["type"],
            format!("{}#response", t::TASK_MESSAGING_PING_0_2),
            "{v}"
        );
        assert_ne!(v["payload"]["code"], "proofInvalid", "{v}");

        // Tampered after signing: still refused at the proof.
        let mut tampered = vti_45_javascript_ping(&vta_did);
        tampered["issuedAt"] = json!(vta_sdk::tt_time::now_rfc3339_secs());
        let outcome = super::dispatch_trust_task_core(
            &state,
            &crate::test_support::super_admin_claims(),
            &serde_json::to_vec(&tampered).unwrap(),
            transport::TransportConfidentiality::HopByHop,
        )
        .await;
        let v: Value = serde_json::from_slice(&outcome.body).expect("a response");
        assert_eq!(v["payload"]["code"], "proofInvalid", "{v}");
    }

    /// VTI-45 through a handler that checks the proof itself: a
    /// `task-consent/decision` signed on a JavaScript whole second gets past
    /// the spine *and* the handler's own approval check, and is refused only for
    /// having no pending request to decide.
    #[tokio::test]
    async fn vti_45_a_javascript_whole_second_decision_reaches_its_handler_verified() {
        let (state, _dir) = build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        let now = crate::test_support::javascript_whole_second_now();
        let mut doc = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": vta_sdk::trust_tasks::TASK_TASK_CONSENT_DECISION_0_2,
            "issuer": crate::test_support::test_admin_did().0,
            "recipient": vta_did,
            "issuedAt": now,
            "threadId": null,
            "payload": {
                "challenge": "9c1f4b7a2e6d80f35a4c9b1e7d2f6083",
                "payloadDigest": "zQmSK9pGKFnmc77pqyNAPJyPKt8rMqctngfg3vwuMArwGYZ",
                "decision": "approve",
            },
        });
        crate::test_support::sign_received_as(
            crate::test_support::TEST_ADMIN_SEED[0],
            "assertionMethod",
            &now,
            &mut doc,
        );
        let outcome = super::dispatch_trust_task_core(
            &state,
            &crate::test_support::super_admin_claims(),
            &serde_json::to_vec(&doc).unwrap(),
            transport::TransportConfidentiality::HopByHop,
        )
        .await;
        let v: Value = serde_json::from_slice(&outcome.body).expect("a response");
        assert_ne!(v["payload"]["code"], "proofInvalid", "{v}");
        assert!(!v.to_string().contains("valid proof"), "{v}");
        assert!(v.to_string().contains("noPending"), "{v}");
    }

    /// VTI-45 on the intrinsic-sender ingress (DIDComm, TSP): binding the
    /// document to its sender verifies the proof as received.
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    #[tokio::test]
    async fn vti_45_a_javascript_whole_second_document_binds_to_its_sender() {
        let (state, _dir) = build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        let sender = crate::test_support::test_admin_did().0;

        let doc = vti_45_javascript_ping(&vta_did);
        let bound =
            super::bind_document_to_sender(&state, &sender, &serde_json::to_vec(&doc).unwrap())
                .await
                .unwrap_or_else(|r| panic!("not bound: {r:?}"));
        // Verified once, here; the spine reuses this rather than verifying again.
        let signer = bound
            .signer()
            .expect("a signed document carries its signer");
        assert_eq!(signer.as_str().split('#').next(), Some(sender.as_str()));

        let mut tampered = doc;
        tampered["payload"] = json!({ "extra": true });
        assert!(matches!(
            super::bind_document_to_sender(
                &state,
                &sender,
                &serde_json::to_vec(&tampered).unwrap()
            )
            .await,
            Err(RejectReason::ProofInvalid { .. })
        ));
    }

    /// VTI-45 on the pre-session auth family, which bypasses the spine: the
    /// authenticate proof is verified as received. The challenge is unknown, so
    /// the request is refused — for that, never for its proof.
    #[tokio::test]
    async fn vti_45_an_authenticate_document_is_verified_as_received() {
        let (state, _dir) = build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        let now = crate::test_support::javascript_whole_second_now();
        let mut doc = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": vta_sdk::trust_tasks::TASK_AUTH_AUTHENTICATE_0_3,
            "issuer": crate::test_support::test_admin_did().0,
            "recipient": vta_did,
            "issuedAt": now,
            "threadId": null,
            "payload": {
                "sessionId": "00000000-0000-4000-8000-000000000000",
                "challenge": "unknown-challenge",
            },
        });
        crate::test_support::sign_received_as(
            crate::test_support::TEST_ADMIN_SEED[0],
            "authentication",
            &now,
            &mut doc,
        );
        let outcome = super::dispatch_auth_family(&state, &serde_json::to_vec(&doc).unwrap()).await;
        let v: Value = serde_json::from_slice(&outcome.body).expect("a response");
        assert!(!outcome.status.is_success(), "{v}");
        assert_ne!(v["payload"]["code"], "proofInvalid", "{v}");

        doc["payload"]["challenge"] = json!("tampered");
        let outcome = super::dispatch_auth_family(&state, &serde_json::to_vec(&doc).unwrap()).await;
        let v: Value = serde_json::from_slice(&outcome.body).expect("a response");
        assert_eq!(v["payload"]["code"], "proofInvalid", "{v}");
    }

    /// The whole device lifecycle, through to the wipe and the disable the
    /// walk above stops short of.
    ///
    /// Its own `AppState` because `device/register` refuses a second binding
    /// for the same DID, and both walks register as the super-admin.
    #[tokio::test]
    async fn device_lifecycle_to_wipe_and_disable() {
        let (state, _dir) = build_signing_test_app_state().await;
        let claims = crate::test_support::super_admin_claims();
        crate::test_support::seed_acl_entry(
            &state.acl_ks,
            &claims.did,
            crate::acl::Role::Admin,
            vec![],
        )
        .await;

        let registered = ok(
            &state,
            t::TASK_DEVICE_REGISTER_0_2,
            json!({
                "consumerKind": { "kind": "companion", "formFactor": "mobile" },
                "displayName": "Coverage Phone (canonical)",
            }),
        )
        .await;
        // The id the rest of the lifecycle is addressed by. Read from the
        // response rather than minted here: the VTA assigns it, and a test that
        // guesses would pass against a VTA that had stopped returning one.
        let device_id = registered["binding"]["deviceId"]
            .as_str()
            .expect("register returns the binding's deviceId")
            .to_string();

        ok(&state, t::TASK_DEVICE_HEARTBEAT_0_3, json!({})).await;
        ok(&state, t::TASK_DEVICE_SET_WAKE_0_2, json!({})).await;

        // Wipe before disable: a wipe instruction is issued *to* a device, and
        // a disabled one has nothing to collect it. The operator's order.
        ok(
            &state,
            t::TASK_DEVICE_WIPE_0_2,
            json!({
                "deviceId": device_id,
                "scope": "cacheAndKeys",
                "reason": "coverage",
            }),
        )
        .await;
        ok(
            &state,
            t::TASK_DEVICE_DISABLE_0_1,
            json!({ "deviceId": device_id, "reason": "coverage" }),
        )
        .await;
    }

    /// FTL-29904, on the Trust Task transport: a context-scoped admin is
    /// refused every instance-wide seed task and every delegated-identity
    /// signature by authorization (`permissionDenied`), not by a storage guard.
    #[tokio::test]
    async fn ftl_29904_context_scoped_admin_is_refused_seed_and_delegated_signing_tasks() {
        let (state, _dir) = build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        let tenant = crate::test_support::admin_claims_for_context("tenant-a");
        for (uri, payload) in [
            (t::TASK_SEEDS_LIST_1_0, json!({})),
            (t::TASK_SEEDS_ROTATE_1_0, json!({})),
            (
                t::TASK_KEYS_DERIVE_AND_SIGN_0_1,
                json!({
                    "keyType": "ed25519",
                    "derivationPath": "m/26'/9'/0'",
                    "payload": "eA",
                    "algorithm": "EdDSA",
                }),
            ),
        ] {
            let body = signed_body(uri, &vta_did, payload);
            let outcome = super::dispatch_trust_task_core(
                &state,
                &tenant,
                &body,
                transport::TransportConfidentiality::HopByHop,
            )
            .await;
            let doc: Value = serde_json::from_slice(&outcome.body).expect("a response document");
            assert_eq!(
                doc["payload"]["code"], "permissionDenied",
                "{uri} must refuse a context-scoped admin, got: {doc}"
            );
        }
    }

    /// Dispatch `uri` as `claims` and return the payload's `code`, or
    /// `"ok"` on a success response.
    async fn outcome_as(
        state: &crate::server::AppState,
        claims: &crate::auth::AuthClaims,
        uri: &str,
        payload: Value,
    ) -> String {
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        let body = signed_body(uri, &vta_did, payload);
        let outcome = super::dispatch_trust_task_core(
            state,
            claims,
            &body,
            transport::TransportConfidentiality::HopByHop,
        )
        .await;
        let doc: Value = serde_json::from_slice(&outcome.body).expect("a response document");
        if doc["type"] == format!("{uri}#response") {
            "ok".to_string()
        } else {
            doc["payload"]["code"].as_str().unwrap_or("?").to_string()
        }
    }

    fn consent_subject() -> Value {
        json!({ "platform": "slack", "conversationRef": "conv-9f3", "kind": "dm", "agent": "agent-1" })
    }

    async fn store_grant(state: &crate::server::AppState, context: Option<&str>) {
        let grant = vti_common::consent::ConsentGrant {
            subject: serde_json::from_value::<vti_common::consent::ConsentSubject>(json!({
                "platform": "slack", "conversation_ref": "conv-9f3", "kind": "dm", "agent": "agent-1"
            }))
            .expect("subject"),
            effect: vti_common::consent::ConsentEffect::Allow,
            scope: Some(vti_common::consent::ConsentScope::Converse),
            granted_by: "did:key:zOperator".into(),
            granted_at: 1,
            expires_at: None,
            evidence: "did-signed".into(),
            context: context.map(str::to_string),
        };
        vti_common::consent::store_consent_grant(&state.consent_ks, &grant)
            .await
            .expect("store grant");
    }

    /// VTI-CTX-002: withdrawing a grant needs authority over the grant's
    /// context; a grant with no context needs a super-admin. Admin role alone
    /// let any context's admin withdraw every grant on the VTA.
    #[tokio::test]
    async fn consent_revoke_is_scoped_to_the_grants_context() {
        let (state, _dir) = build_signing_test_app_state().await;
        let revoke = json!({ "subject": consent_subject() });
        let a = crate::test_support::admin_claims_for_context("ctx-a");
        let b = crate::test_support::admin_claims_for_context("ctx-b");
        let t = t::TASK_CONSENT_REVOKE_1_0;

        store_grant(&state, Some("ctx-a")).await;
        assert_eq!(
            outcome_as(&state, &b, t, revoke.clone()).await,
            "permissionDenied"
        );
        assert_eq!(outcome_as(&state, &a, t, revoke.clone()).await, "ok");

        store_grant(&state, None).await;
        assert_eq!(
            outcome_as(&state, &a, t, revoke.clone()).await,
            "permissionDenied"
        );
        let sup = crate::test_support::super_admin_claims();
        assert_eq!(outcome_as(&state, &sup, t, revoke).await, "ok");
    }

    /// An operator pre-authorization (a decision with no challenge) writes a
    /// grant that belongs to no context, so only a super-admin may make one.
    #[tokio::test]
    async fn consent_decision_without_a_challenge_is_super_admin_only() {
        let (state, _dir) = build_signing_test_app_state().await;
        let decision = json!({ "subject": consent_subject(), "effect": "allow" });
        let t = t::TASK_CONSENT_DECISION_1_0;
        let a = crate::test_support::admin_claims_for_context("ctx-a");
        assert_eq!(
            outcome_as(&state, &a, t, decision.clone()).await,
            "permissionDenied"
        );
        let sup = crate::test_support::super_admin_claims();
        assert_eq!(outcome_as(&state, &sup, t, decision).await, "ok");
    }

    /// `consent/request`'s `contextHint` routes the request and becomes the
    /// grant's context, so it must be a context the caller may act in.
    #[tokio::test]
    async fn audit_verify_is_super_admin_only() {
        // Verifying reads the whole log, which `audit/list` already reserves
        // for a super-admin; the admin role alone used to suffice here.
        let (state, _dir) = build_signing_test_app_state().await;
        let a = crate::test_support::admin_claims_for_context("ctx-a");
        let sup = crate::test_support::super_admin_claims();
        let t = t::TASK_AUDIT_VERIFY_0_1;
        assert_eq!(
            outcome_as(&state, &a, t, json!({})).await,
            "permissionDenied"
        );
        assert_eq!(outcome_as(&state, &sup, t, json!({})).await, "ok");
    }

    #[tokio::test]
    async fn consent_request_hint_must_be_in_the_callers_scope() {
        let (state, _dir) = build_signing_test_app_state().await;
        let a = crate::test_support::admin_claims_for_context("ctx-a");
        let request = json!({
            "subject": consent_subject(),
            "scope": "converse",
            "challenge": "chal-0123456789abcdef",
            "contextHint": "ctx-b",
        });
        assert_eq!(
            outcome_as(&state, &a, t::TASK_CONSENT_REQUEST_1_0, request).await,
            "permissionDenied"
        );
    }

    /// `keys/import` and `keys/derive-and-sign-document`.
    ///
    /// Import needs a transport that is confidential end to end; the cleartext
    /// key carrier is refused on anything less, and that refusal is already
    /// covered in `tests/api_integration.rs`. This is the other side of it.
    #[tokio::test]
    async fn keys_import_and_derive_and_sign() {
        let (state, _dir) = build_signing_test_app_state().await;

        // A real Ed25519 seed, multibase-encoded — the form the handler decodes.
        let seed = [0x5Au8; 32];
        ok_e2e(
            &state,
            t::TASK_KEYS_IMPORT_0_1,
            json!({
                "keyType": "ed25519",
                "privateKeyMultibase": multibase::encode(multibase::Base::Base58Btc, seed),
                "label": "imported",
            }),
        )
        .await;

        // Derive-and-sign takes a document rather than a key id: the key is
        // derived on the spot from the path, signed with, and not persisted.
        ok(
            &state,
            t::TASK_KEYS_DERIVE_AND_SIGN_DOCUMENT_0_1,
            json!({
                "keyType": "ed25519",
                "derivationPath": "m/26'/9'/0'",
                "document": {
                    "type": "https://trusttasks.org/spec/auth/authenticate/0.3",
                    "payload": { "challenge": "abc", "sessionId": "s1" },
                },
            }),
        )
        .await;
    }

    /// Seed a vault entry with its secret already in place.
    ///
    /// `vault/upsert` refuses a *create* with no `sealedSecret` — every
    /// `secretKind` needs one — and sealing takes an HPKE envelope addressed to
    /// this VTA. An *update* does not: it carries the stored secret forward.
    /// Seeding the create is what lets the rest of the family be driven without
    /// standing up the envelope machinery, which `tests/vault_unseal_authcrypt`
    /// already covers on its own terms.
    async fn a_vault_entry(state: &crate::server::AppState, id: &str, context_id: &str) -> String {
        use vti_common::vault::{
            SecretKind, SiteTarget, StoredVaultEntry, VaultEntry, VaultSecret, VaultStatus,
            put_stored_vault_entry,
        };
        let now = "2026-01-01T00:00:00Z".to_string();
        let entry = StoredVaultEntry {
            entry: VaultEntry {
                id: id.to_string(),
                context_id: context_id.to_string(),
                targets: vec![SiteTarget::WebOrigin {
                    origin: "https://example.com".to_string(),
                }],
                label: "Coverage entry".to_string(),
                secret_kind: SecretKind::Password,
                tags: Vec::new(),
                notes: None,
                favicon: None,
                selectors: Vec::new(),
                custom_field_names: Vec::new(),
                attachments: Vec::new(),
                expires_at: None,
                breached_at: None,
                password_changed_at: None,
                created_at: now.clone(),
                created_by: None,
                updated_at: now,
                updated_by: None,
                last_used_at: None,
                version: 1,
                principal_did: None,
                status: VaultStatus::Active,
                archived_at: None,
                deleted_at: None,
                grace_until: None,
            },
            secret: VaultSecret::Password {
                username: Some("alice".to_string()),
                password: "hunter2-very-secret".to_string(),
                totp: None,
                login_config: None,
                secure_notes: None,
                custom_fields: Vec::new(),
            },
        };
        put_stored_vault_entry(&state.vault_ks, &entry)
            .await
            .expect("seed the vault entry");
        id.to_string()
    }

    /// The vault write and release paths.
    // Names the deprecated 0.1 URI on purpose: it is the canonical form this
    // covers, and it is still dispatched.
    #[tokio::test]
    async fn vault_entry_lifecycle() {
        let (state, _dir) = build_signing_test_app_state().await;
        a_context(&state, "vault-ctx").await;
        let entry_id = a_vault_entry(&state, "vault-cov-1", "vault-ctx").await;

        // An update: `sealedSecret` omitted, so the stored secret carries
        // forward. A create with none is refused, and correctly.
        ok(
            &state,
            t::TASK_VAULT_UPSERT_0_4,
            json!({
                "id": entry_id,
                "contextId": "vault-ctx",
                "targets": [{ "kind": "webOrigin", "origin": "https://example.com" }],
                "label": "Coverage entry (renamed)",
                "secretKind": "password",
            }),
        )
        .await;

        // `release`, `proxy-login` and `sign-trust-task` are deliberately not
        // here. Each seals its answer into a DIDComm envelope addressed to the
        // caller, so covering their success path means being a real DIDComm
        // client with keys the mediator knows — `MockVta::start_with_transports`
        // and its embedded mediator, not this in-process fixture. An offline
        // ATM gets as far as packing and no further.
    }

    /// `acl/swap-key` — the self-service key rotation.
    ///
    /// The `linkProof` is a real VP-JWT built by the SDK's own producer, signed
    /// by the *new* DID and audience-bound to this VTA. A transcribed fixture
    /// would prove someone can type a JWT; this proves the two sides agree.
    #[tokio::test]
    async fn acl_swap_key_rotates_the_callers_own_entry() {
        use ed25519_dalek::SigningKey;

        let (state, _dir) = build_signing_test_app_state().await;
        let claims = crate::test_support::super_admin_claims();
        // Granted by someone other than the subject, so the answer's
        // `createdBy` can only be the granter's if the swap carried it.
        let granter = "did:key:z6MkGranterOfTheRotatedEntry";
        crate::acl::store_acl_entry(
            &state.acl_ks,
            &crate::acl::AclEntry::new(&claims.did, crate::acl::Role::Admin, granter),
        )
        .await
        .unwrap();
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");

        // The DID being rotated *to*, and the key that proves control of it.
        let new_sk = SigningKey::from_bytes(&[0xD1; 32]);
        let (new_did, _vm) = crate::test_support::did_for_seed(0xD1);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let link_proof = vta_sdk::protocols::acl_management::swap::build_swap_presentation(
            &new_sk, &new_did, &vta_did, now, 300, None,
        );

        let answer = ok(
            &state,
            t::TASK_ACL_SWAP_KEY_0_1,
            json!({
                // Must equal the authenticated caller: the operation exists so a
                // holder can rotate *its own* entry, never someone else's.
                "currentSubject": claims.did,
                "newSubject": new_did,
                "linkProof": link_proof,
            }),
        )
        .await;

        // The answer is the only place the rotated DID can learn who granted
        // its entry: it holds no admin or initiator role, so `acl/show` is
        // refused to it. The swap preserves the entry exactly (VTI-CLT-029),
        // `createdBy` included.
        assert_eq!(answer["entry"]["subject"], new_did.as_str(), "{answer}");
        assert_eq!(answer["entry"]["createdBy"], granter, "{answer}");
        assert_eq!(answer["previousSubject"], claims.did.as_str(), "{answer}");
    }

    /// `acl/grant` with `ext["org.openvtc.claim-by"]` writes a bootstrap entry
    /// whose claim deadline reads back on the rendered entry (VTI-CLT-014); a
    /// grant still asking for the withdrawn hand-off marker, or the withdrawn
    /// rollover, is refused and writes nothing (VTI-ACL-054 – 058).
    #[tokio::test]
    async fn acl_grant_writes_claim_by_and_refuses_the_withdrawn_hand_off() {
        let (state, _dir) = build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        let claim_by = vta_sdk::tt_time::stamp_secs(
            std::time::SystemTime::now() + std::time::Duration::from_secs(600),
        );
        let entry = |subject: &str, ext: Value| {
            json!({
                "purposes": {"scope": "any"},
                "subject": subject, "role": "admin",
                "act": {"scope": "all"}, "keys": {"scope": "all"},
                "capabilities": {"scope": "ceiling"},
                "ext": ext,
            })
        };

        let (boot, _vm) = crate::test_support::did_for_seed(0xD3);
        let answer = ok(
            &state,
            t::TASK_ACL_GRANT_0_3,
            json!({ "entry": entry(&boot, json!({ "org.openvtc.claim-by": claim_by })) }),
        )
        .await;
        assert_eq!(
            answer["entry"]["ext"]["org.openvtc.claim-by"], claim_by,
            "{answer}"
        );
        let stored = crate::acl::get_acl_entry(&state.acl_ks, &boot)
            .await
            .unwrap()
            .expect("written");
        assert!(stored.is_unclaimed());

        let (marked, _vm) = crate::test_support::did_for_seed(0xD4);
        for payload in [
            json!({ "entry": entry(&marked, json!({ "org.openvtc.handoff": true })) }),
            json!({
                "entry": entry(&marked, json!({})),
                "ext": { "org.openvtc": { "handoffRollover": true } },
            }),
        ] {
            let body = signed_body(t::TASK_ACL_GRANT_0_3, &vta_did, payload);
            let outcome = super::dispatch_trust_task_core(
                &state,
                &crate::test_support::super_admin_claims(),
                &body,
                transport::TransportConfidentiality::HopByHop,
            )
            .await;
            let doc: Value = serde_json::from_slice(&outcome.body).unwrap();
            assert_ne!(
                doc["type"],
                format!("{}#response", t::TASK_ACL_GRANT_0_3),
                "refused: {doc}"
            );
            assert!(
                crate::acl::get_acl_entry(&state.acl_ks, &marked)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    /// `services/drain/cancel` — call off a drain before its deadline.
    ///
    /// Needs an active drain to cancel, which is a registry record rather than
    /// a live mediator: `record_drain_persisted` is what the drain path itself
    /// writes, so seeding through it is the same state a real drain leaves.
    #[tokio::test]
    async fn services_drain_cancel() {
        let (state, _dir) = build_signing_test_app_state().await;
        let mediator_did = "did:key:z6MkDrainedMediator";
        state
            .mediator_registry
            .record_drain_persisted(
                &state.drains_ks,
                mediator_did,
                "wss://drained.example".into(),
                clock::now() + std::time::Duration::from_mins(30),
            )
            .await
            .expect("seed an active drain");

        ok(
            &state,
            t::TASK_SERVICES_DRAIN_CANCEL_1_0,
            json!({ "mediatorDid": mediator_did }),
        )
        .await;
    }

    /// `credential-exchange/pending/approve` — answer a deferral the holder can
    /// satisfy.
    ///
    /// The refusal path (nothing held matches the query) is covered in
    /// `tests/pending_presentation_trust_task.rs`. This is the other side, and
    /// it needs two things that fixture cannot give it: a credential the DCQL
    /// query matches, and a holder key this VTA manages — presenting means
    /// signing as the holder.
    ///
    /// The credential is minted and received rather than written straight into
    /// storage. The DCQL match runs off the index the receive path builds, so a
    /// hand-written row would exercise a different lookup than production does.
    #[tokio::test]
    async fn pending_approve_presents_a_held_credential() {
        use crate::operations::credential_exchange::{
            defer_presentation, pending::PendingPresentation,
        };

        const VCT: &str = "https://openvtc.org/credentials/MembershipCredential";

        let (state, _dir) = build_signing_test_app_state().await;

        // A holder key, not the VTA's signing identity: presenting means
        // signing *as the subject*, and `resolve_holder_keys` looks the subject
        // up in the keys keyspace. Using `vta_did` here is refused with
        // "holder key … is not managed by this VTA", correctly.
        let holder = crate::test_support::seed_holder_key(&state, "m/26'/2'/0'/0'", None).await;
        let credential_id =
            crate::test_support::seed_held_credential(&state.vault_ks, VCT, "givenName", &holder)
                .await;

        let record: PendingPresentation = serde_json::from_value(json!({
            "id": "cov-pending-1",
            "verifier_did": "did:web:stranger.example",
            // The *real* stored id, not a placeholder. The consent is built by
            // mapping the requested claims onto the matched credential, so an
            // id that matches nothing yields an empty reveal set — which the
            // operation refuses as authorizing nothing.
            "requested": [{
                "credential_query_id": "membership",
                "credential_id": credential_id,
                "claims": ["givenName"]
            }],
            "purpose": "coverage",
            "query": {
                "dcql_query": {
                    "credentials": [{
                        "id": "membership",
                        "format": "dc+sd-jwt",
                        "meta": { "vct_values": [VCT] },
                        // The reveal set comes from the *query's* claim paths,
                        // not from `requested` — a query that names no claims
                        // discloses nothing, and the operation refuses an empty
                        // reveal set as authorizing nothing.
                        "claims": [{ "path": ["givenName"] }]
                    }]
                },
                "nonce": "n-1",
                "purpose": "coverage"
            },
            "status": "pending",
            "created_at": "2026-06-12T00:00:00Z",
            "expires_at": "2126-06-12T00:00:00Z"
        }))
        .expect("pending record deserialises");
        let id = defer_presentation(
            &state.vault_ks,
            "cov-thread-1",
            &record.verifier_did,
            record.requested,
            &record.query,
            crate::clock::now(),
        )
        .await
        .expect("seed the deferral")
        .id;

        ok(
            &state,
            vta_sdk::protocols::credential_exchange::PENDING_APPROVE,
            json!({ "id": id }),
        )
        .await;
    }

    /// The runtime service-management read paths.
    ///
    /// Only the reads: `enable`/`update`/`disable`/`rollback` publish a new
    /// WebVH LogEntry and run a live DIDComm handshake against the running
    /// service, so their success path needs the mediator-backed harness rather
    /// than this fixture. Covering the reads is what the gate can see today.
    #[tokio::test]
    async fn services_read_paths() {
        let (state, _dir) = build_signing_test_app_state().await;
        ok(&state, t::TASK_SERVICES_LIST_1_1, json!({})).await;
        ok(
            &state,
            t::TASK_SERVICES_GET_1_1,
            json!({ "service": "rest" }),
        )
        .await;
        // Drain is DIDComm-only and empty here; an empty list is still a
        // response shape, and an empty one is the shape most likely to be got
        // wrong (`[]` against absent).
        ok(&state, t::TASK_SERVICES_DRAIN_LIST_1_1, json!({})).await;
    }

    /// The webvh read paths that need no hosting server.
    ///
    /// `dids/{create,delete,register-with-server,rotate-keys}`, every
    /// `servers/*` task, and — less obviously — every `agent-name/*` task
    /// reach out to or require a hosting server, so their success paths belong
    /// with the stub-host tests rather than here.
    #[tokio::test]
    async fn webvh_read_paths() {
        let (state, _dir) = build_signing_test_app_state().await;

        // Seed a webvh record. Agent names are keyed on one, and the VTA's own
        // `did:key` is not — it is a self-resolving signing identity, not a
        // hosted DID. Seeding also makes `dids/list` answer with content rather
        // than an empty array, which is the more interesting response shape.
        let did = "did:webvh:example.com:coverage";
        let record = vta_sdk::webvh::WebvhDidRecord {
            did: did.to_string(),
            server_id: "serverless".into(),
            mnemonic: "coverage-slot".into(),
            scid: "scid-coverage".into(),
            context_id: "cov-webvh".into(),
            portable: false,
            log_entry_count: 1,
            pre_rotation_count: 0,
            next_fragment_id: 1,
            created_at: affinidi_time::now(),
            updated_at: affinidi_time::now(),
        };
        crate::webvh_store::store_did(&state.webvh_ks, &record)
            .await
            .expect("seed the webvh record");

        ok(&state, t::TASK_VTA_DIDS_LIST_0_1, json!({})).await;

        // `agent-name/*` is deliberately NOT covered here, and the reason is
        // not obvious: the names are local records, but every one of those
        // tasks refuses a **serverless** DID ("agent names require a hosted
        // DID"). A seeded record is serverless unless a hosting server is
        // registered, so covering them means standing up the stub host — which
        // is where the rest of the webvh write paths already live.
        let _ = did;
    }

    /// The DID-template family: the operator surface that every
    /// provision-integration flow renders from.
    #[tokio::test]
    async fn did_templates_lifecycle() {
        let (state, _dir) = build_signing_test_app_state().await;
        a_context(&state, "cov-templates").await;

        // A minimal template. `document` is the DID-document shape with
        // `{TOKEN}` placeholders the renderer fills; `requiredVars` is what the
        // renderer will insist on, so keeping it to one keeps `render` honest
        // without making the fixture about template authoring.
        let template = json!({
            "schemaVersion": 1,
            "name": "cov-template",
            "kind": "app",
            "requiredVars": ["LABEL"],
            // `document.id` must be the `{DID}` placeholder: the renderer
            // fills it with the DID it mints, and a template that hardcoded an
            // id would mint every integration the same identity.
            "document": {
                "id": "{DID}",
                "service": [{ "id": "#cov", "type": "VTARest", "serviceEndpoint": "{LABEL}" }],
            },
        });

        ok(
            &state,
            t::TASK_DID_TEMPLATES_CREATE_3_1,
            json!({ "contextId": "cov-templates", "template": template }),
        )
        .await;
        ok(
            &state,
            t::TASK_DID_TEMPLATES_LIST_3_1,
            json!({ "contextId": "cov-templates" }),
        )
        .await;
        ok(
            &state,
            t::TASK_DID_TEMPLATES_GET_3_1,
            json!({ "contextId": "cov-templates", "name": "cov-template" }),
        )
        .await;

        let mut updated = template.clone();
        updated["description"] = json!("renamed");
        ok(
            &state,
            t::TASK_DID_TEMPLATES_UPDATE_3_1,
            json!({ "contextId": "cov-templates", "name": "cov-template", "template": updated }),
        )
        .await;
        ok(
            &state,
            t::TASK_DID_TEMPLATES_RENDER_2_0,
            json!({
                "contextId": "cov-templates",
                "name": "cov-template",
                // `DID` is a reserved var, not a template bug: `create`
                // requires `document.id` to be the `{DID}` placeholder, and the
                // caller supplies the minted DID at render time.
                "vars": { "LABEL": "https://cov.example", "DID": "did:key:z6MkCovRender" },
            }),
        )
        .await;
        ok(
            &state,
            t::TASK_DID_TEMPLATES_DELETE_2_0,
            json!({ "contextId": "cov-templates", "name": "cov-template" }),
        )
        .await;
    }

    /// The policy family. `upsert` is `0.2` and `get`/`delete` are `0.1`, which
    /// is why they are covered together rather than by version.
    #[tokio::test]
    async fn policy_lifecycle() {
        let (state, _dir) = build_signing_test_app_state().await;
        a_context(&state, "cov-policy").await;

        let created = ok(
            &state,
            t::TASK_POLICY_UPSERT_0_3,
            json!({
                "name": "cov-policy",
                // The smallest Rego module that loads: a package and one rule.
                "module": "package vta.cov\n\ndefault allow := false\n",
            }),
        )
        .await;
        let id = created["policy"]["id"]
            .as_str()
            .or_else(|| created["id"].as_str())
            .unwrap_or_else(|| panic!("upsert must name the policy it stored: {created}"))
            .to_owned();

        ok(&state, t::TASK_POLICY_LIST_0_3, json!({})).await;
        ok(&state, t::TASK_POLICY_GET_0_1, json!({ "id": id })).await;
        ok(
            &state,
            t::TASK_POLICY_DELETE_0_1,
            json!({ "id": id, "reason": "coverage" }),
        )
        .await;
    }

    /// The context family's read and write paths.
    #[tokio::test]
    async fn contexts_lifecycle() {
        let (state, _dir) = build_signing_test_app_state().await;
        a_context(&state, "cov-contexts").await;
        ok(&state, t::TASK_CONTEXTS_LIST_1_0, json!({})).await;
        ok(
            &state,
            t::TASK_CONTEXTS_GET_1_0,
            json!({ "id": "cov-contexts" }),
        )
        .await;
        ok(
            &state,
            t::TASK_CONTEXTS_UPDATE_1_0,
            json!({ "id": "cov-contexts", "name": "renamed" }),
        )
        .await;
        // A sub-context, so the preview below actually emits `subContexts`.
        //
        // Without one the member is empty, `skip_serializing_if` keeps it off
        // the wire, and the response gate validates a document that never
        // carries the thing this coverage is here to check. A member that is
        // only ever absent is not covered by a test that passes.
        ok(
            &state,
            t::TASK_CONTEXTS_CREATE_1_0,
            json!({ "id": "sub", "name": "sub", "parent": "cov-contexts" }),
        )
        .await;
        // Preview before delete: the pair exists so an operator can see what a
        // delete would take with it, so cover them in that order.
        let preview = ok(
            &state,
            t::TASK_CONTEXTS_PREVIEW_DELETE_2_0,
            json!({ "id": "cov-contexts" }),
        )
        .await;
        // The gate above validated this document against the published
        // schema. That is only evidence about `subContexts` if `subContexts`
        // was in it — an omitted member validates perfectly against a schema
        // that has never heard of it, which is exactly how a response gate
        // reports a route as conforming while telling you nothing.
        assert_eq!(
            preview["subContexts"],
            json!(["cov-contexts/sub"]),
            "the preview must name the subtree on the wire, camelCase: {preview}"
        );
        // `force`, because the subtree is no longer empty — which is the
        // refusal the preview above exists to warn about.
        ok(
            &state,
            t::TASK_CONTEXTS_DELETE_1_2,
            json!({ "id": "cov-contexts", "force": true }),
        )
        .await;
    }

    /// `vta/contexts/delete:notEmpty` reaches the wire.
    ///
    /// The specification requires a conforming consumer to answer this code
    /// when a context still holds something and `force` is absent. It answered
    /// the framework's `malformedRequest` instead — which says the request was
    /// wrong, when it was well-formed, understood, and refused for what the
    /// context holds. A consumer could separate the two only by matching on
    /// English.
    ///
    /// Asserted on the emitted document, not on the operations layer: the
    /// refusal being typed internally is not evidence that anything puts the
    /// declared code on the wire.
    #[tokio::test]
    async fn a_delete_without_force_answers_not_empty_on_the_wire() {
        let (state, _dir) = build_signing_test_app_state().await;
        a_context(&state, "cov-notempty").await;
        ok(
            &state,
            t::TASK_CONTEXTS_CREATE_1_0,
            json!({ "id": "sub", "name": "sub", "parent": "cov-notempty" }),
        )
        .await;

        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        let body = signed_body(
            t::TASK_CONTEXTS_DELETE_1_2,
            &vta_did,
            json!({ "id": "cov-notempty" }),
        );
        let outcome = super::dispatch_trust_task_core(
            &state,
            &crate::test_support::super_admin_claims(),
            &body,
            transport::TransportConfidentiality::HopByHop,
        )
        .await;
        let doc: Value = serde_json::from_slice(&outcome.body).expect("a response document");

        assert_eq!(
            doc["payload"]["code"], "vta/contexts/delete:notEmpty",
            "the specification names this code for this refusal: {doc}"
        );
        // The counts, so a consumer decides without parsing the message.
        assert_eq!(doc["payload"]["details"]["subContexts"], 1, "{doc}");

        // And the refusal left the subtree alone.
        let still = ok(
            &state,
            t::TASK_CONTEXTS_GET_1_0,
            json!({ "id": "cov-notempty/sub" }),
        )
        .await;
        assert_eq!(still["id"], "cov-notempty/sub");
    }

    /// `vta/contexts/delete:notFound` reaches the wire for a context that does
    /// not exist, typed rather than as a bare `taskFailed`.
    #[tokio::test]
    async fn a_delete_of_an_unknown_context_answers_not_found_on_the_wire() {
        let (state, _dir) = build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        let body = signed_body(
            t::TASK_CONTEXTS_DELETE_1_2,
            &vta_did,
            json!({ "id": "cov-never-created", "force": true }),
        );
        let outcome = super::dispatch_trust_task_core(
            &state,
            &crate::test_support::super_admin_claims(),
            &body,
            transport::TransportConfidentiality::HopByHop,
        )
        .await;
        let doc: Value = serde_json::from_slice(&outcome.body).expect("a response document");
        assert_eq!(
            doc["payload"]["code"], "vta/contexts/delete:notFound",
            "the specification names this code for this refusal: {doc}"
        );
    }

    /// Plant a `did:webvh` record in `context` published on `server_id`, and
    /// give the state a resolver so the deletion takes the full webvh path.
    #[cfg(feature = "webvh")]
    async fn a_hosted_did(
        state: &mut crate::server::AppState,
        context: &str,
        server_id: &str,
    ) -> String {
        if state.did_resolver.is_none() {
            state.did_resolver = Some(
                affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
                    affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default()
                        .build(),
                )
                .await
                .expect("resolver"),
            );
        }
        let did = format!(
            "did:webvh:QmGone:host.example:{}",
            context.replace('/', ":")
        );
        let now = clock::now();
        crate::webvh_store::store_did(
            &state.webvh_ks,
            &vta_sdk::webvh::WebvhDidRecord {
                did: did.clone(),
                server_id: server_id.to_string(),
                mnemonic: format!("{context}-slot"),
                scid: "QmGone".to_string(),
                context_id: context.to_string(),
                portable: false,
                log_entry_count: 1,
                pre_rotation_count: 0,
                next_fragment_id: 2,
                created_at: now,
                updated_at: now,
            },
        )
        .await
        .expect("plant the DID record");
        did
    }

    /// Dispatch as a super-admin and return the whole response document.
    #[cfg(feature = "webvh")]
    async fn answer(state: &crate::server::AppState, uri: &str, payload: Value) -> Value {
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        let outcome = super::dispatch_trust_task_core(
            state,
            &crate::test_support::super_admin_claims(),
            &signed_body(uri, &vta_did, payload),
            transport::TransportConfidentiality::HopByHop,
        )
        .await;
        serde_json::from_slice(&outcome.body).expect("a response document")
    }

    /// The deletion that used to be stuck: a context whose DID's hosting
    /// server is no longer registered. 1.1 refuses with `hostCleanupFailed`, naming the DID and deleting
    /// nothing, so the operator can wait or abandon.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn a_gone_host_refuses_1_1_with_host_cleanup_failed_and_deletes_nothing() {
        let (mut state, _dir) = build_signing_test_app_state().await;
        a_context(&state, "gone-host").await;
        let did = a_hosted_did(&mut state, "gone-host", "decommissioned").await;

        let doc = answer(
            &state,
            t::TASK_CONTEXTS_DELETE_1_2,
            json!({ "id": "gone-host", "force": true }),
        )
        .await;
        assert_eq!(
            doc["payload"]["code"], "vta/contexts/delete:hostCleanupFailed",
            "{doc}"
        );
        let failures = &doc["payload"]["details"]["hostCleanupFailures"];
        assert_eq!(failures[0]["did"], did, "{doc}");
        assert_eq!(failures[0]["server"], "decommissioned", "{doc}");
        assert!(
            failures[0]["reason"]
                .as_str()
                .is_some_and(|r| r.contains("no longer registered")),
            "{doc}"
        );

        // Nothing local went: the context and the DID record that could still
        // remove the host copy are both there for a retry.
        ok(
            &state,
            t::TASK_CONTEXTS_GET_1_0,
            json!({ "id": "gone-host" }),
        )
        .await;
        assert!(
            crate::webvh_store::get_did(&state.webvh_ks, &did)
                .await
                .expect("read")
                .is_some(),
            "the DID record must survive a refusal"
        );
    }

    /// `abandonHostCopies` completes the deletion the refusal above stopped,
    /// and names the abandoned copy in `daemonCleanupErrors`.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn abandon_host_copies_completes_the_deletion_and_reports_the_orphan() {
        let (mut state, _dir) = build_signing_test_app_state().await;
        a_context(&state, "abandon").await;
        let did = a_hosted_did(&mut state, "abandon", "decommissioned").await;

        let payload = ok(
            &state,
            t::TASK_CONTEXTS_DELETE_1_2,
            json!({ "id": "abandon", "force": true, "abandonHostCopies": true }),
        )
        .await;
        assert_eq!(payload["deleted"], true, "{payload}");
        let orphans = payload["daemonCleanupErrors"]
            .as_array()
            .expect("the abandoned copy is reported");
        assert_eq!(orphans.len(), 1, "{payload}");
        assert!(
            orphans[0].as_str().is_some_and(|o| o.starts_with(&did)),
            "{payload}"
        );

        let gone = answer(&state, t::TASK_CONTEXTS_GET_1_0, json!({ "id": "abandon" })).await;
        assert_eq!(
            gone["payload"]["code"], "vta/contexts/get:notFound",
            "{gone}"
        );
        assert!(
            crate::webvh_store::get_did(&state.webvh_ks, &did)
                .await
                .expect("read")
                .is_none(),
            "the DID record goes with the context"
        );
    }

    /// A registered host that cannot be reached is unconfirmed too, and is
    /// found within the settle budget rather than one reply timeout per DID.
    /// The server's DID is a `did:key` with no services, so the VTA has no
    /// transport to it — the same answer an offline host gives, without a
    /// network.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn an_unreachable_registered_host_is_unconfirmed_and_answered_promptly() {
        let (mut state, _dir) = build_signing_test_app_state().await;
        a_context(&state, "unreachable").await;
        let now = clock::now();
        crate::webvh_store::store_server(
            &state.webvh_ks,
            &vta_sdk::webvh::WebvhServerRecord {
                id: "dark".into(),
                did: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".into(),
                label: None,
                created_at: now,
                updated_at: now,
            },
        )
        .await
        .expect("register the server");
        let did = a_hosted_did(&mut state, "unreachable", "dark").await;

        let started = std::time::Instant::now();
        let doc = answer(
            &state,
            t::TASK_CONTEXTS_DELETE_1_2,
            json!({ "id": "unreachable", "force": true }),
        )
        .await;
        assert!(
            started.elapsed() < crate::operations::contexts::HOST_SETTLE_BUDGET,
            "a host with no transport must not wait out the budget"
        );
        assert_eq!(
            doc["payload"]["code"], "vta/contexts/delete:hostCleanupFailed",
            "{doc}"
        );
        assert_eq!(
            doc["payload"]["details"]["hostCleanupFailures"][0]["did"],
            did
        );
        assert_eq!(
            doc["payload"]["details"]["hostCleanupFailures"][0]["server"],
            "dark"
        );
    }

    /// Every id-taking task in the contexts family answers its own
    /// `<task>:notFound`, and says nothing about whether the id exists.
    ///
    /// The family declares eight extended codes and emitted none of them:
    /// an unreachable id rode out as the framework's `taskFailed` (or, for an
    /// id outside the caller's scope, `permissionDenied` — which is the leak,
    /// not merely the wrong code). `vta/contexts/get` states the requirement
    /// plainly: "deliberately does not distinguish 'does not exist' from
    /// 'exists but not yours'".
    ///
    /// Asserted per task, because the code is per task: one handler emitting
    /// the right slug says nothing about the other four.
    #[tokio::test]
    async fn every_contexts_task_answers_its_own_not_found() {
        let (state, _dir) = build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");

        // A real context the caller is not scoped to, and an id that does not
        // exist. Both must come back identical.
        a_context(&state, "cov-real").await;

        let scoped = crate::test_support::admin_claims_for_context("cov-other");

        for (uri, slug, payload) in [
            (
                t::TASK_CONTEXTS_GET_1_0,
                "vta/contexts/get",
                json!({ "id": "PLACEHOLDER" }),
            ),
            (
                t::TASK_CONTEXTS_UPDATE_DID_1_2,
                "vta/contexts/update-did",
                json!({ "id": "PLACEHOLDER", "did": null }),
            ),
            (
                t::TASK_CONTEXTS_PREVIEW_DELETE_2_0,
                "vta/contexts/preview-delete",
                json!({ "id": "PLACEHOLDER" }),
            ),
            (
                t::TASK_CONTEXTS_DELETE_1_2,
                "vta/contexts/delete",
                json!({ "id": "PLACEHOLDER", "force": true }),
            ),
        ] {
            let mut codes = Vec::new();
            for id in ["cov-real", "cov-ghost"] {
                let mut p = payload.clone();
                p["id"] = json!(id);
                let body = signed_body(uri, &vta_did, p);
                let outcome = super::dispatch_trust_task_core(
                    &state,
                    &scoped,
                    &body,
                    transport::TransportConfidentiality::HopByHop,
                )
                .await;
                let doc: Value =
                    serde_json::from_slice(&outcome.body).expect("a response document");
                assert_eq!(
                    doc["payload"]["code"],
                    json!(format!("{slug}:notFound")),
                    "{uri} must answer its own notFound for `{id}`: {doc}"
                );
                codes.push(doc["payload"]["message"].clone());
            }
            // The real id and the absent one are answered identically — the
            // property the code exists for, not just the code itself.
            assert_eq!(
                codes[0], codes[1],
                "{uri} distinguishes a real id from an absent one, which is the leak"
            );
        }
    }

    /// The app-state key/value family, single and batch.
    #[tokio::test]
    async fn app_state_lifecycle() {
        let (state, _dir) = build_signing_test_app_state().await;
        a_context(&state, "cov-appstate").await;
        let base = json!({ "contextId": "cov-appstate", "namespace": "cov", "key": "k1" });

        let mut put = base.clone();
        put["value"] = json!({ "hello": "world" });
        ok(&state, t::TASK_VTA_APP_STATE_PUT_1_1, put).await;
        ok(&state, t::TASK_VTA_APP_STATE_GET_1_0, base.clone()).await;
        ok(
            &state,
            t::TASK_VTA_APP_STATE_LIST_1_1,
            json!({ "contextId": "cov-appstate", "includeValues": true }),
        )
        .await;
        ok(
            &state,
            t::TASK_VTA_APP_STATE_PUT_MANY_1_1,
            json!({
                "contextId": "cov-appstate",
                "namespace": "cov",
                // `writes`, not `entries` — and each write is a put payload
                // minus the context and namespace the batch supplies.
                "writes": [{ "key": "k2", "value": {"n": 1} }],
            }),
        )
        .await;
        ok(
            &state,
            t::TASK_VTA_APP_STATE_GET_MANY_1_0,
            json!({ "contextId": "cov-appstate", "namespace": "cov", "keys": ["k1", "k2"] }),
        )
        .await;
        ok(&state, t::TASK_VTA_APP_STATE_DELETE_1_0, base).await;
    }

    /// The agent-memory family.
    #[tokio::test]
    async fn memory_lifecycle() {
        let (state, _dir) = build_signing_test_app_state().await;
        a_context(&state, "cov-memory").await;
        // A memory read is held to the caller's stored entry's purposes, so the
        // caller has one (VTI-ACL-101).
        let admin = crate::test_support::super_admin_claims();
        crate::test_support::seed_acl_entry(&state.acl_ks, &admin.did, admin.role, Vec::new())
            .await;
        ok(
            &state,
            t::TASK_VTA_MEMORY_PUT_0_1,
            json!({ "contextId": "cov-memory", "key": "m1", "value": "remembered" }),
        )
        .await;
        ok(
            &state,
            t::TASK_VTA_MEMORY_LIST_0_1,
            json!({ "contextId": "cov-memory" }),
        )
        .await;
        ok(
            &state,
            t::TASK_VTA_MEMORY_DELETE_0_1,
            json!({ "contextId": "cov-memory", "key": "m1" }),
        )
        .await;
    }

    #[tokio::test]
    async fn keys_show_and_sign() {
        let (state, _dir) = build_signing_test_app_state().await;
        let key_id = a_key(&state, "coverage-show-sign").await;

        ok(&state, t::TASK_KEYS_SHOW_0_1, json!({ "keyId": key_id })).await;

        // The signing oracle. `payload` is base64url without padding, and the
        // maintainer signs those bytes verbatim.
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"coverage");
        ok(
            &state,
            t::TASK_KEYS_SIGN_0_1,
            json!({ "keyId": key_id, "payload": payload, "algorithm": "EdDSA" }),
        )
        .await;
    }

    /// An internal key is actually internal.
    ///
    /// This is the assertion whose absence let `pnm keys create --internal`
    /// lie. The CLI prints a non-recoverable-key warning, requires the operator
    /// to type "i understand this key cannot be recovered", and then called a
    /// client that built its wire body with `internal: None` hardcoded — so the
    /// operator was handed an ordinary seed-derived key that *is* in backups
    /// and *is* exportable, believing the opposite.
    ///
    /// It could not have worked even if the client had forwarded the flag:
    /// `keys/create/0.1` was `additionalProperties: false` with no `internal`
    /// member, so the dispatch spine rejected the document. The capability
    /// existed at both ends and was unreachable over the wire, which is what
    /// dtgwg-trust-tasks-tf#269 fixed.
    ///
    /// `origin` is the check that matters, and it is the one the CLI already
    /// makes: a maintainer that ignored the member returns `derived`, and that
    /// difference is the only reliable signal the request was honoured.
    #[tokio::test]
    async fn an_internal_key_is_actually_internal() {
        let (state, _dir) = build_signing_test_app_state().await;
        let p = ok(
            &state,
            t::TASK_KEYS_CREATE_0_1,
            // `keyId` is supplied by the caller now, as `keys/create/0.1`
            // publishes it. An internal key has no derivation path to be named
            // after, so this is the only name it can have.
            json!({
                "keyType": "ed25519",
                "internal": true,
                "keyId": "cov-unexportable",
                "label": "unexportable",
            }),
        )
        .await;
        let record = p.get("key").unwrap_or(&p);
        assert_eq!(
            record["keyId"], "cov-unexportable",
            "the caller's `keyId` must be honoured, not replaced: {p}"
        );
        assert_eq!(
            record["origin"], "internal",
            "the key must come back marked internal — a `derived` here is \
             exactly the silent downgrade the operator was warned about and \
             did not get: {p}"
        );
        // An internal key derives from no seed, and the shared `KeyRecord`
        // component says `derivationPath` is the path "the key was derived at,
        // when `origin` is `derived`", absent otherwise. This service instead
        // records the sentinel string `"internal"`, with a comment saying it
        // "names the origin instead, so a reader cannot mistake it for
        // something re-derivable" — reasoning that predates `origin` gaining
        // an `internal` value (dtgwg-trust-tasks-tf#269), which now carries
        // that fact properly.
        //
        // Asserted as-is rather than fixed here: making `KeyRecord`'s
        // `derivation_path` an `Option` touches 84 construction sites and is
        // its own change. Worth knowing that the response-conformance gate
        // cannot catch this — the schema types the member `string`, so a
        // sentinel validates cleanly. It is a semantic divergence, and only a
        // reader notices.
        assert_eq!(
            record["derivationPath"], "internal",
            "the sentinel is the current behaviour; when `derivationPath` \
             becomes optional this should assert absence instead: {p}"
        );
    }

    /// A create with no `derivationPath` succeeds.
    ///
    /// The spec says "omitting it leaves the choice to the custodian", and the
    /// operation layer has always auto-derived from the context. Only the wire
    /// type disagreed, so a conforming client that omitted it got
    /// `malformedRequest` — and the SDK hid that by sending `""`.
    #[tokio::test]
    async fn a_create_without_a_derivation_path_succeeds() {
        let (state, _dir) = build_signing_test_app_state().await;
        // The context has to exist: with no path *and* no context there is
        // nothing for the custodian to derive from, which the operation layer
        // refuses on its own terms. Creating it also covers
        // `vta/contexts/create/1.0`.
        ok(
            &state,
            t::TASK_CONTEXTS_CREATE_1_0,
            json!({ "id": "coverage-ctx", "name": "Coverage" }),
        )
        .await;
        ok(
            &state,
            t::TASK_KEYS_CREATE_0_1,
            json!({ "keyType": "ed25519", "contextId": "coverage-ctx" }),
        )
        .await;
    }

    #[tokio::test]
    async fn keys_rename_then_revoke() {
        let (state, _dir) = build_signing_test_app_state().await;
        let key_id = a_key(&state, "coverage-rename").await;

        // `newKeyId` is an identifier, not a path — `/` is rejected, and the
        // key id defaults to the derivation path, so it cannot be reused here.
        let renamed = "coverage-renamed-key".to_string();
        ok(
            &state,
            t::TASK_KEYS_RENAME_0_1,
            json!({ "keyId": key_id, "newKeyId": renamed }),
        )
        .await;

        // Revoke last: it is terminal, and revoking under the new id also
        // proves the rename took on the record rather than only in the reply.
        ok(
            &state,
            t::TASK_KEYS_REVOKE_0_1,
            json!({ "keyId": renamed, "reason": "coverage" }),
        )
        .await;
    }
}

/// Over DIDComm the transport sender is a claim: a Trust Task document is
/// accepted only when its own proof, its `issuer` and that sender are one DID.
#[cfg(all(test, feature = "didcomm"))]
mod didcomm_sender_binding {
    use super::*;
    use affinidi_tdk::secrets_resolver::secrets::Secret;

    struct Party {
        did: String,
        secret: Secret,
    }

    fn party(seed: u8) -> Party {
        let mut secret = Secret::generate_ed25519(None, Some(&[seed; 32]));
        let mb = secret.get_public_keymultibase().unwrap();
        let did = format!("did:key:{mb}");
        secret.id = format!("{did}#{mb}");
        Party { did, secret }
    }

    async fn document(issuer: &str, signer: Option<&Party>, vta_did: &str) -> Vec<u8> {
        let mut doc = serde_json::json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": vta_sdk::trust_tasks::TASK_CONTEXTS_LIST_1_0,
            "issuer": issuer,
            "recipient": vta_did,
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": {},
        });
        if let Some(signer) = signer {
            let proof = affinidi_data_integrity::DataIntegrityProof::sign(
                &doc,
                &signer.secret,
                affinidi_data_integrity::SignOptions::new(),
            )
            .await
            .unwrap();
            doc["proof"] = serde_json::to_value(proof).unwrap();
        }
        serde_json::to_vec(&doc).unwrap()
    }

    async fn setup() -> (AppState, tempfile::TempDir, Party, Party, String) {
        let (state, dir) = crate::test_support::build_signing_test_app_state().await;
        let victim = party(0x71);
        let attacker = party(0x72);
        crate::acl::store_acl_entry(
            &state.acl_ks,
            &crate::acl::AclEntry::new(&victim.did, crate::acl::Role::Admin, "test"),
        )
        .await
        .unwrap();
        let vta_did = state.config.read().await.vta_did.clone().unwrap();
        (state, dir, victim, attacker, vta_did)
    }

    async fn over_didcomm(state: &AppState, sender: &str, body: &[u8]) -> Value {
        let outcome = accept_from_proven_sender(
            state,
            sender,
            body,
            transport::TransportConfidentiality::EndToEnd,
        )
        .await;
        serde_json::from_slice(&outcome.body).unwrap_or(Value::Null)
    }

    fn code(reply: &Value) -> Option<&str> {
        reply.pointer("/payload/code").and_then(Value::as_str)
    }

    /// #1949: a `#response` no waiter claimed is dropped in silence — it is a
    /// reply by its type, so dispatching it answered a peer that asked for
    /// nothing with an error.
    #[tokio::test]
    async fn a_response_with_no_waiter_is_dropped_not_answered() {
        let (state, _dir, victim, _attacker, _vta_did) = setup().await;
        let body = serde_json::to_vec(&serde_json::json!({
            "id": "urn:uuid:stray",
            "type": "https://trusttasks.org/spec/messaging/message/status/0.2#response",
            "threadId": "urn:uuid:long-gone",
            "payload": {},
        }))
        .unwrap();
        let outcome = accept_from_proven_sender(
            &state,
            &victim.did,
            &body,
            transport::TransportConfidentiality::EndToEnd,
        )
        .await;
        assert!(
            outcome.body.is_empty(),
            "{}",
            String::from_utf8_lossy(&outcome.body)
        );
    }

    /// #2663 (VTI-TRN-074): a mediator answers every `messaging/wake/request`
    /// with the same empty `#response`. Nothing waits on it, and it is dropped
    /// in silence like any reply no waiter claimed.
    #[tokio::test]
    async fn a_wake_request_response_is_dropped_in_silence() {
        let (state, _dir, victim, _attacker, _vta_did) = setup().await;
        let body = serde_json::to_vec(&serde_json::json!({
            "id": "urn:uuid:wake-response",
            "type": format!(
                "{}#response",
                <vti_specs::messaging::wake::request::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI
            ),
            "threadId": "urn:uuid:wake-request",
            "payload": {},
        }))
        .unwrap();
        let outcome = accept_from_proven_sender(
            &state,
            &victim.did,
            &body,
            transport::TransportConfidentiality::EndToEnd,
        )
        .await;
        assert!(
            outcome.body.is_empty(),
            "{}",
            String::from_utf8_lossy(&outcome.body)
        );
    }

    /// #2663: a mediator that predates `messaging/wake/request` refuses it with
    /// a `trust-task-error`. That refusal, signed by the mediator, is consumed
    /// quietly and answered with nothing; the device collects on its next
    /// connection, as before.
    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn an_older_mediators_wake_refusal_is_consumed_quietly() {
        use crate::messaging::mediator_wake::{WakeSend, send_once};
        let (state, _dir, _victim, attacker, vta_did) = setup().await;
        // A mediator no other test asks: the record is the process's.
        let mediator = party(0x7A);
        let ask = |id: &'static str| send_once(&state, "did:example:addressee", &mediator.did, id);
        // Claimed; no session in a unit test, so nothing is sent.
        assert_eq!(ask("stored-id-refusal-1").await, WakeSend::NoMessaging);

        let error = |issuer: &str, payload: Value| {
            serde_json::json!({
                "id": "urn:uuid:wake-refusal",
                "type": framework_error_type_uri().to_string(),
                "issuer": issuer,
                "recipient": vta_did,
                "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
                "threadId": "urn:uuid:wake-request",
                "payload": payload,
            })
        };
        let not_served = serde_json::json!({ "code": "unsupportedType", "message": "not served" });
        let refusal = |issuer: &str| error(issuer, not_served.clone());
        let signed_by = |mut doc: Value, signer: Party| async move {
            let proof = affinidi_data_integrity::DataIntegrityProof::sign(
                &doc,
                &signer.secret,
                affinidi_data_integrity::SignOptions::new(),
            )
            .await
            .unwrap();
            doc["proof"] = serde_json::to_value(proof).unwrap();
            doc
        };
        let receive = |doc: Value| {
            let (state, sender) = (&state, &mediator.did);
            async move {
                accept_from_proven_sender(
                    state,
                    sender,
                    &serde_json::to_vec(&doc).unwrap(),
                    transport::TransportConfidentiality::EndToEnd,
                )
                .await
                .body
            }
        };

        // A refusal the mediator did not sign is not answered, and changes
        // nothing: the mediator is asked for the next message.
        assert!(receive(refusal(&mediator.did)).await.is_empty());
        assert_eq!(ask("stored-id-refusal-2").await, WakeSend::NoMessaging);
        let anothers = signed_by(refusal(&attacker.did), attacker).await;
        assert!(receive(anothers).await.is_empty());
        assert_eq!(ask("stored-id-refusal-3").await, WakeSend::NoMessaging);

        // Nor does a signed one that does not say the task is not served.
        for (id, payload) in [
            (
                "stored-id-refusal-4",
                serde_json::json!({ "code": "unavailable", "message": "busy", "retryable": true }),
            ),
            (
                "stored-id-refusal-5",
                serde_json::json!({ "code": "unavailable", "message": "busy" }),
            ),
            (
                "stored-id-refusal-6",
                serde_json::json!({
                    "code": "unsupportedType", "message": "not yet", "retryable": true,
                }),
            ),
            (
                "stored-id-refusal-7",
                serde_json::json!({ "code": "permissionDenied", "message": "not this one" }),
            ),
        ] {
            let other = signed_by(error(&mediator.did, payload), party(0x7A)).await;
            assert!(receive(other).await.is_empty());
            assert_eq!(ask(id).await, WakeSend::NoMessaging, "{id}");
        }

        // The same refusal, of a request this VTA waits on, is that request's
        // answer and says nothing about waking.
        let mut waiting = state
            .pending_replies
            .register("urn:uuid:another-request", &mediator.did);
        let mut answer = refusal(&mediator.did);
        answer["threadId"] = "urn:uuid:another-request".into();
        assert!(
            receive(signed_by(answer, party(0x7A)).await)
                .await
                .is_empty()
        );
        assert!(waiting.try_recv().is_ok(), "it was delivered");
        assert_eq!(ask("stored-id-refusal-8").await, WakeSend::NoMessaging);

        let signed = signed_by(refusal(&mediator.did), party(0x7A)).await;
        assert!(receive(signed).await.is_empty());
        assert_eq!(ask("stored-id-refusal-9").await, WakeSend::NotAsked);
    }

    /// `vta/dids/_shared/0.7` §21.5 item 7: an error from a sender that
    /// publishes an Ed25519 and an ML-DSA key counts as signed only with a proof
    /// under each. With one of the two it verifies, and still counts as unsigned.
    #[cfg(any(feature = "didcomm", feature = "tsp", feature = "hcp"))]
    #[tokio::test]
    async fn an_error_counts_as_signed_only_with_every_published_proof() {
        use vta_sdk::did_peer::{PqSignatureLevel, mint_pq_client_peer_with, pq_client_holder_key};
        let (state, _dir, _victim, attacker, vta_did) = setup().await;
        for level in [PqSignatureLevel::MlDsa65, PqSignatureLevel::MlDsa87] {
            let peer = mint_pq_client_peer_with(None, level, false).unwrap();
            let holder = pq_client_holder_key(&peer).unwrap();
            let signed = async |recipient: Option<&str>| {
                let mut doc = TrustTask::new(
                    "urn:uuid:an-error".to_string(),
                    framework_error_type_uri(),
                    serde_json::json!({ "code": "permissionDenied", "message": "no" }),
                );
                doc.issuer = Some(peer.did.clone());
                doc.recipient = recipient.map(str::to_owned);
                doc.issued_at = Some(trust_tasks_rs::issued_at_now());
                doc.thread_id = Some("urn:uuid:a-request".to_string());
                vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &holder)
                    .await
                    .unwrap();
                serde_json::to_value(&doc).unwrap()
            };
            let counts = async |doc: &Value| error_is_proven(&state, &peer.did, doc).await;

            let full = signed(Some(&vta_did)).await;
            assert_eq!(full["proof"].as_array().map(Vec::len), Some(2));
            assert!(counts(&full).await, "{level:?}: both proofs");
            for keep in [0, 1] {
                let mut one = full.clone();
                let proof = full["proof"][keep].clone();
                one["proof"] = proof;
                let doc = TrustTask::<Value>::deserialize(&one).unwrap();
                assert_eq!(
                    verified_issuer(&state, &one, &doc).await.as_deref(),
                    Some(peer.did.as_str()),
                    "{level:?}: the one proof verifies"
                );
                assert!(!counts(&one).await, "{level:?}: only proof {keep}");
            }

            assert!(counts(&signed(None).await).await, "no recipient named");
            assert!(
                !counts(&signed(Some(&attacker.did)).await).await,
                "for another recipient"
            );
        }
    }

    fn public_task(issuer: &str, vta_did: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": vta_sdk::trust_tasks::TASK_ATTESTATION_STATUS_0_1,
            "issuer": issuer,
            "recipient": vta_did,
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": {},
        }))
        .unwrap()
    }

    fn assert_unavailable(reply: &Value) {
        assert_eq!(code(reply), Some("unavailable"), "{reply}");
        assert_eq!(
            reply.pointer("/payload/retryable"),
            Some(&Value::Bool(true))
        );
        assert!(
            reply.pointer("/payload/retryAfter").is_some(),
            "a refusal names when to come back: {reply}"
        );
    }

    /// VTI-TRN-029 over DIDComm / TSP: a client with an ACL entry is bounded by
    /// the operation budget, and a sender without standing by the separate
    /// unauthenticated budget, which never spends the clients'. A client's
    /// refusal is a retryable `unavailable`, sent before the task runs.
    #[tokio::test]
    async fn clients_and_strangers_are_bounded_separately() {
        let (mut state, _dir, victim, attacker, vta_did) = setup().await;
        let mut server = vta_config::ServerConfig::default();
        server.operation_rate_limit_per_sec = Some(1);
        server.operation_rate_limit_unauthenticated_per_sec = Some(1);
        state.operation_budget =
            std::sync::Arc::new(operation_budget::OperationBudget::with_clock(
                &server,
                operation_budget::BudgetClock::manual(),
            ));

        // A stranger's refusals are charged to the unauthenticated budget: its
        // burst (raised to the heaviest weight, 10) is answered, then dropped
        // with no reply, so a flood does not cost a signature per message.
        for i in 0..10 {
            let body = document(&attacker.did, Some(&attacker), &vta_did).await;
            let reply = over_didcomm(&state, &attacker.did, &body).await;
            assert_eq!(
                code(&reply),
                Some("permissionDenied"),
                "refusal {i}: {reply}"
            );
        }
        let body = document(&attacker.did, Some(&attacker), &vta_did).await;
        assert_eq!(
            over_didcomm(&state, &attacker.did, &body).await,
            Value::Null
        );
        // The budget is shared by everything without standing: a public task
        // is dropped too.
        assert_eq!(
            over_didcomm(&state, &attacker.did, &public_task(&attacker.did, &vta_did)).await,
            Value::Null
        );
        // None of that spent the client's budget.
        for i in 0..10 {
            let body = document(&victim.did, Some(&victim), &vta_did).await;
            let reply = over_didcomm(&state, &victim.did, &body).await;
            assert_ne!(code(&reply), Some("unavailable"), "request {i}: {reply}");
        }
        let body = document(&victim.did, Some(&victim), &vta_did).await;
        assert_unavailable(&over_didcomm(&state, &victim.did, &body).await);
    }

    /// The login steps reach a DIDComm / TSP peer with no standing yet, and
    /// these transports have no per-IP limiter: they draw on the
    /// unauthenticated budget (VTI-TRN-029).
    #[tokio::test]
    async fn login_steps_from_a_peer_draw_on_the_unauthenticated_budget() {
        let (mut state, _dir, victim, _attacker, vta_did) = setup().await;
        let mut server = vta_config::ServerConfig::default();
        server.operation_rate_limit_unauthenticated_per_sec = Some(1);
        state.operation_budget =
            std::sync::Arc::new(operation_budget::OperationBudget::with_clock(
                &server,
                operation_budget::BudgetClock::manual(),
            ));
        let challenge = || {
            serde_json::to_vec(&serde_json::json!({
                "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                "type": vta_sdk::trust_tasks::TASK_AUTH_CHALLENGE_0_1,
                "issuer": victim.did,
                "recipient": vta_did,
                "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
                "payload": { "subject": victim.did },
            }))
            .unwrap()
        };
        for i in 0..10 {
            let out = dispatch_auth_family_from_peer(&state, &challenge()).await;
            let reply: Value = serde_json::from_slice(&out.body).unwrap_or(Value::Null);
            assert_ne!(code(&reply), Some("unavailable"), "challenge {i}: {reply}");
        }
        let out = dispatch_auth_family_from_peer(&state, &challenge()).await;
        assert!(
            out.body.is_empty(),
            "past the unauthenticated budget there is no reply: {}",
            String::from_utf8_lossy(&out.body)
        );
    }

    #[tokio::test]
    async fn an_unsigned_document_is_refused_whoever_the_sender_claims_to_be() {
        let (state, _dir, victim, _attacker, vta_did) = setup().await;
        let body = document(&victim.did, None, &vta_did).await;
        let reply = over_didcomm(&state, &victim.did, &body).await;
        assert_eq!(code(&reply), Some("proofRequired"), "{reply}");
    }

    /// The one exception, and a narrow one: a public task (proof OPTIONAL in its
    /// specification, read-only — see `every_public_task_is_proof_optional_and_
    /// read_only`) is not refused for want of a proof over DIDComm, because it is
    /// accepted unsigned over HTTPS and VTI-OPS-021 forbids the requirement to
    /// depend on the transport. (In a build without `tee` the task is then not
    /// dispatched; what this pins is only that the proof gate let it through.)
    #[tokio::test]
    async fn an_unsigned_public_task_is_not_refused_for_its_missing_proof() {
        let (state, _dir, victim, _attacker, vta_did) = setup().await;
        let body = serde_json::to_vec(&serde_json::json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": vta_sdk::trust_tasks::TASK_ATTESTATION_STATUS_0_1,
            "issuer": victim.did,
            "recipient": vta_did,
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": {},
        }))
        .unwrap();
        let reply = over_didcomm(&state, &victim.did, &body).await;
        assert_ne!(code(&reply), Some("proofRequired"), "{reply}");
        assert_ne!(code(&reply), Some("permissionDenied"), "{reply}");
    }

    /// The forged-sender shape: the sender claims the victim, the document is
    /// the attacker's own, properly signed.
    #[tokio::test]
    async fn a_document_signed_by_another_party_is_refused() {
        let (state, _dir, victim, attacker, vta_did) = setup().await;
        let body = document(&attacker.did, Some(&attacker), &vta_did).await;
        let reply = over_didcomm(&state, &victim.did, &body).await;
        assert_eq!(code(&reply), Some("identityMismatch"), "{reply}");
    }

    /// Claiming the victim as issuer without the victim's key fails the proof.
    #[tokio::test]
    async fn a_document_naming_the_victim_but_signed_by_the_attacker_is_refused() {
        let (state, _dir, victim, attacker, vta_did) = setup().await;
        let body = document(&victim.did, Some(&attacker), &vta_did).await;
        let reply = over_didcomm(&state, &victim.did, &body).await;
        assert_eq!(code(&reply), Some("proofInvalid"), "{reply}");
    }

    #[tokio::test]
    async fn a_document_bound_to_its_sender_is_dispatched() {
        let (state, _dir, victim, _attacker, vta_did) = setup().await;
        let body = document(&victim.did, Some(&victim), &vta_did).await;
        let reply = over_didcomm(&state, &victim.did, &body).await;
        assert!(
            code(&reply).is_none(),
            "a bound document must be served: {reply}"
        );
    }

    /// The spine refuses an issuer other than the authorised caller on every
    /// transport — here a caller authorised by a bearer token.
    #[tokio::test]
    async fn the_spine_refuses_an_issuer_other_than_the_caller() {
        let (state, _dir, victim, attacker, vta_did) = setup().await;
        let auth =
            crate::messaging::auth::auth_from_did(&victim.did, &state.acl_ks, &state.sessions_ks)
                .await
                .unwrap();
        let body = document(&attacker.did, Some(&attacker), &vta_did).await;
        let outcome = dispatch_trust_task_core(
            &state,
            &auth,
            &body,
            transport::TransportConfidentiality::HopByHop,
        )
        .await;
        let reply: Value = serde_json::from_slice(&outcome.body).unwrap();
        assert_eq!(code(&reply), Some("identityMismatch"), "{reply}");
    }
}

/// Keyring VTI-08: `vta/contexts/create/1.0` overflowed a tokio worker's stack
/// in a debug build. The spine's dispatch frame held a slot for every handler's
/// future (see `dispatch_typed`), so the success path needed over 1 MiB before
/// the handler ran; with the future built in `boxed_task` it fits in a fraction
/// of a default 2 MiB worker.
#[cfg(test)]
mod vti_08_stack {
    use serde_json::json;

    /// Well inside a default 2 MiB tokio worker, and below the more than 1 MiB the
    /// regression needed, so a return of it still fails here. 512 KiB fitted only a caller
    /// with no ACL entry, which no running VTA has: with the super admin's entry stored,
    /// the spine's gates read it, and a debug build of the whole workspace needs about
    /// 600 KiB with the Rust of late 2026. The pinned 1.95 (rust-toolchain.toml) lays
    /// debug frames out larger: on x86_64 it needs 768 – 896 KiB, which overflowed the
    /// 768 this was. 960 leaves it room and stays under the 1 MiB a regression needs.
    const STACK_KIB: usize = 960;

    /// A stack overflow aborts the process rather than failing a test, so the
    /// work runs in a child copy of this test binary and the parent reads its
    /// exit status.
    /// Runs `contexts/create` in a child on a worker of `kib` KiB.
    fn fits_in(kib: usize) -> std::process::Output {
        let exe = std::env::current_exe().expect("test binary");
        std::process::Command::new(exe)
            .args([
                "--exact",
                "trust_tasks::vti_08_stack::child_context_create",
                "--test-threads=1",
            ])
            .env("VTI_08_CHILD", kib.to_string())
            .output()
            .expect("run child")
    }

    #[test]
    fn vti_08_context_create_fits_well_inside_a_default_worker_stack() {
        let out = fits_in(STACK_KIB);
        if out.status.success() {
            return;
        }
        // How much this build does need, so a failure says whether it is the
        // >1 MiB regression or a compiler that lays frames out larger: debug
        // frame sizes move between Rust releases and targets.
        let needs = [896, 1024, 1280, 1536, 2048]
            .into_iter()
            .find(|&kib| fits_in(kib).status.success())
            .map_or_else(
                || "more than 2048 KiB".to_string(),
                |kib| format!("at most {kib} KiB"),
            );
        panic!(
            "contexts/create over the spine did not fit a {STACK_KIB} KiB stack (this build needs {needs}): {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn child_context_create() {
        let Some(kib) = std::env::var("VTI_08_CHILD")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
        else {
            return;
        };
        let worker = std::thread::Builder::new()
            .stack_size(kib * 1024)
            .spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime");
                rt.block_on(async {
                    let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
                    let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
                    let body = super::response_coverage::signed_body(
                        vta_sdk::trust_tasks::TASK_CONTEXTS_CREATE_1_0,
                        &vta_did,
                        json!({ "id": "vti08", "name": "VTI-08" }),
                    );
                    let out = super::dispatch_trust_task_core(
                        &state,
                        &crate::test_support::super_admin_claims(),
                        &body,
                        super::transport::TransportConfidentiality::EndToEnd,
                    )
                    .await;
                    assert!(out.status.is_success(), "contexts/create must succeed");
                });
            })
            .expect("spawn worker");
        assert!(worker.join().is_ok());
    }
}

/// Without the `hcp` feature no `hcp/*` task is served, discovered or admitted
/// (docs/05-design-notes/hcp.md §9.4).
#[cfg(all(test, not(feature = "hcp")))]
mod hcp_off {
    #[test]
    fn hcp_9_4_without_the_feature_discovery_lists_no_hcp_task() {
        assert!(
            super::dispatched_uris()
                .iter()
                .all(|u| !u.starts_with("https://trusttasks.org/spec/hcp/"))
        );
        for uri in vta_sdk::trust_tasks::HCP_URIS {
            assert!(super::class_for(uri).is_none(), "{uri}");
            assert!(super::KNOWN_FEATURE_GATED_URIS.contains(uri), "{uri}");
        }
    }
}
