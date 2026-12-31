//! Client SDK for a Verifiable Trust Community (VTC).
//!
//! The VTA SDK ([`vta_sdk`]) is the client for *VTAs*; this crate is the
//! equivalent for *VTCs*. It lets an operator or an integration drive a VTC's
//! member-facing and admin-facing surface: authenticate, list members
//! (the community roster), run the join ceremony, remove members, and manage
//! community policy.
//!
//! ## Two surfaces, and only one of them is a URL
//!
//! The VTC answers **holder verbs** — the applicant side of the join ceremony —
//! on a single document endpoint, routed by the document's own `type`. Those are
//! addressed to a community, not to a URL, so they travel over HTTPS, a mediated
//! DIDComm session or TSP without changing. Build the client with
//! `VtcClient::connect_didcomm` or `VtcClient::connect_tsp` (features
//! `didcomm` / `tsp`) and they go over the session; build it any other way and
//! they go over HTTPS.
//!
//! The **admin verbs** are split by what the VTC serves (#1641):
//!
//! - A community backup ([`VtcClient::export_backup`],
//!   [`VtcClient::import_backup`]) is the `backup/*` Trust Task family and goes
//!   **only over the session**: the VTC refuses it over HTTPS, where the
//!   password and the bundle would exist in plaintext wherever TLS terminates.
//! - Every other admin verb this client sends is a **signed Trust Task**: the
//!   roster, the join queue and its decisions, `members/{update,admin-remove,
//!   credentials}`, policy, the community's DID log, audit verification,
//!   vetter grants and endorsement revocation, the whole `acl/*` family
//!   ([`acl`]). It goes over the session when there is one, otherwise signed
//!   with the operator's own key ([`VtcClient::connect`] or
//!   [`VtcClient::with_key`]) and posted to `POST {base}/trust-tasks`. There is
//!   no bearer route behind any of them: a client with neither a session nor
//!   a key answers [`VtcError::NotAuthenticated`].
//! - The `git-ns/*` family ([`git_ns`]) is signed with the [`HolderKey`] the
//!   caller passes, and goes over the session when there is one — whose
//!   identity that key must be — otherwise posted to `POST {base}/trust-tasks`.
//!
//! The session transports are **delegated to `vta_sdk::client::VtaClient`**,
//! which already owns session setup, `thid` demultiplexing, retry under one
//! idempotency key and reply-proof verification. A second copy of that here
//! would be a second thing to keep correct.
//!
//! ## HTTPS replies are verified
//!
//! A reply over HTTPS is believed only if its proof checks out ([`ReplyRefusal`]
//! says how it can fail): every proof in it verifies, it was made with the
//! `authentication` key of **this client's own community DID** (not another
//! DID's), its `threadId` is the id of the document this client sent, and its
//! cryptosuite is one of [`ACCEPTED_SUITES`] (`eddsa-jcs-2022`, or a set with
//! `mldsa44-jcs-2024`, `mldsa65-jcs-2024` or `mldsa87-jcs-2024` in which every
//! member must verify). Anything else is [`VtcError::UnverifiedReply`], a
//! refusal rather than a degraded read, and an error reply that carries a proof
//! is held to the same rule so a forged refusal cannot steer a fallback. An
//! error reply with no proof (a proxy's page, the VTC's own rate limiter) is
//! [`VtcError::HttpStatus`]: its status, with a body no refusal reader parses.
//! A community whose DID document separates its keys by role (key level 2 or 3)
//! must have answered with its `operational` key (VTI-KEY-087, VTI-KEY-088), not
//! an `attestation` key. The DID is resolved through the SDK's resolver
//! ([`VtcClient::with_reply_resolver`] supplies another). Before this check
//! existed, **HTTPS replies were not verified**; the session transports always
//! were, by `VtaClient`.
//!
//! ## Any DID method can be the holder
//!
//! [`VtcClient::submit_join_as`] takes a [`HolderKey`] and so signs as any DID
//! method; [`VtcClient::submit_join`] is the `did:key` convenience wrapper over
//! it. Over a session the question does not arise at all — the envelope proves
//! the sender and the VTC never reads a document proof.
//!
//! This matters because a persona minted by a VTA is a `did:webvh`. A client
//! that could sign only as a `did:key` made every such holder borrow an identity
//! it does not otherwise use, and the borrowed one is the DID that would have
//! become the member.
//!
//! It is deliberately thin: authentication reuses
//! [`vta_sdk::auth_light::challenge_response_light`] (the challenge-response
//! flow is audience-agnostic — pass the VTC's URL and DID and the server binds
//! `aud` to itself), and the join wire types are re-exported from
//! [`vta_sdk::protocols::join_requests`]. Only the VTC-specific REST shapes
//! (member records, pagination) are defined here.
//!
//! ## Mount path
//!
//! A VTC mounts its API under a configurable base (default `/v1`). Pass the
//! **full** API base to [`VtcClient::connect`] / [`VtcClient::with_key`] —
//! e.g. `https://vtc.example.com/v1` — so both `/auth/*` and `/trust-tasks` resolve.
//!
//! ## A new verb is a document
//!
//! A verb this client adds is a signed Trust Task sent through
//! `VtcClient::document`, which picks the session or the document endpoint.
//! [`task`] holds the type URI of each verb, so the mapping is auditable
//! against the VTC's dispatcher in one read.
//!
//! ## Scope
//!
//! Authentication, the member roster, the admin join queue, removal, policy,
//! the vetting admin surface (vetter grants, automatic grants, branding and
//! statement withdrawals — what `cnm vetting` drives), audit-chain verification
//! and encrypted backup / restore (what `cnm audit` / `cnm backup` drive), and
//! the applicant side
//! of the join ceremony
//! ([`VtcClient::submit_join`] / [`VtcClient::submit_join_as`], which sign
//! their own document and need no token).

use serde::{Deserialize, Serialize};

/// Re-exported so a caller can name the holder key without also depending on
/// `vta-sdk` directly. A VTC client that has to reach past this crate for the
/// type its own method takes is a client with a seam in it.
pub use vta_sdk::trust_task_sign::HolderKey;

/// Round-trip budget for a holder verb sent over a session, in seconds.
///
/// A join submit is not a local read: the community evaluates its policy and,
/// on auto-admit, issues a VMC and a role VAC before it answers. The HTTPS path
/// inherits `reqwest`'s own timeout; this is the session path's equivalent, and
/// it exists at all because a call with no finite bound turns a community that
/// has stopped answering into a client that never returns.
#[cfg(feature = "didcomm")]
const SESSION_TIMEOUT_SECS: u64 = 60;

pub mod acl;
mod action_templates;
pub mod actions;
pub mod boards;
mod connect;
pub mod election_disclosure;
pub mod election_rules;
pub mod elections;
pub mod git_ns;
pub mod members;
mod reply;
pub mod rooms;
mod send;
pub mod signin;
pub mod step_up;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

pub use connect::SessionIdentity;
pub use reply::{ACCEPTED_SUITES, ReplyRefusal, UnsignedBody};
pub use send::{VtcTransport, supported_type_uris};

/// The Trust Task type URI of each admin verb this client sends as a signed
/// document.
///
/// Kept as one block so the mapping is auditable against the VTC's dispatcher
/// (`vtc-service/src/trust_tasks`) in a single read, rather than scattered as
/// string literals down the file.
pub mod task {
    pub const MEMBERS_LIST: &str = "https://trusttasks.org/spec/vtc/members/list/0.2";
    pub const MEMBERS_SHOW: &str = "https://trusttasks.org/spec/vtc/members/show/0.1";
    pub const MEMBERS_UPDATE: &str = "https://trusttasks.org/spec/vtc/members/update/0.1";
    pub const MEMBERS_ADMIN_REMOVE: &str =
        "https://trusttasks.org/spec/vtc/members/admin-remove/0.1";
    pub const JOIN_REQUESTS_LIST: &str = "https://trusttasks.org/spec/vtc/join-requests/list/0.2";
    pub const JOIN_REQUESTS_DECIDE: &str =
        "https://trusttasks.org/spec/vtc/join-requests/decide/0.1";
    pub const POLICY_LIST: &str = "https://trusttasks.org/spec/policy/list/0.3";
    pub const POLICY_GET: &str = "https://trusttasks.org/spec/policy/get/0.1";
    pub const POLICY_UPSERT: &str = "https://trusttasks.org/spec/policy/upsert/0.3";
    pub const POLICY_ACTIVATE: &str = "https://trusttasks.org/spec/policy/activate/0.1";
    pub const VETTING_VETTERS_GRANT: &str =
        "https://trusttasks.org/spec/vtc/vetting/vetters/grant/0.1";
    pub const VETTING_VETTERS_SHOW: &str =
        "https://trusttasks.org/spec/vtc/vetting/vetters/show/0.1";
    pub const ENDORSEMENTS_REVOKE: &str = "https://trusttasks.org/spec/vtc/endorsements/revoke/0.1";
    pub const ENDORSEMENTS_ISSUE: &str = "https://trusttasks.org/spec/vtc/endorsements/issue/0.1";
    pub const MEMBERS_RENEW: &str = "https://trusttasks.org/spec/vtc/members/renew/0.1";
    pub const MEMBERS_ROTATE_CHALLENGE: &str =
        "https://trusttasks.org/spec/vtc/members/rotate-challenge/0.1";
    pub const MEMBERS_ROTATE: &str = "https://trusttasks.org/spec/vtc/members/rotate/0.1";
    pub const MEMBERS_PERSONHOOD_REVOKE: &str =
        "https://trusttasks.org/spec/vtc/members/personhood/revoke/0.1";
    pub const RELATIONSHIPS_LIST: &str = "https://trusttasks.org/spec/vtc/relationships/list/0.3";
    pub const RELATIONSHIPS_PUBLISH: &str =
        "https://trusttasks.org/spec/vtc/relationships/publish/0.2";
    pub const RELATIONSHIPS_REVOKE: &str =
        "https://trusttasks.org/spec/vtc/relationships/revoke/0.2";
    pub const AUDIT_VERIFY: &str = "https://trusttasks.org/spec/audit/verify/0.1";
    pub const MEMBERS_CREDENTIALS: &str =
        <super::members_credentials::Payload as trust_tasks_rs::Payload>::TYPE_URI;
    pub const DID_REGISTER: &str =
        <super::did_register::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;
    pub const VETTING_VETTERS_GRANTS_LIST: &str =
        "https://trusttasks.org/spec/vtc/vetting/vetters/grants/list/0.1";
    pub const VETTING_AUTO_GRANT_SHOW: &str =
        "https://trusttasks.org/spec/vtc/vetting/auto-grant/show/0.1";
    pub const VETTING_AUTO_GRANT_UPDATE: &str =
        "https://trusttasks.org/spec/vtc/vetting/auto-grant/update/0.1";
    pub const VETTING_REVOCATIONS_LIST: &str =
        "https://trusttasks.org/spec/vtc/vetting/revocations/list/0.1";
    pub const COMMUNITY_BRANDING_SHOW: &str =
        "https://trusttasks.org/spec/vtc/community/branding/show/0.1";
    pub const COMMUNITY_BRANDING_UPDATE: &str =
        "https://trusttasks.org/spec/vtc/community/branding/update/0.1";
    pub const COMMUNITY_REQUESTED_ATTRIBUTES_SHOW: &str =
        "https://trusttasks.org/spec/vtc/community/requested-attributes/show/0.1";
    pub const COMMUNITY_REQUESTED_ATTRIBUTES_UPDATE: &str =
        "https://trusttasks.org/spec/vtc/community/requested-attributes/update/0.1";
}

/// DID-document service `type` under which a VTC advertises its REST API base
/// (the `vtc-host` template's `#vtc-rest` entry, `{URL}{REST_PATH}`).
///
/// Matched on `type`, never on the `#id` fragment, which is an arbitrary label.
/// Deliberately not `VTARest`: a VTC is not a VTA, and a client that took one
/// for the other would send it the wrong requests.
pub const REST_SERVICE_TYPE: &str = "VTCRest";

/// The REST API base a VTC's DID document advertises, if it advertises one.
///
/// Reads the first service whose `type` is (or includes) [`REST_SERVICE_TYPE`]
/// and returns its endpoint with any trailing `/` removed. The endpoint is the
/// full API base including the mount (`https://vtc.example.com/v1`), which is
/// what [`VtcClient::connect`] takes.
///
/// A bare origin (`https://vtc.example.com`, no path) is read as that origin
/// mounted at `/v1`. The `vtc-host` template emitted the endpoint without its
/// mount until #1615 (Keyring KR-15), and a DID minted then still says so;
/// the VTC serves its API nowhere but `/v1`, so the bare form names nothing
/// else.
///
/// This is the direction discovery has to run in: from the community's DID to
/// its URL. The reverse — asking a URL which DID it is — would let whoever
/// answers at that URL choose the audience a client signs for, and the audience
/// exists precisely so that the client, not the server, decides that.
pub fn api_base_from_did_document(doc: &serde_json::Value) -> Option<String> {
    let has_type = |svc: &serde_json::Value| match svc.get("type") {
        Some(serde_json::Value::String(t)) => t == REST_SERVICE_TYPE,
        Some(serde_json::Value::Array(ts)) => ts.iter().any(|t| t == REST_SERVICE_TYPE),
        _ => false,
    };
    fn uri(endpoint: &serde_json::Value) -> Option<String> {
        match endpoint {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Object(map) => map.get("uri")?.as_str().map(str::to_string),
            serde_json::Value::Array(items) => items.iter().find_map(uri),
            _ => None,
        }
    }
    doc.get("service")?
        .as_array()?
        .iter()
        .filter(|svc| has_type(svc))
        .find_map(|svc| uri(svc.get("serviceEndpoint")?))
        .map(|u| u.trim_end_matches('/').to_string())
        .filter(|u| !u.is_empty())
        .map(|u| {
            let bare_origin = u
                .split_once("://")
                .is_some_and(|(_, rest)| !rest.contains(['/', '?', '#']));
            if bare_origin { format!("{u}/v1") } else { u }
        })
}

/// Largest audit-verification report [`VtcClient::audit_verify`] reads. The
/// report is a handful of counters and identifiers; this is generous headroom.
const MAX_AUDIT_VERIFY_RESPONSE_BYTES: usize = 1024 * 1024;

/// Largest backup response [`VtcClient::export_backup`] /
/// [`VtcClient::import_backup`] read. Matches the VTC's cap on a backup import
/// request body, so an export larger than this could not be restored anyway.
const MAX_BACKUP_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// The `chunkedTrustTask` details [`VtcClient::export_backup`] and
/// [`VtcClient::import_backup`] share.
mod backup_chunks {
    use base64::Engine as _;
    use sha2::Digest as _;

    pub const ALGORITHM: &str = vta_sdk::protocols::backup_management::chunked::ALGORITHM_CHUNKED;
    /// The largest chunk the VTC accepts (its `MAX_CHUNK_SIZE`).
    pub const CHUNK_SIZE: u64 = 32 * 1024;
    const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

    pub fn digest(bytes: &[u8]) -> String {
        vta_sdk::protocols::backup_management::chunked::sha256_digest_multibase(
            &sha2::Sha256::digest(bytes).into(),
        )
    }

    pub fn sha256_hex(bytes: &[u8]) -> String {
        sha2::Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    pub fn encode(bytes: &[u8]) -> String {
        B64.encode(bytes)
    }

    pub fn decode(text: &str) -> Option<Vec<u8>> {
        B64.decode(text).ok()
    }
}

/// The bound on any other `#response` document read from the document
/// endpoint. Generous for every verb that goes there — the largest, a join
/// decision, carries two credentials — and small enough that a misbehaving
/// endpoint cannot make this client buffer without limit.
const MAX_DOCUMENT_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Re-export of the published join-request protocol wire types, so a consumer
/// driving the join ceremony depends on one crate.
pub use vta_sdk::protocols::join_requests;

/// Re-export of the peer identity vetting wire types — the vetter grant, the
/// grant listing and the automatic-grant configuration this client's vetting
/// admin verbs send and return.
pub use vta_sdk::protocols::vetting;
/// `did-management/did/register` — how a self-hosted community is handed a
/// new log for its own DID ([`VtcClient::install_did_log`]).
pub use vti_specs::did_management::did::register as did_register;

/// `policy/upsert/0.3` — the body [`VtcClient::upload_policy`] sends.
pub use vti_specs::policy::upsert::v0_3 as policy_upsert;

/// `vtc/members/credentials/0.1` — what [`VtcClient::member_credentials`]
/// returns, and the error code it maps to [`VtcError::NotFound`].
pub use vti_specs::vtc::members::credentials::v0_1 as members_credentials;

/// `vtc/rooms/community/*` — the rooms a community owns, as its administrators run
/// them: create, list, get and update (a room's label, description and tags — at 0.2
/// the reads carry them), and members add, remove and list.
pub use vti_specs::vtc::rooms::community as community_rooms;

/// `vtc/rooms/offers/*` — a member's offers of admission to the community's own rooms,
/// and accepting one.
pub use vti_specs::vtc::rooms::offers as room_offers;

/// The `ext` key under which a VTC binds an uploaded policy module to the
/// decision slot (purpose) it serves.
///
/// Canonical `policy/upsert` has no `purpose`: a module there is
/// purpose-agnostic and gains meaning at activation. A VTC fixes the purpose
/// by the module's Rego package and requires it at upload, in this `ext` key.
pub const POLICY_PURPOSE_EXT_KEY: &str = "org.openvtc.purpose";

/// Errors surfaced by the VTC client.
///
/// `#[non_exhaustive]`: a typed answer the VTC gives is added here as the
/// client learns to read it, and a caller's `match` must carry a `_ =>` arm
/// rather than stop compiling on each one.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VtcError {
    /// The client can neither sign a document nor present a bearer token —
    /// build it with [`VtcClient::connect`] or [`VtcClient::with_key`], or
    /// over a session.
    #[error(
        "not authenticated — build the client with a key (VtcClient::connect or VtcClient::with_key) or over a session"
    )]
    NotAuthenticated,
    /// The VTC returned a non-success HTTP status.
    ///
    /// Over HTTPS, `body` is a refusal document whose proof verified as the
    /// community's (or this client's own description of a local failure);
    /// a refusal with no proof is [`HttpStatus`](Self::HttpStatus) instead.
    #[error("VTC returned HTTP {status}: {}", shown(body))]
    Http { status: u16, body: String },
    /// An HTTPS request was refused with a non-success status and a body that
    /// is not a document the community signed: not JSON (a proxy's `502`), or
    /// JSON with no proof (the VTC's own rate limiter's `429`, its
    /// `client_address` `403` / `400`, which it cannot sign before admitting
    /// the request).
    ///
    /// Only the status is believed. The body is kept for display and is never
    /// read as a refusal: no code, step-up or `unsupportedType` is taken from
    /// it, so whoever answers on the wire cannot steer a caller with it.
    #[error("VTC returned HTTP {status} with an unsigned body (not read as its answer): {body}")]
    HttpStatus {
        /// The HTTP status.
        status: u16,
        /// The body, for display only.
        body: UnsignedBody,
    },
    /// A request URL could not be built.
    #[error("invalid request url: {0}")]
    Url(String),
    /// A transport-level error talking to the VTC.
    #[error("transport error: {0}")]
    Transport(#[from] reqwest::Error),
    /// Challenge-response authentication failed.
    #[error("authentication failed: {0}")]
    Auth(#[from] vta_sdk::error::VtaError),
    /// The operation's route no longer exists on the VTC and this client has no
    /// replacement for it. Carries what to use instead.
    #[error("unsupported by this client: {0}")]
    Unsupported(&'static str),
    /// Building or signing a holder Trust Task failed — e.g. an applicant DID
    /// that is not a `did:key` passed to the `did:key` convenience wrapper, a
    /// verification method with no fragment, or an undecodable private key.
    #[error("could not sign the request document: {0}")]
    Signing(String),
    /// Opening or using a messaging session to the VTC failed.
    ///
    /// Distinct from [`Transport`](Self::Transport), which is HTTPS: a mediator
    /// that will not route and a URL that will not resolve are different
    /// faults with different fixes, and one error that covered both would send
    /// the reader to the wrong half of the system.
    #[error("session transport error: {0}")]
    Session(String),
    /// A Trust Task this client would post over HTTPS was called on a client
    /// built with no REST base and no session to carry it instead.
    ///
    /// Rather than fail at the transport with something obscure, say so: pass
    /// `rest_url` to the `connect_*` constructor.
    #[error("this client has no REST base — {0} needs one; pass rest_url when connecting")]
    NoRestTransport(&'static str),
    /// The VTC answered 404 with an error `code` the called task's
    /// specification declares for "no such resource" — e.g.
    /// `vtc/members/credentials:notFound` from
    /// [`VtcClient::member_credentials`].
    ///
    /// Only a 404 carrying a declared code becomes this. A bare 404 — a VTC
    /// that predates the route, a proxy in front of it — stays
    /// [`Http`](Self::Http): it does not say the resource is absent, and
    /// reading it as though it did would send an operator after a member that
    /// may well exist.
    #[error("not found ({}): {}", shown(code), shown(message))]
    NotFound {
        /// The declared error code, as the VTC sent it.
        code: String,
        /// The VTC's human-readable explanation.
        message: String,
    },
    /// A request payload this client built does not satisfy the task's
    /// published schema (an empty policy module, a name over the length
    /// bound, …). Caught before anything is sent.
    #[error("invalid request payload: {0}")]
    InvalidPayload(String),
    /// An election was answered in a way that cannot be true of any one election
    /// ([`election_rules::ElectionRules::shown`]), such as a small group vote not said to be one.
    /// Nothing may be done on such an answer (`vtc/elections/show/0.9`).
    #[error("the community's answer about the election cannot be right: {0}")]
    MalformedElection(String),
    /// [`VtcClient::send_task`] was asked for a Type URI it will not send: a
    /// version this client does not pin, or a `#response` URI. Nothing was
    /// sent — an unpinned version has no schema to check a payload against,
    /// and "nothing to check" is not a reason to send it.
    #[error("will not send {type_uri}: {reason}")]
    UnpinnedTask {
        /// The Type URI as the caller gave it.
        type_uri: String,
        /// Why it is not sendable.
        reason: String,
    },
    /// [`VtcClient::connect_resolved`] found no transport it may use: the
    /// community advertises none the choice permits, or advertises one that
    /// could not be opened. A session the community advertises is never
    /// silently replaced by HTTPS.
    #[error("no usable transport to {vtc_did}: {detail}")]
    NoTransport {
        /// The community.
        vtc_did: String,
        /// What was advertised, what was tried, and what would permit HTTPS.
        detail: String,
    },
    /// Wallet sign-in ([`VtcClient::sign_in_request`] and its siblings) was
    /// refused, or the portal answered in a shape this client cannot use.
    /// `code` is the community's own (`auth/oob/request:purposeUnsupported`,
    /// …) or this client's (`wrongCommunity`, `audienceNotServed`,
    /// `linkTooLong`, `unexpectedShape`).
    #[error("sign-in refused ({}): {}", shown(code), shown(message))]
    SignIn {
        code: String,
        message: String,
        /// The refusal's `details`, as sent.
        details: serde_json::Value,
    },
    /// The VTC refused a Trust Task sent over a DIDComm or TSP session.
    ///
    /// Carries the `trust-task-error` document as the VTC wrote it — the
    /// session counterpart of [`Http`](Self::Http)'s body on the document
    /// endpoint — so a caller reads the specification's `code` and the
    /// refusal's `details` (an inline step-up request, say) the same way
    /// whichever transport carried the task.
    #[error("the VTC refused the request: {}", shown(document))]
    Refused {
        /// The `trust-task-error` document, serialized.
        document: String,
    },
    /// A reply received over HTTPS was not believed: it carries no proof that
    /// verifies as the community's DID, or it is not the answer to the request
    /// that was sent. The reply was discarded; `reason` says which rule failed.
    ///
    /// Not a refusal by the community. A caller must not read it as "the
    /// request did not happen": the community may have acted before the answer
    /// was lost or altered, so check state before sending it again.
    #[error("the reply from {vtc_did} (HTTP {status}) was not believed: {}", shown(&reason.to_string()))]
    UnverifiedReply {
        /// The community this client is bound to.
        vtc_did: String,
        /// The HTTP status the reply came with.
        status: u16,
        /// The rule the reply failed.
        reason: ReplyRefusal,
    },
    /// The operation was not refused: it needs other administrators'
    /// approval, and the VTC parked it in its action list
    /// (`trust-task-next-step/0.1`, VTI-APV-017). It completes itself when
    /// enough of them approve; nothing is to be sent again. Follow it with
    /// [`VtcClient::show_action`].
    #[error("sent for approval as action {}: {}", shown(action_id), shown(message))]
    Parked {
        /// The action to follow.
        action_id: String,
        /// The VTC's own sentence, e.g. "Sent for approval — 1 of 2 …".
        message: String,
    },
}

/// What a VTC wrote, as an error's text carries it: characters that would drive a terminal
/// or split a log line escaped, and bounded. The field keeps what was sent.
fn shown(text: &str) -> String {
    vta_sdk::untrusted_text::sanitize_display_bounded(text, 8192)
}

impl VtcError {
    /// The HTTP status of a refusal received over HTTPS: [`Self::Http`] (a
    /// verified refusal, or a local decode failure) or [`Self::HttpStatus`]
    /// (an unsigned one). `None` for every other error.
    ///
    /// For a caller that acts on the status alone (a `429` to wait on, a `403`
    /// to explain), whichever of the two carried it.
    pub fn http_status(&self) -> Option<u16> {
        match self {
            Self::Http { status, .. } | Self::HttpStatus { status, .. } => Some(*status),
            _ => None,
        }
    }
}

/// `trust-task-next-step/0.1` — what the VTC answers a parked operation with.
pub const NEXT_STEP_TYPE: &str =
    <trust_tasks_rs::specs::trust_task_next_step::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// `vtc/admin/actions/show/0.3` — what a parked operation's next step expects
pub const ACTION_SHOW_TYPE: &str =
    <vti_specs::vtc::admin::actions::show::v0_3::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// The parked action a `trust-task-next-step/0.1` document names, as
/// [`VtcError::Parked`] — `None` for any other document.
pub fn parked_from_next_step(type_uri: &str, payload: &serde_json::Value) -> Option<VtcError> {
    if type_uri != NEXT_STEP_TYPE {
        return None;
    }
    let action_id = payload["expects"][0]["hint"]["actionId"]
        .as_str()?
        .to_string();
    let message = payload["message"]
        .as_str()
        .unwrap_or("waiting for approval")
        .to_string();
    Some(VtcError::Parked { action_id, message })
}

/// A single member of the community, as returned by `GET /members`. Mirrors the
/// VTC's `MemberResponse` (the fields a fleet/operator typically needs);
/// unrecognised fields in the response are ignored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MemberRecord {
    /// The member's DID (for a fleet, the managed VTA's DID).
    pub did: String,
    /// The member's role on the wire (`"admin"`, `"moderator"`, `"member"`,
    /// `"custom:…"`, …).
    pub role: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub joined_at: std::time::SystemTime,
    /// Index of the member's revocation slot in the community status list, when
    /// allocated.
    #[serde(default)]
    pub status_list_index: Option<u32>,
    /// Id of the member's current membership credential (VMC), if issued.
    #[serde(default)]
    pub current_vmc_id: Option<String>,
    #[serde(default)]
    pub personhood: bool,
    #[serde(default)]
    pub joined_via_invitation: bool,
    /// Community-defined extensions (opaque JSON). A fleet manager can stash
    /// per-member operational state here — e.g. a `fleet_index` — at enrollment.
    #[serde(default)]
    pub extensions: serde_json::Value,
}

/// One page of a cursor-paginated VTC listing. Mirrors the server's
/// `Paginated<T>` (`items` + `nextCursor`); `totalEstimate` is ignored.
///
/// The wire names are camelCase, as R3.1 requires and as the published Trust
/// Task schemas have always said. The server sent `next_cursor` until the
/// conformance witness (#1059) caught it; this mirror had followed the server
/// rather than the schema, so both were wrong together and neither noticed.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page<T> {
    items: Vec<T>,
    next_cursor: Option<String>,
}

/// A join request in the admin work queue (subset of the VTC's `JoinRequest`).
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct JoinRequestSummary {
    /// The request id (used to approve / reject).
    pub id: String,
    /// The DID applying to join (for a fleet, the VTA being enrolled).
    pub applicant_did: String,
    /// Wire status: `"pending"`, `"approved"`, `"rejected"`, `"withdrawn"`.
    pub status: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub submitted_at: std::time::SystemTime,
}

/// Outcome of approving or rejecting a join request.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct DecideResult {
    pub request_id: String,
    pub status: String,
    /// The issued membership credential (VMC) — present on approve.
    #[serde(default)]
    pub vmc: Option<serde_json::Value>,
    /// The issued role credential (a community VAC conferring `role:<name>`) —
    /// present on approve when a role applies. Wire member `roleVac`.
    #[serde(default)]
    pub role_vac: Option<serde_json::Value>,
}

/// Outcome of removing a member (offboarding). The VTC flips the member's
/// status-list revocation bit as part of removal.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RemoveResult {
    pub did: String,
    /// Wire disposition: `"tombstone"`, `"purge"`, `"historical"`.
    pub disposition: String,
    pub removed: bool,
}

/// Outcome of naming a member a vetter (`POST /vetting/vetters`).
///
/// Granting converges: while the member holds a live grant, asking again
/// returns that grant rather than issuing a second. `created` says which
/// happened, so an operator is not told "granted" about a grant that already
/// stood.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct VetterGrant {
    /// `true` when this call issued the grant (HTTP 201), `false` when the
    /// member already held a live one (HTTP 200).
    pub created: bool,
    /// The grant: the `vtc/vetting/vetters/grant/0.1#response` payload.
    pub grant: vetting::vetters::grant::v0_1::Response,
}

/// Outcome of revoking an endorsement (`vtc/endorsements/revoke/0.1`) — which
/// is how a vetter grant is withdrawn.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct EndorsementRevocation {
    /// The revoked endorsement's id.
    pub endorsement_id: String,
    /// The credential the revocation applies to, and when.
    pub revocation: RevocationDetail,
    /// The credential's index on the community's revocation status list.
    pub status_list_index: u32,
}

/// The credential a revocation applies to, and when it took effect.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RevocationDetail {
    /// The revoked credential's `id`.
    pub credential_id: String,
    /// When the revocation took effect (RFC 3339).
    pub revoked_at: String,
}

/// The result of renewing the caller's own membership
/// (`vtc/members/renew/0.1`) — re-issued VMC + role VAC, and whether
/// personhood flipped on the reissue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct MemberRenewal {
    pub did: String,
    pub vmc: serde_json::Value,
    pub role_vac: serde_json::Value,
    pub personhood: bool,
    pub personhood_changed: bool,
}

/// A single-use DID-rotation ceremony, opened by
/// [`VtcClient::rotate_challenge`] and completed by [`VtcClient::rotate`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RotationChallenge {
    pub rotation_id: String,
    pub expires_at: String,
    /// Canonical payload bytes the old and new keys must each sign over,
    /// hex-encoded.
    pub signing_payload_hex: String,
    /// The canonical payload with `newDid` still a placeholder — substitute
    /// the chosen `newDid` and hash the result to get the exact bytes
    /// [`signing_payload_hex`](Self::signing_payload_hex) already gives you.
    pub canonical_template: serde_json::Value,
}

/// Why a member is rotating their DID (`vtc/members/rotate-challenge/0.1`'s
/// `reason`) — self-asserted, bound to the signer and recorded on the audit
/// envelope; NOT covered by either rotation signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum RotationReason {
    /// Routine hygiene — no suspected compromise.
    Routine,
    /// The old key is believed exposed.
    Compromise,
    /// The device holding the old key was lost, destroyed or replaced.
    DeviceLoss,
    /// Moving between DID methods or hosts, the identity otherwise unchanged.
    Migration,
    /// No reason given.
    Unspecified,
}

/// The result of completing a DID rotation (`vtc/members/rotate/0.1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct MemberRotated {
    pub new_did: String,
    pub method: String,
    pub vmc: serde_json::Value,
    pub role_vac: serde_json::Value,
}

/// The result of clearing a member's personhood flag
/// (`vtc/members/personhood/revoke/0.1`). `vmc` / `role_vac` are absent when
/// the member's personhood was already unset — an idempotent no-op.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PersonhoodRevocation {
    pub did: String,
    pub personhood: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmc: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_vac: Option<serde_json::Value>,
}

/// One Verifiable Relationship Credential recorded for a member
/// (`vtc/relationships/list/0.3`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RelationshipRecord {
    pub id: String,
    pub issuer_did: String,
    pub subject_did: String,
    /// The VRC body verbatim (JSON-LD, including its data-integrity proof).
    pub vrc_jsonld: serde_json::Value,
    pub vrc_digest_multibase: String,
    pub created_at: String,
}

/// The result of publishing a Verifiable Relationship Credential
/// (`vtc/relationships/publish/0.2`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RelationshipPublished {
    pub id: String,
    pub issuer_did: String,
    pub subject_did: String,
    pub vrc_digest_multibase: String,
}

/// The result of revoking a Verifiable Relationship Credential
/// (`vtc/relationships/revoke/0.2`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RelationshipRevoked {
    pub id: String,
}

/// A newly minted Verifiable Statement Credential under a registered predicate
/// — a Verifiable Endorsement Credential for `endorses/1`
/// (`vtc/endorsements/issue/0.1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct EndorsementIssued {
    pub endorsement: IssuedEndorsement,
    /// The signed credential just minted — returned here and nowhere else;
    /// a later read carries only [`IssuedEndorsement::issued`], the
    /// reference.
    pub credential: serde_json::Value,
}

/// The endorsement record embedded in [`EndorsementIssued`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct IssuedEndorsement {
    pub endorsement_id: String,
    pub type_uri: String,
    pub subject_did: String,
    pub issued: IssuedCredentialRef,
    pub status_list_index: u32,
    pub claim: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

/// A pointer to the issued statement credential (VSC): its identifier and lifetime, not its bytes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct IssuedCredentialRef {
    pub credential_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// One vetting statement withdrawal notice, as `GET /vetting/revocations`
/// reports it, with the admissions it touches.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct VettingRevocation {
    /// The vetter who withdrew the statement.
    pub issuer: String,
    /// The statement's `id`.
    pub statement_id: String,
    /// The statement's `digestMultibase`.
    pub statement_digest_multibase: String,
    /// The vetter's reason, when given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// When the community recorded the notice.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub recorded_at: std::time::SystemTime,
    /// `needsReview` when a current member was admitted on the statement, else
    /// `noAdmission`.
    pub review_state: String,
    /// Approved join requests that counted the statement.
    #[serde(default)]
    pub affected_join_requests: Vec<String>,
    /// Of their applicants, those who are current members.
    #[serde(default)]
    pub affected_members: Vec<String>,
}

/// `vtc/vetting/auto-grant/{show,update}/0.1`'s response payload shape.
#[derive(Deserialize)]
struct AutoGrantShowResponse {
    #[serde(rename = "autoGrant")]
    auto_grant: vetting::AutoGrantStatus,
}

/// `vtc/community/branding/{show,update}/0.1`'s response payload shape.
#[derive(Deserialize)]
struct BrandingResponse {
    branding: join_requests::manifest::v0_4::CommunityBranding,
}

/// `vtc/community/requested-attributes/{show,update}/0.1`'s response payload
/// shape.
#[derive(Deserialize)]
struct RequestedAttributesResponse {
    #[serde(rename = "requestedAttributes")]
    requested_attributes: Vec<join_requests::manifest::v0_4::ResponseRequestedAttributesItem>,
}

/// A client bound to one VTC: its API base, and a session or the operator's
/// own key to sign its Trust Tasks with.
#[derive(Clone)]
pub struct VtcClient {
    http: reqwest::Client,
    /// The VTC API base, including the mount (e.g. `https://vtc.example.com/v1`),
    /// trailing slash trimmed.
    base_url: String,
    /// The VTC's own DID (the authentication audience / DIDComm recipient).
    vtc_did: String,
    /// The operator's own key, held by a client built with
    /// [`connect`](Self::connect) or [`with_key`](Self::with_key).
    ///
    /// Every admin verb is a Trust Task signed with it when there is no
    /// session. The VTC reads the signer's own ACL entry, so this is the
    /// operator acting as themselves — no delegation is involved.
    ///
    /// Never printed: `VtcClient`'s `Debug` reports only whether one is held.
    signer: Option<HolderKey>,
    /// Where the keys a reply's proof names are resolved, when not the
    /// process's shared resolver ([`with_reply_resolver`](Self::with_reply_resolver)).
    reply_resolver: Option<vta_sdk::trust_task_proof::TrustTaskVmResolver>,
    /// A messaging session to the VTC, when this client has one.
    ///
    /// Present only on a client built by [`connect_didcomm`](Self::connect_didcomm)
    /// or [`connect_tsp`](Self::connect_tsp). When it is set, the **holder
    /// verbs** and the **admin verbs** — every one a document routed by its
    /// `type` rather than by URL — go over it instead of to
    /// `POST {base}/trust-tasks`.
    ///
    /// A `VtaClient` rather than a session of our own, and the name is the only
    /// awkward part: that type is the SDK's *Trust-Task* client and the peer it
    /// addresses is whatever DID it was connected to. Pointing it at a VTC gets
    /// session setup, `thid` demultiplexing, retry under one idempotency key and
    /// reply-proof verification for free — four things this crate would
    /// otherwise own a second, drifting copy of.
    #[cfg(feature = "didcomm")]
    documents: Option<vta_sdk::client::VtaClient>,
    /// The DID the session in [`documents`](Self::documents) is attributed
    /// to: the sender the VTC sees, and so the only DID a document sent on
    /// it may be signed as.
    #[cfg(feature = "didcomm")]
    session_did: Option<String>,
}

/// Written by hand rather than derived, for two reasons.
///
/// The first is required: [`vta_sdk::client::VtaClient`] is not `Debug`, so a
/// derive stops compiling the moment a session is held.
///
/// The second is the one worth keeping. The derive printed the bearer token it
/// then held, in full, into anything that formatted this struct: a `tracing`
/// field, a test failure, an `unwrap` on an enclosing type. A credential that
/// reaches a log is a credential that has left, and nothing about a derive says
/// so. Whether a signing key is held is worth reporting; the key never is.
impl std::fmt::Debug for VtcClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut out = f.debug_struct("VtcClient");
        out.field("base_url", &self.base_url)
            .field("vtc_did", &self.vtc_did)
            .field("signer", &self.signer.as_ref().map(HolderKey::holder_did));
        #[cfg(feature = "didcomm")]
        out.field("session", &self.documents.is_some());
        out.finish()
    }
}

impl VtcClient {
    /// Authenticate to the VTC as `client_did` (challenge-response, reusing the
    /// VTA SDK's audience-agnostic flow) and return a client that signs every
    /// Trust Task with that key.
    ///
    /// The login is the up-front access check: a DID the VTC does not know is
    /// refused here, where a caller can say what to do about it, rather than on
    /// the first verb. Its session token is not kept — every verb is a signed
    /// document, authorized against the signer's own ACL entry, and nothing
    /// this client sends is a bearer request.
    ///
    /// `base_url` is the full API base including the mount (e.g.
    /// `https://vtc.example.com/v1`); `vtc_did` is the community's DID.
    pub async fn connect(
        base_url: &str,
        vtc_did: &str,
        client_did: &str,
        private_key_multibase: &str,
    ) -> Result<Self, VtcError> {
        // Finite request + connect timeouts (R1.2) — `reqwest::Client::new()`
        // has neither, so a blackholed VTC would hang an operator forever.
        let http = vta_sdk::http::rest_client();
        let base_url = base_url.trim_end_matches('/').to_string();
        // The same key signs every admin verb. Built first, so a key that
        // cannot sign fails here rather than on the first admin call.
        let signer = HolderKey::from_did_key(client_did, private_key_multibase)
            .map_err(|e| VtcError::Signing(e.to_string()))?;
        vta_sdk::auth_light::challenge_response_light(
            &http,
            &base_url,
            client_did,
            private_key_multibase,
            vtc_did,
        )
        .await?;
        Ok(Self {
            http,
            base_url,
            vtc_did: vtc_did.to_string(),
            signer: Some(signer),
            reply_resolver: None,
            #[cfg(feature = "didcomm")]
            documents: None,
            #[cfg(feature = "didcomm")]
            session_did: None,
        })
    }

    /// Construct an HTTPS client that signs every Trust Task with `key`.
    /// `base_url` includes the mount.
    ///
    /// No round trip: nothing is authenticated until a document arrives, and
    /// the VTC authorizes each one against the signer's own ACL entry — the
    /// same as a client from [`connect`](Self::connect), minus its up-front
    /// access check.
    pub fn with_key(base_url: &str, vtc_did: &str, key: HolderKey) -> Self {
        Self {
            http: vta_sdk::http::rest_client(),
            base_url: base_url.trim_end_matches('/').to_string(),
            vtc_did: vtc_did.to_string(),
            signer: Some(key),
            reply_resolver: None,
            #[cfg(feature = "didcomm")]
            documents: None,
            #[cfg(feature = "didcomm")]
            session_did: None,
        }
    }

    /// Construct a client with **no** bearer token, for the applicant side of
    /// the join ceremony.
    ///
    /// [`submit_join`](Self::submit_join) authenticates with the document's own
    /// holder proof, so an applicant — who is by definition not yet a member and
    /// has no key the community knows — needs exactly this. Every admin method
    /// returns [`VtcError::NotAuthenticated`], which is the honest answer
    /// rather than a refusal from the server.
    ///
    /// `vtc_did` still matters: it is the audience the submitted document is
    /// addressed to, and the VTC rejects a document addressed elsewhere.
    pub fn anonymous(base_url: &str, vtc_did: &str) -> Self {
        Self {
            http: vta_sdk::http::rest_client(),
            base_url: base_url.trim_end_matches('/').to_string(),
            vtc_did: vtc_did.to_string(),
            signer: None,
            reply_resolver: None,
            #[cfg(feature = "didcomm")]
            documents: None,
            #[cfg(feature = "didcomm")]
            session_did: None,
        }
    }

    /// Reach the VTC over a mediated **DIDComm** session rather than a URL.
    ///
    /// `client_did` is the identity the holder verbs will be attributed to —
    /// for a persona minted by a VTA, its `did:webvh`. It may be any DID method:
    /// over a session the VTC takes the *authcrypt sender* as the proven holder
    /// and never looks at a document proof, so nothing here has to be a
    /// `did:key` (`vtc-service/src/trust_tasks/mod.rs::resolve_holder` short-
    /// circuits on `sender_did`).
    ///
    /// `rest_url` is the HTTPS base, and stays optional. Every signed verb
    /// rides the session; only the vetting admin verbs with no Trust Task
    /// served yet are bearer REST, and a session client holds no token, so it
    /// answers those with [`VtcError::NotAuthenticated`] (or
    /// [`VtcError::NoRestTransport`] with no base).
    #[cfg(feature = "didcomm")]
    pub async fn connect_didcomm(
        client_did: &str,
        private_key_multibase: &str,
        vtc_did: &str,
        mediator_did: &str,
        rest_url: Option<&str>,
    ) -> Result<Self, VtcError> {
        let documents = vta_sdk::client::VtaClient::connect_didcomm(
            client_did,
            private_key_multibase,
            vtc_did,
            mediator_did,
            None,
        )
        .await
        .map_err(|e| VtcError::Session(e.to_string()))?;
        Ok(Self::over_session(
            documents,
            client_did,
            vtc_did,
            rest_url,
            HolderKey::from_did_key(client_did, private_key_multibase).ok(),
        ))
    }

    /// The same, over **TSP**, for a community that advertises `#tsp`.
    ///
    /// A separate constructor rather than a flag because the choice is the
    /// community's, not the caller's: a VTC that does not advertise `#tsp`
    /// cannot answer here, and the caller is expected to have discovered that
    /// before choosing. The ceremony is identical either way — the same Trust
    /// Task document, addressed to the same audience — so this changes the wire
    /// and nothing else.
    #[cfg(feature = "tsp")]
    pub async fn connect_tsp(
        client_did: &str,
        private_key_multibase: &str,
        vtc_did: &str,
        mediator_did: &str,
        rest_url: Option<&str>,
    ) -> Result<Self, VtcError> {
        let documents = vta_sdk::client::VtaClient::connect_tsp(
            client_did,
            private_key_multibase,
            vtc_did,
            mediator_did,
            None,
        )
        .await
        .map_err(|e| VtcError::Session(e.to_string()))?;
        Ok(Self::over_session(
            documents,
            client_did,
            vtc_did,
            rest_url,
            HolderKey::from_did_key(client_did, private_key_multibase).ok(),
        ))
    }

    /// Wrap a connected session. One place to build the pairing, so a further
    /// `connect_*` variant cannot forget the REST half.
    #[cfg(feature = "didcomm")]
    ///
    /// `signer` is the identity's HTTPS signing key, kept for what only the
    /// HTTPS door serves — wallet sign-in ([`signin`]) — and never for the
    /// admin verbs, which go over the session while there is one.
    fn over_session(
        documents: vta_sdk::client::VtaClient,
        client_did: &str,
        vtc_did: &str,
        rest_url: Option<&str>,
        signer: Option<HolderKey>,
    ) -> Self {
        Self {
            http: vta_sdk::http::rest_client(),
            base_url: rest_url
                .unwrap_or_default()
                .trim_end_matches('/')
                .to_string(),
            vtc_did: vtc_did.to_string(),
            signer,
            reply_resolver: None,
            documents: Some(documents),
            session_did: Some(client_did.to_string()),
        }
    }

    /// Close the DIDComm or TSP session this client holds, if any.
    ///
    /// **Required for a client from [`connect_didcomm`](Self::connect_didcomm)
    /// or [`connect_tsp`](Self::connect_tsp)**: the session is a live,
    /// auto-reconnecting mediator connection that `Drop` cannot close, and a
    /// leaked one fights the next session for the same DID on the mediator.
    /// A no-op for an HTTPS client. Idempotent.
    pub async fn shutdown(&self) {
        #[cfg(feature = "didcomm")]
        if let Some(documents) = &self.documents {
            documents.shutdown().await;
        }
    }

    /// The community's DID this client is bound to.
    pub fn vtc_did(&self) -> &str {
        &self.vtc_did
    }

    /// Send an admin verb as a signed Trust Task document and return the
    /// `#response` document's payload.
    ///
    /// - **Over a session** the document goes on it, signed by the session's
    ///   own key, exactly as the holder verbs do.
    /// - **With a key** ([`connect`](Self::connect),
    ///   [`with_key`](Self::with_key)) it is signed as the operator and posted
    ///   to `POST {base}/trust-tasks`.
    ///
    /// There is no bearer route behind it: a client with neither is
    /// [`VtcError::NotAuthenticated`], and a VTC that answers
    /// `unsupportedType` predates the task and is reported as it is.
    ///
    /// `declared` is the task's declared error codes, so a refusal the VTC
    /// marks as "no such resource" becomes [`VtcError::NotFound`].
    /// `max_bytes` bounds the reply read over HTTPS.
    async fn document(
        &self,
        type_uri: &str,
        payload: serde_json::Value,
        declared: &[trust_tasks_rs::DeclaredErrorCode],
        max_bytes: usize,
    ) -> Result<serde_json::Value, VtcError> {
        #[cfg(feature = "didcomm")]
        if let Some(documents) = &self.documents {
            let reply = documents
                .dispatch_trust_task(type_uri, payload, SESSION_TIMEOUT_SECS)
                .await
                .map_err(|e| VtcError::Session(e.to_string()))?;
            // The session hands back the payload alone; a parked operation's
            // is the next step's, which names the action to follow.
            if reply["continuation"] == "proceed"
                && reply["expects"][0]["typeUri"] == ACTION_SHOW_TYPE
                && let Some(parked) = parked_from_next_step(NEXT_STEP_TYPE, &reply)
            {
                return Err(parked);
            }
            return Ok(reply);
        }
        let Some(key) = &self.signer else {
            return Err(VtcError::NotAuthenticated);
        };
        if self.base_url.is_empty() {
            return Err(VtcError::NoRestTransport("this verb"));
        }
        let doc =
            vta_sdk::trust_task_sign::build_signed_with(type_uri, payload, key, &self.vtc_did)
                .await
                .map_err(|e| VtcError::Signing(e.to_string()))?;
        self.post_document(doc, declared, max_bytes).await
    }

    /// Follow a paginated listing task to its end: `payload` is sent with each
    /// page's `cursor`, and every page's `items` are collected.
    async fn document_pages<T: serde::de::DeserializeOwned>(
        &self,
        type_uri: &str,
        payload: serde_json::Value,
        verb: &str,
    ) -> Result<Vec<T>, VtcError> {
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut page_payload = payload.clone();
            if let Some(cursor) = &cursor {
                page_payload["cursor"] = serde_json::json!(cursor);
            }
            let reply = self
                .document(type_uri, page_payload, &[], MAX_DOCUMENT_RESPONSE_BYTES)
                .await?;
            let page: Page<T> = decode_payload(reply, verb)?;
            out.extend(page.items);
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        Ok(out)
    }

    /// POST a signed document to the VTC's document endpoint and return the
    /// `#response` document's payload.
    ///
    /// The endpoint takes no `Trust-Task` header — the document's own `type` is
    /// the identity, which is exactly why one mount serves every verb bound
    /// there. A refusal is a `trust-task-error` document; its payload's `code`
    /// and `message` are what the caller sees. The reply is read under
    /// `max_bytes`, as every body this client reads is.
    async fn post_document(
        &self,
        doc: String,
        declared: &[trust_tasks_rs::DeclaredErrorCode],
        max_bytes: usize,
    ) -> Result<serde_json::Value, VtcError> {
        let request_id = reply::request_id_of_text(&doc)?;
        let resp = self
            .http
            .post(format!("{}/trust-tasks", self.base_url))
            .header("content-type", "application/json")
            .body(doc)
            .send()
            .await?;
        let status = resp.status().as_u16();
        let bytes = vta_sdk::http::read_body_capped(resp, max_bytes)
            .await
            .map_err(|e| VtcError::Http {
                status,
                body: e.to_string(),
            })?;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        // Before anything in the body is read: over HTTPS nothing else says the
        // community wrote it (see `reply`).
        let reply = self
            .verify_https_reply(&request_id, status, &text)
            .await?
            .into_verified()?;
        let response_doc = match reply.trust_task() {
            Ok(d) => d,
            Err(e) if reply.is_success() => return Err(e),
            Err(_) => return Err(reply.into_refusal()),
        };
        if reply.is_success() {
            if let Some(parked) =
                parked_from_next_step(&response_doc.type_uri.to_string(), &response_doc.payload)
            {
                return Err(parked);
            }
            return Ok(response_doc.payload);
        }
        Err(document_error(
            reply.status(),
            &response_doc.payload,
            reply.text().to_string(),
            declared,
        ))
    }

    /// List every community member, optionally filtered by `role`, following the
    /// cursor to completion (`vtc/members/list/0.2`). Administrator. This is
    /// the fleet roster when the community's members are managed VTAs.
    pub async fn list_members(&self, role: Option<&str>) -> Result<Vec<MemberRecord>, VtcError> {
        let mut payload = serde_json::json!({});
        if let Some(role) = role {
            payload["role"] = serde_json::json!(role);
        }
        self.document_pages(task::MEMBERS_LIST, payload, "members/list")
            .await
    }

    /// One member by DID (`vtc/members/show/0.1`). Administrator. `None` is the
    /// task's declared `vtc/members/show:notFound` (no member row, or no ACL
    /// entry: the VTC uses one definition of "member" for show and list). Every
    /// other failure, including `permissionDenied`, is an `Err`, so a caller
    /// never reads "I may not ask" as "not a member".
    ///
    /// Sent through [`send_task`](Self::send_task), which types the declared
    /// `notFound` on every transport (a session's `document` path would turn
    /// it into an untyped session error).
    pub async fn show_member(&self, did: &str) -> Result<Option<MemberRecord>, VtcError> {
        #[derive(Deserialize)]
        struct Envelope {
            member: MemberRecord,
        }
        let code = vti_specs::vtc::members::show::v0_1::error_codes::NOT_FOUND.code;
        match self
            .send_task(task::MEMBERS_SHOW, serde_json::json!({ "did": did }))
            .await
        {
            Ok(payload) => {
                let env: Envelope = decode_payload(payload, "members/show")?;
                Ok(Some(env.member))
            }
            Err(VtcError::NotFound { code: got, .. }) if got == code => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// List join requests (the admin work queue), optionally filtered by
    /// `status` (e.g. `"pending"`), following the cursor to completion
    /// (`vtc/join-requests/list/0.2`). Administrator. For a fleet, these are
    /// VTAs awaiting enrollment.
    pub async fn list_join_requests(
        &self,
        status: Option<&str>,
    ) -> Result<Vec<JoinRequestSummary>, VtcError> {
        let mut payload = serde_json::json!({});
        if let Some(status) = status {
            payload["status"] = serde_json::json!(status);
        }
        self.document_pages(task::JOIN_REQUESTS_LIST, payload, "join-requests/list")
            .await
    }

    /// Approve a join request — admit the applicant and issue its membership
    /// credential (VMC). Requires an admin token. For a fleet, this enrolls a
    /// VTA that has applied to join.
    pub async fn approve_join(&self, request_id: &str) -> Result<DecideResult, VtcError> {
        self.decide(request_id, "approved", None).await
    }

    /// Reject a join request, optionally recording an operator rationale in the
    /// audit trail. Requires an admin token.
    pub async fn reject_join(
        &self,
        request_id: &str,
        reason: Option<&str>,
    ) -> Result<DecideResult, VtcError> {
        self.decide(request_id, "rejected", reason).await
    }

    /// `vtc/join-requests/decide/0.1` with `{ id, decision, reason? }`;
    /// `decision` is `approved` or `rejected`.
    async fn decide(
        &self,
        request_id: &str,
        decision: &str,
        reason: Option<&str>,
    ) -> Result<DecideResult, VtcError> {
        let mut document = serde_json::json!({ "id": request_id, "decision": decision });
        if let Some(reason) = reason {
            document["reason"] = serde_json::json!(reason);
        }
        let payload = self
            .document(
                task::JOIN_REQUESTS_DECIDE,
                document,
                &[],
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload(payload, "decide")
    }

    /// Answer a `task-consent/request/0.1` the VTC raised — the approver's half
    /// of VTI-APV-014, where making or widening an unrestricted administrator
    /// needs another unrestricted administrator's consent.
    ///
    /// Build `decision` from a verified request
    /// ([`vta_sdk::task_consent::VerifiedConsentRequest::decision`]); the VTC
    /// matches it to its pending request by the challenge and digest it echoes.
    /// The document is signed by this client's own key, which must belong to
    /// an unrestricted administrator other than the requester: the proof is the
    /// approver's authority.
    pub async fn decide_task_consent(
        &self,
        decision: &vti_specs::task_consent::decision::v0_2::Payload,
    ) -> Result<vti_specs::task_consent::decision::v0_2::Response, VtcError> {
        use vti_specs::task_consent::decision::v0_2 as spec;
        let payload =
            serde_json::to_value(decision).map_err(|e| VtcError::InvalidPayload(e.to_string()))?;
        let reply = self
            .document(
                vta_sdk::task_consent::DECISION_TYPE,
                payload,
                spec::ERROR_CODES,
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload(reply, "task-consent decision")
    }

    /// One page of the administrator action list
    /// (`vtc/admin/actions/list/0.3`): `view` is `waitingForMe`,
    /// `requestedByMe`, `history` or `all`. The whole response payload —
    /// `actions`, the badge `counts`, and `nextCursor` when more follow.
    pub async fn list_actions(
        &self,
        view: &str,
        cursor: Option<&str>,
    ) -> Result<serde_json::Value, VtcError> {
        use vti_specs::vtc::admin::actions::list::v0_3 as spec;
        let mut payload = serde_json::json!({ "view": view });
        if let Some(c) = cursor {
            payload["cursor"] = serde_json::json!(c);
        }
        self.document(
            <spec::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            payload,
            spec::ERROR_CODES,
            MAX_DOCUMENT_RESPONSE_BYTES,
        )
        .await
    }

    /// One action as this caller may see it (`vtc/admin/actions/show/0.3`) —
    /// the `action` member, carrying this approver's own `challenge` when they
    /// may decide it now.
    pub async fn show_action(&self, action_id: &str) -> Result<serde_json::Value, VtcError> {
        use vti_specs::vtc::admin::actions::show::v0_3 as spec;
        let reply = self
            .document(
                ACTION_SHOW_TYPE,
                serde_json::json!({ "actionId": action_id }),
                spec::ERROR_CODES,
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        Ok(reply["action"].clone())
    }

    /// Withdraw this caller's own open action (`vtc/admin/actions/cancel/0.3`).
    pub async fn cancel_action(
        &self,
        action_id: &str,
        reason: Option<&str>,
    ) -> Result<serde_json::Value, VtcError> {
        use vti_specs::vtc::admin::actions::cancel::v0_3 as spec;
        let mut payload = serde_json::json!({ "actionId": action_id });
        if let Some(r) = reason {
            payload["reason"] = serde_json::json!(r);
        }
        let reply = self
            .document(
                <spec::Payload as trust_tasks_rs::Payload>::TYPE_URI,
                payload,
                spec::ERROR_CODES,
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        Ok(reply["action"].clone())
    }

    /// Decide an action (`task-consent/decision/0.2`). `decision` carries the
    /// action's `challenge` as this approver was shown it, the payload digest
    /// salted with it, and the `actionId`. Signed by this client's own key,
    /// which must be the approver's own DID: the VTC refuses a decision signed
    /// by a delegated key.
    pub async fn decide_action(
        &self,
        decision: &vti_specs::task_consent::decision::v0_2::Payload,
    ) -> Result<vti_specs::task_consent::decision::v0_2::Response, VtcError> {
        use vti_specs::task_consent::decision::v0_2 as spec;
        let payload =
            serde_json::to_value(decision).map_err(|e| VtcError::InvalidPayload(e.to_string()))?;
        let reply = self
            .document(
                <spec::Payload as trust_tasks_rs::Payload>::TYPE_URI,
                payload,
                spec::ERROR_CODES,
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload(reply, "task-consent decision")
    }

    /// Remove a member (offboarding, `vtc/members/admin-remove/0.1`). The VTC
    /// applies its removal disposition and flips the member's status-list
    /// revocation bit. `reason` is an optional admin note. Administrator. For a
    /// fleet, this decommissions a managed VTA.
    pub async fn remove_member(
        &self,
        did: &str,
        reason: Option<&str>,
    ) -> Result<RemoveResult, VtcError> {
        let mut document = serde_json::json!({ "did": did });
        if let Some(reason) = reason {
            document["reason"] = serde_json::json!(reason);
        }
        let payload = self
            .document(
                task::MEMBERS_ADMIN_REMOVE,
                document,
                &[],
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload(payload, "admin-remove")
    }

    /// Update a member's community-defined `extensions` (opaque JSON,
    /// `vtc/members/update/0.1`). A fleet manager records per-member
    /// operational state here — e.g. the assigned `fleet_index` at enrollment,
    /// which the roster then carries (see [`MemberRecord::extensions`]).
    /// Administrator.
    pub async fn update_member_extensions(
        &self,
        did: &str,
        extensions: serde_json::Value,
    ) -> Result<(), VtcError> {
        self.document(
            task::MEMBERS_UPDATE,
            serde_json::json!({ "did": did, "extensions": extensions }),
            &[],
            MAX_DOCUMENT_RESPONSE_BYTES,
        )
        .await?;
        Ok(())
    }

    /// Submit a join request (the applicant side): sign a
    /// `join-requests/submit/0.1` Trust Task with the applicant's holder key and
    /// post it to the document endpoint. Returns the community's verdict —
    /// auto-admit carries the issued VMC + role VAC inline, otherwise the
    /// request is queued for an admin.
    ///
    /// **No bearer token.** The document's `eddsa-jcs-2022` proof *is* the
    /// authentication: the VTC takes the proof's `verificationMethod` DID as the
    /// applicant and requires the document `issuer` to match it
    /// (`vtc-service/src/trust_tasks/mod.rs::resolve_holder`). So this is the
    /// one method that works on a client built with neither
    /// [`connect`](Self::connect) nor [`with_key`](Self::with_key) — an
    /// applicant is by definition not yet a member.
    ///
    /// `applicant_did` is a `did:key` whose seed is `private_key_multibase`. It
    /// is the DID that becomes the member on admission, *not* whatever identity
    /// this client may hold a token for — a fleet manager submitting on behalf
    /// of a VTA signs with that VTA's key.
    ///
    /// **A holder on any other DID method uses
    /// [`submit_join_as`](Self::submit_join_as).** This method's `did:key`
    /// restriction is a property of *this signature* — it derives the
    /// verification method from the identifier — and not of the server, which
    /// resolves the proof's `verificationMethod` through a DID resolver and has
    /// accepted `did:webvh` since the vm-resolver work. A `did:webvh` persona is
    /// the normal case for a holder minted by a VTA, so it must not have to
    /// borrow a `did:key` to join.
    ///
    /// The document is addressed to [`vtc_did`](Self::vtc_did) (SPEC §4.8.2
    /// audience binding), so a signed submit captured from one community cannot
    /// be replayed into another.
    ///
    /// ## Why the key, and not just a body
    ///
    /// This used to POST the VP-framed body to `POST /join-requests`, a route
    /// that no longer exists — the holder-facing join verbs (`submit`/`request`,
    /// `manifest`, `status`) were folded into the single Trust-Task document
    /// endpoint, routed by document `type`. That fold moved the applicant's
    /// authentication from "a signature somewhere inside the body" to "a proof
    /// over the whole document", which is why this signature grew the key.
    pub async fn submit_join(
        &self,
        body: &join_requests::JoinRequestSubmitBody,
        applicant_did: &str,
        private_key_multibase: &str,
    ) -> Result<join_requests::VerdictResponse, VtcError> {
        let key = HolderKey::from_did_key(applicant_did, private_key_multibase)
            .map_err(|e| VtcError::Signing(e.to_string()))?;
        self.submit_join_as(body, &key).await
    }

    /// Submit a join request signed by a holder of **any** DID method.
    ///
    /// The general form of [`submit_join`](Self::submit_join), which is now a
    /// `did:key` convenience wrapper over it. Everything that method's
    /// documentation says about tokens, audience binding and which DID becomes
    /// the member applies here unchanged; the only difference is that the
    /// verification method is named rather than derived.
    ///
    /// A [`HolderKey`] names the verification method the proof will carry — for
    /// a `did:webvh` persona, `did:webvh:<scid>:example.com:glenn#key-0`. The
    /// server takes that method's DID as the applicant, so the key must be one
    /// the holder's *published document* names: a proof this client signs
    /// happily is still refused if the document does not carry the method.
    pub async fn submit_join_as(
        &self,
        body: &join_requests::JoinRequestSubmitBody,
        key: &HolderKey,
    ) -> Result<join_requests::VerdictResponse, VtcError> {
        let payload = serde_json::to_value(body)
            .map_err(|e| VtcError::Url(format!("serialise submit payload: {e}")))?;

        // Over a session the envelope proves the sender, so the VTC never reads
        // a document proof and the holder key is not needed at all — see
        // `resolve_holder`, which short-circuits on `sender_did`. The document
        // still carries its audience binding, which is what stops a submit
        // captured from one community being replayed into another.
        #[cfg(feature = "didcomm")]
        if let Some(documents) = &self.documents {
            let value = documents
                .dispatch_trust_task(
                    join_requests::JOIN_REQUEST_SUBMIT_TYPE,
                    payload,
                    SESSION_TIMEOUT_SECS,
                )
                .await
                .map_err(|e| VtcError::Session(e.to_string()))?;
            return serde_json::from_value(value).map_err(|e| VtcError::Http {
                status: 200,
                body: format!("unexpected submit verdict: {e}"),
            });
        }

        let doc = vta_sdk::trust_task_sign::build_signed_with(
            join_requests::JOIN_REQUEST_SUBMIT_TYPE,
            payload,
            key,
            &self.vtc_did,
        )
        .await
        .map_err(|e| VtcError::Signing(e.to_string()))?;

        // A Trust-Task request is answered with a `#response` document whose
        // payload is the verdict.
        let payload = self
            .post_document(doc, &[], MAX_DOCUMENT_RESPONSE_BYTES)
            .await?;
        serde_json::from_value(payload).map_err(|e| VtcError::Http {
            status: 200,
            body: format!("submit response payload is not a VerdictResponse: {e}"),
        })
    }

    /// List the community's policies (opaque JSON descriptors,
    /// `policy/list/0.3`), following the cursor to completion. Administrator.
    ///
    /// Not [`Self::document_pages`]: `policy/list` names its rows `policies`,
    /// not `items`.
    pub async fn list_policies(&self) -> Result<Vec<serde_json::Value>, VtcError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct PoliciesPage {
            policies: Vec<serde_json::Value>,
            next_cursor: Option<String>,
        }
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut payload = serde_json::json!({});
            if let Some(cursor) = &cursor {
                payload["cursor"] = serde_json::json!(cursor);
            }
            let reply = self
                .document(task::POLICY_LIST, payload, &[], MAX_DOCUMENT_RESPONSE_BYTES)
                .await?;
            let page: PoliciesPage = decode_payload(reply, "policy/list")?;
            out.extend(page.policies);
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        Ok(out)
    }

    /// The membership pair's **bodies** for one member
    /// (`vtc/members/credentials/0.1`). Administrator.
    ///
    /// [`list_members`](Self::list_members) answers "who is a member" with
    /// identifiers; this answers "what did the community issue this member,
    /// and what did they acknowledge": the membership credential, the role
    /// credential, the member-issued acknowledgement, and whether that
    /// acknowledgement's digest was verified against the grant. A member who
    /// holds no credentials is a success with every document absent, not an
    /// error.
    ///
    /// # Errors
    ///
    /// [`VtcError::NotFound`] carrying `vtc/members/credentials:notFound` when
    /// the community has no member with this DID. A 404 without that code
    /// stays [`VtcError::Http`] (see [`VtcError::NotFound`]).
    pub async fn member_credentials(
        &self,
        did: &str,
    ) -> Result<members_credentials::Response, VtcError> {
        let payload = self
            .document(
                task::MEMBERS_CREDENTIALS,
                serde_json::json!({ "did": did }),
                members_credentials::ERROR_CODES,
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload(payload, "members/credentials")
    }

    /// Fetch one policy revision by id (`policy/get/0.1`): the `{ policy }`
    /// response, whose module carries the Rego source. Administrator.
    pub async fn get_policy(&self, id: &str) -> Result<serde_json::Value, VtcError> {
        self.document(
            task::POLICY_GET,
            serde_json::json!({ "id": id }),
            &[],
            MAX_DOCUMENT_RESPONSE_BYTES,
        )
        .await
    }

    /// Upload a new Rego policy module for `purpose` (`"join"`, `"removal"`,
    /// …) — `policy/upsert/0.3`. Returns the `policy/upsert` response
    /// (`{ policy, created }`, with the id, version and source hash on
    /// `policy`). Administrator. Upload alone does not activate it — call
    /// [`activate_policy`](Self::activate_policy).
    ///
    /// The body is the generated [`policy_upsert::Payload`]: `name` (the
    /// purpose, as the admin console names modules), `module` (the Rego
    /// source) and the purpose again under `ext`
    /// ([`POLICY_PURPOSE_EXT_KEY`]), which is where a VTC reads it. A payload
    /// the schema refuses is [`VtcError::InvalidPayload`], before any request.
    pub async fn upload_policy(
        &self,
        purpose: &str,
        rego_source: &str,
    ) -> Result<serde_json::Value, VtcError> {
        let payload = policy_upload_payload(purpose, rego_source)?;
        let body =
            serde_json::to_value(&payload).map_err(|e| VtcError::InvalidPayload(e.to_string()))?;
        self.document(task::POLICY_UPSERT, body, &[], MAX_DOCUMENT_RESPONSE_BYTES)
            .await
    }

    /// Activate a previously-uploaded policy revision (make it live for
    /// decisions of its purpose, `policy/activate/0.1`). Administrator.
    ///
    /// The task names the purpose the revision is bound to, and this method
    /// takes only the id, so it reads the revision first
    /// ([`get_policy`](Self::get_policy)) for the purpose its upload recorded
    /// under [`POLICY_PURPOSE_EXT_KEY`].
    pub async fn activate_policy(&self, id: &str) -> Result<serde_json::Value, VtcError> {
        let revision = self.get_policy(id).await?;
        let purpose = revision
            .pointer("/policy/ext")
            .and_then(|ext| ext.get(POLICY_PURPOSE_EXT_KEY))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| VtcError::Http {
                status: 200,
                body: format!(
                    "policy {id} names no purpose under ext.{POLICY_PURPOSE_EXT_KEY}: {revision}"
                ),
            })?
            .to_string();
        self.document(
            task::POLICY_ACTIVATE,
            serde_json::json!({ "id": id, "purpose": purpose }),
            &[],
            MAX_DOCUMENT_RESPONSE_BYTES,
        )
        .await
    }

    // -----------------------------------------------------------------------
    // Peer identity vetting — the community-admin surface
    // -----------------------------------------------------------------------

    /// Every vetter grant, newest first (`vtc/vetting/vetters/grants/list/0.1`).
    ///
    /// Each row carries the member, validity, revocation, whether it is live,
    /// whether an admin or the automatic sweep issued it, and the vetter's
    /// profile summary. `GET /v1/vetting/vetters`'s dedicated, admin-bearer
    /// REST mount had no caller left once `vtc-client` and the admin console
    /// signed this document instead (tt-tf#689) — see [`Self::vetter_grants`],
    /// which this wraps for callers still expecting the old response shape.
    pub async fn list_vetter_grants(&self) -> Result<vetting::VetterGrantListResponse, VtcError> {
        Ok(vetting::VetterGrantListResponse {
            vetters: self.vetter_grants().await?,
        })
    }

    /// Install a delivered log for the community's own self-hosted DID
    /// (`did-management/did/register/0.1`). Unrestricted administrator.
    ///
    /// `register` carries the DID's complete `did:webvh` log as `didData`, at
    /// `path: ".well-known"` — the one slot a self-hosted community serves.
    /// The log is typically fetched from the VTA that holds the DID's keys
    /// with `pnm did-mgmt dids get-log`. The community verifies every entry,
    /// refuses a log that drops or rewrites one it serves, and serves the
    /// result at once; re-sending the log already served changes nothing. A
    /// community whose DID has a path is on a DID host, which gets new entries
    /// from the VTA directly, and is refused here.
    pub async fn install_did_log(
        &self,
        register: &did_register::v0_1::Payload,
    ) -> Result<did_register::v0_1::Response, VtcError> {
        let payload =
            serde_json::to_value(register).map_err(|e| VtcError::InvalidPayload(e.to_string()))?;
        let reply = self
            .document(
                task::DID_REGISTER,
                payload,
                &[],
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload(reply, "did/register")
    }

    /// Name a current member a vetter (`vtc/vetting/vetters/grant/0.1`).
    /// Administrator.
    ///
    /// `grant` is the task's payload: `validitySeconds` is one day to two
    /// years, and absent takes the community's default of one year. A member
    /// already holding a live grant gets that grant back with
    /// [`VetterGrant::created`] `false`.
    ///
    /// The task's response does not say which happened, so this asks first
    /// ([`show_vetter`](Self::show_vetter)): `created` is `false` when the
    /// member held a live grant before the call. It is a reading for the
    /// operator's message, not a guarantee — a grant made by someone else
    /// between the two calls is reported as this call's.
    pub async fn grant_vetter(
        &self,
        grant: &vetting::vetters::grant::v0_1::Payload,
    ) -> Result<VetterGrant, VtcError> {
        let before = self.show_vetter(grant.member_did.as_str()).await?;
        let already_live = matches!(
            before.status,
            vetting::vetters::show::v0_1::GrantStatus::Live
        );
        let payload =
            serde_json::to_value(grant).map_err(|e| VtcError::InvalidPayload(e.to_string()))?;
        let reply = self
            .document(
                task::VETTING_VETTERS_GRANT,
                payload,
                &[],
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        Ok(VetterGrant {
            created: !already_live,
            grant: decode_payload(reply, "vetting/vetters/grant")?,
        })
    }

    /// One vetter's grant status by DID (`vtc/vetting/vetters/show/0.1`).
    /// Administrator, or any identified caller.
    ///
    /// This is the question the grant listing cannot answer: a vetter who never
    /// published a profile and one whose grant was revoked are both simply
    /// absent from it. `status` separates them — `live`, `revoked`, `expired`
    /// or `none` — and for a live grant, `listed` says whether the vetter
    /// chose to appear in the directory.
    ///
    /// `none` is an answer, not a failure: it means this community holds no
    /// vetter grant for that DID, and deliberately says nothing about whether
    /// the DID is a member.
    ///
    /// A `live` answer is a reading at a moment, not evidence: a grant can be
    /// revoked a second later, and eligibility is proven by the vetter's own
    /// credential in `vetting/request`.
    pub async fn show_vetter(
        &self,
        vetter_did: &str,
    ) -> Result<vetting::vetters::show::v0_1::Response, VtcError> {
        let reply = self
            .document(
                task::VETTING_VETTERS_SHOW,
                serde_json::json!({ "vetterDid": vetter_did }),
                &[],
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload(reply, "vetting/vetters/show")
    }

    /// Revoke an endorsement by id (`vtc/endorsements/revoke/0.1`) — how a
    /// vetter grant is withdrawn. Administrator or Issuer. Revoking a grant
    /// also deletes the vetter's profile.
    pub async fn revoke_endorsement(
        &self,
        endorsement_id: &str,
    ) -> Result<EndorsementRevocation, VtcError> {
        let reply = self
            .document(
                task::ENDORSEMENTS_REVOKE,
                serde_json::json!({ "endorsementId": endorsement_id }),
                &[],
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload(reply, "endorsements/revoke")
    }

    /// Renew the caller's own membership (`vtc/members/renew/0.1`) —
    /// re-issues the VMC + role VAC. Self-service: the signer renews
    /// **their own** membership; there is no console-key delegation.
    pub async fn renew(&self) -> Result<MemberRenewal, VtcError> {
        let reply = self
            .document(
                task::MEMBERS_RENEW,
                serde_json::json!({}),
                &[],
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload(reply, "members/renew")
    }

    /// Open a DID-rotation ceremony for the caller's own membership
    /// (`vtc/members/rotate-challenge/0.1`). `reason` is self-asserted and
    /// not covered by either rotation signature. Complete with
    /// [`Self::rotate`].
    pub async fn rotate_challenge(
        &self,
        reason: Option<RotationReason>,
    ) -> Result<RotationChallenge, VtcError> {
        let mut payload = serde_json::json!({});
        if let Some(reason) = reason {
            payload["reason"] = serde_json::to_value(reason)
                .map_err(|e| VtcError::InvalidPayload(e.to_string()))?;
        }
        let reply = self
            .document(
                task::MEMBERS_ROTATE_CHALLENGE,
                payload,
                &[],
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload(reply, "members/rotate-challenge")
    }

    /// Complete a DID rotation opened by [`Self::rotate_challenge`]
    /// (`vtc/members/rotate/0.1`). The signer must be `old_did`;
    /// `old_signature` and `new_signature` are each a hex-encoded Ed25519
    /// signature over the challenge's canonical payload (its
    /// `signingPayloadHex`, with `newDid` substituted into
    /// `canonicalTemplate`) — proving control of both keys.
    pub async fn rotate(
        &self,
        rotation_id: &str,
        old_did: &str,
        new_did: &str,
        old_signature: &str,
        new_signature: &str,
    ) -> Result<MemberRotated, VtcError> {
        let reply = self
            .document(
                task::MEMBERS_ROTATE,
                serde_json::json!({
                    "rotationId": rotation_id,
                    "oldDid": old_did,
                    "newDid": new_did,
                    "oldSignature": old_signature,
                    "newSignature": new_signature,
                }),
                &[],
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload(reply, "members/rotate")
    }

    /// Clear a member's personhood flag
    /// (`vtc/members/personhood/revoke/0.1`). The subject themselves, or an
    /// administrator.
    pub async fn revoke_personhood(&self, did: &str) -> Result<PersonhoodRevocation, VtcError> {
        let reply = self
            .document(
                task::MEMBERS_PERSONHOOD_REVOKE,
                serde_json::json!({ "did": did }),
                &[],
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload(reply, "members/personhood/revoke")
    }

    /// List the Verifiable Relationship Credentials recorded for member
    /// `did`, following the cursor to completion
    /// (`vtc/relationships/list/0.3`). Any current member or administrator.
    pub async fn list_relationships(&self, did: &str) -> Result<Vec<RelationshipRecord>, VtcError> {
        self.document_pages(
            task::RELATIONSHIPS_LIST,
            serde_json::json!({ "did": did }),
            "relationships/list",
        )
        .await
    }

    /// Publish a self-issued Verifiable Relationship Credential
    /// (`vtc/relationships/publish/0.2`). `pop` proves control of the VRC's
    /// `issuer` key when that is not the caller's own membership DID — an
    /// edge issued under a pairwise relationship DID; omit it otherwise.
    pub async fn publish_relationship(
        &self,
        vrc: serde_json::Value,
        pop: Option<serde_json::Value>,
    ) -> Result<RelationshipPublished, VtcError> {
        let mut payload = serde_json::json!({ "vrc": vrc });
        if let Some(pop) = pop {
            payload["pop"] = pop;
        }
        let reply = self
            .document(
                task::RELATIONSHIPS_PUBLISH,
                payload,
                &[],
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload(reply, "relationships/publish")
    }

    /// Revoke a Verifiable Relationship Credential by id
    /// (`vtc/relationships/revoke/0.2`). The edge's own issuer — directly, or
    /// by proving control of a pairwise relationship DID via `pop` — or an
    /// administrator; any other caller, or a `pop` that fails to verify, gets
    /// the same `notFound` a missing id would (anti-probing).
    ///
    /// `pop` is a `VrcRevokeAuthorization`: `{ type: "VrcRevokeAuthorization",
    /// documentId, relationship, proof }`, signed by the relationship's own
    /// `issuerDid`, with `documentId` set to this call's own document `id` and
    /// `relationship` set to `id`. Required only when the edge was published
    /// under a relationship DID that is not the caller's own membership DID;
    /// omit it when revoking an edge you issued under your own DID, or when
    /// revoking as an administrator.
    pub async fn revoke_relationship(
        &self,
        id: &str,
        pop: Option<serde_json::Value>,
    ) -> Result<RelationshipRevoked, VtcError> {
        let mut payload = serde_json::json!({ "id": id });
        if let Some(pop) = pop {
            payload["pop"] = pop;
        }
        let reply = self
            .document(
                task::RELATIONSHIPS_REVOKE,
                payload,
                &[],
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload(reply, "relationships/revoke")
    }

    /// Mint a Verifiable Statement Credential under a registered predicate
    /// (`vtc/endorsements/issue/0.1`): `type_uri` is the predicate IRI and
    /// `claim` becomes `credentialSubject.object.value`. An `Admin` or `Issuer` ACL row.
    /// `valid_for_seconds` overrides the community's default (30 days).
    pub async fn issue_endorsement(
        &self,
        subject_did: &str,
        type_uri: &str,
        claim: serde_json::Value,
        valid_for_seconds: Option<u64>,
    ) -> Result<EndorsementIssued, VtcError> {
        self.issue_endorsement_with_ext(subject_did, type_uri, claim, valid_for_seconds, None)
            .await
    }

    /// [`Self::issue_endorsement`] with the payload's vendor-namespaced `ext`.
    ///
    /// Under `vetted/1` — the community recording its own identity check —
    /// `{"org.openvtc.uniqueness": {"pseudonym": "<value>"}}` binds the person's
    /// uniqueness pseudonym to the subject server-side, so the community's
    /// `personhood.singleMembership` can be satisfied by that check. The
    /// pseudonym is never written into the credential.
    pub async fn issue_endorsement_with_ext(
        &self,
        subject_did: &str,
        type_uri: &str,
        claim: serde_json::Value,
        valid_for_seconds: Option<u64>,
        ext: Option<serde_json::Value>,
    ) -> Result<EndorsementIssued, VtcError> {
        let mut payload = serde_json::json!({
            "subjectDid": subject_did,
            "typeUri": type_uri,
            "claim": claim,
        });
        if let Some(secs) = valid_for_seconds {
            payload["validitySeconds"] = serde_json::json!(secs);
        }
        if let Some(ext) = ext {
            payload["ext"] = ext;
        }
        let reply = self
            .document(
                task::ENDORSEMENTS_ISSUE,
                payload,
                &[],
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload(reply, "endorsements/issue")
    }

    /// Every vetter grant, newest first (`vtc/vetting/vetters/grants/list/0.1`).
    /// Signed document; the console's own key or the operator's admin session
    /// key, depending on what this client was built with.
    pub async fn vetter_grants(&self) -> Result<Vec<vetting::VetterGrantRow>, VtcError> {
        self.document_pages(
            task::VETTING_VETTERS_GRANTS_LIST,
            serde_json::json!({}),
            "vetting/vetters/grants/list",
        )
        .await
    }

    /// The automatic vetter-grant configuration and the last sweep
    /// (`vtc/vetting/auto-grant/show/0.1`).
    pub async fn auto_grant(&self) -> Result<vetting::AutoGrantStatus, VtcError> {
        let reply = self
            .document(
                task::VETTING_AUTO_GRANT_SHOW,
                serde_json::json!({}),
                &[],
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload::<AutoGrantShowResponse>(reply, "vetting/auto-grant/show")
            .map(|r| r.auto_grant)
    }

    /// Replace the automatic vetter-grant configuration
    /// (`vtc/vetting/auto-grant/update/0.1`). An absent member takes its
    /// default, so read the current configuration first to change one value.
    pub async fn configure_auto_grant(
        &self,
        config: &vetting::AutoGrantConfig,
    ) -> Result<vetting::AutoGrantStatus, VtcError> {
        let payload = serde_json::to_value(config)
            .map_err(|e| VtcError::Signing(format!("auto-grant config: {e}")))?;
        let reply = self
            .document(
                task::VETTING_AUTO_GRANT_UPDATE,
                payload,
                &[],
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload::<AutoGrantShowResponse>(reply, "vetting/auto-grant/update")
            .map(|r| r.auto_grant)
    }

    /// How the community presents itself to an applicant's client
    /// (`vtc/community/branding/show/0.1`) — the join manifest 0.2 `branding`.
    pub async fn branding(
        &self,
    ) -> Result<join_requests::manifest::v0_4::CommunityBranding, VtcError> {
        let reply = self
            .document(
                task::COMMUNITY_BRANDING_SHOW,
                serde_json::json!({}),
                &[],
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload::<BrandingResponse>(reply, "community/branding/show").map(|r| r.branding)
    }

    /// Replace the community's branding (`vtc/community/branding/update/0.1`)
    /// and return what was stored. Every member is optional; an absent member
    /// is cleared.
    pub async fn set_branding(
        &self,
        branding: &join_requests::manifest::v0_4::CommunityBranding,
    ) -> Result<join_requests::manifest::v0_4::CommunityBranding, VtcError> {
        let reply = self
            .document(
                task::COMMUNITY_BRANDING_UPDATE,
                serde_json::json!({ "branding": branding }),
                &[],
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload::<BrandingResponse>(reply, "community/branding/update").map(|r| r.branding)
    }

    /// What the community asks an applicant to tell it about themselves
    /// (`vtc/community/requested-attributes/show/0.1`) — the join manifest 0.2
    /// `requestedAttributes`.
    pub async fn requested_attributes(
        &self,
    ) -> Result<Vec<join_requests::manifest::v0_4::ResponseRequestedAttributesItem>, VtcError> {
        let reply = self
            .document(
                task::COMMUNITY_REQUESTED_ATTRIBUTES_SHOW,
                serde_json::json!({}),
                &[],
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload::<RequestedAttributesResponse>(reply, "community/requested-attributes/show")
            .map(|r| r.requested_attributes)
    }

    /// Replace what the community asks applicants to tell it
    /// (`vtc/community/requested-attributes/update/0.1`). An empty list asks
    /// for nothing.
    pub async fn set_requested_attributes(
        &self,
        requested: &[join_requests::manifest::v0_4::ResponseRequestedAttributesItem],
    ) -> Result<Vec<join_requests::manifest::v0_4::ResponseRequestedAttributesItem>, VtcError> {
        let reply = self
            .document(
                task::COMMUNITY_REQUESTED_ATTRIBUTES_UPDATE,
                serde_json::json!({ "requestedAttributes": requested }),
                &[],
                MAX_DOCUMENT_RESPONSE_BYTES,
            )
            .await?;
        decode_payload::<RequestedAttributesResponse>(
            reply,
            "community/requested-attributes/update",
        )
        .map(|r| r.requested_attributes)
    }

    /// Every vetting statement withdrawal notice, newest first, with the
    /// admissions each touches (`vtc/vetting/revocations/list/0.1`).
    pub async fn vetting_revocations(&self) -> Result<Vec<VettingRevocation>, VtcError> {
        self.document_pages(
            task::VETTING_REVOCATIONS_LIST,
            serde_json::json!({}),
            "vetting/revocations/list",
        )
        .await
    }

    // -----------------------------------------------------------------------
    // Audit and backup — the super-admin surface `cnm audit` / `cnm backup`
    // drive
    // -----------------------------------------------------------------------

    /// Walk the community's audit hash chain and its signed checkpoints
    /// (`audit/verify/0.1`). Unrestricted administrator.
    ///
    /// Returns the report as the VTC sends it (`verified`, `entriesExamined`,
    /// `checkpoints`, `chainBreak`, …). A report is not a pass: read
    /// `verified` and `checkpoints.status`.
    pub async fn audit_verify(&self) -> Result<serde_json::Value, VtcError> {
        self.document(
            task::AUDIT_VERIFY,
            serde_json::json!({}),
            &[],
            MAX_AUDIT_VERIFY_RESPONSE_BYTES,
        )
        .await
    }

    /// Export the community's state as an encrypted `vtc-backup-v1` envelope.
    /// Unrestricted administrator.
    ///
    /// **Over a DIDComm or TSP session only** (a client from
    /// [`connect_didcomm`](Self::connect_didcomm) or
    /// [`connect_tsp`](Self::connect_tsp)). The request carries the backup
    /// password and the reply is the backup it opens, so the VTC refuses both
    /// over REST, where they would exist in plaintext wherever TLS terminates
    /// (trustoverip/dtgwg-trust-tasks-tf#646). The bundle moves with the
    /// `backup/*` chunked transfer: `initiate-export`, one `get-chunk` per
    /// chunk (each checked against its manifest digest), the whole checked
    /// against the committed digest and size, then `complete-export`.
    ///
    /// Returns the **envelope itself** — the object [`import_backup`](Self::import_backup)
    /// takes back — as opaque JSON: it carries the community's signing key, and
    /// a caller only ever saves it or hands it back.
    pub async fn export_backup(
        &self,
        password: &str,
        include_audit: bool,
    ) -> Result<serde_json::Value, VtcError> {
        use vti_specs::backup::{
            complete_export::v0_1 as complete, get_chunk::v0_1 as get_chunk,
            initiate_export::v0_1 as initiate,
        };
        let bad = |why: String| VtcError::Http {
            status: 200,
            body: why,
        };

        let started = self
            .backup_document(
                <initiate::Payload as trust_tasks_rs::Payload>::TYPE_URI,
                serde_json::json!({
                    "password": password,
                    "includeAudit": include_audit,
                    "algorithm": backup_chunks::ALGORITHM,
                    "maxChunkSize": backup_chunks::CHUNK_SIZE,
                }),
                initiate::ERROR_CODES,
            )
            .await?;
        let d = &started["descriptor"];
        let bundle_id = d["bundleId"]
            .as_str()
            .ok_or_else(|| bad("the export descriptor names no bundle".into()))?
            .to_string();
        let digests: Vec<String> = d["chunks"]["chunkDigests"]
            .as_array()
            .ok_or_else(|| bad("the export descriptor carries no chunk manifest".into()))?
            .iter()
            .map(|v| v.as_str().unwrap_or_default().to_string())
            .collect();
        let expected_sha = d["expectedSha256"].as_str().unwrap_or_default().to_string();
        let expected_size = d["expectedSizeBytes"].as_u64().unwrap_or(0);
        if expected_size as usize > MAX_BACKUP_RESPONSE_BYTES {
            return Err(bad(format!(
                "the export is {expected_size} bytes, over this client's {MAX_BACKUP_RESPONSE_BYTES}"
            )));
        }

        let mut bytes = Vec::with_capacity(expected_size as usize);
        for (index, digest) in digests.iter().enumerate() {
            let chunk = self
                .backup_document(
                    <get_chunk::Payload as trust_tasks_rs::Payload>::TYPE_URI,
                    serde_json::json!({ "bundleId": bundle_id, "index": index }),
                    get_chunk::ERROR_CODES,
                )
                .await?;
            let data = backup_chunks::decode(chunk["data"].as_str().unwrap_or_default())
                .ok_or_else(|| bad(format!("chunk {index} is not base64url")))?;
            if backup_chunks::digest(&data) != *digest {
                return Err(bad(format!(
                    "chunk {index} does not match the manifest the export committed to"
                )));
            }
            bytes.extend_from_slice(&data);
            if bytes.len() as u64 > expected_size {
                return Err(bad("the chunks exceed the committed size".into()));
            }
        }
        if bytes.len() as u64 != expected_size || backup_chunks::sha256_hex(&bytes) != expected_sha
        {
            return Err(bad(
                "the assembled export does not match the committed digest and size".into(),
            ));
        }
        self.backup_document(
            <complete::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            serde_json::json!({ "bundleId": bundle_id }),
            complete::ERROR_CODES,
        )
        .await?;

        match serde_json::from_slice::<serde_json::Value>(&bytes) {
            Ok(envelope @ serde_json::Value::Object(_)) => Ok(envelope),
            _ => Err(bad("the exported bundle is not a backup envelope".into())),
        }
    }

    /// Upload a backup envelope and preview or restore it, in one call:
    /// [`upload_backup`](Self::upload_backup), then
    /// [`finalize_backup_import`](Self::finalize_backup_import). Unrestricted
    /// administrator. **Over a DIDComm or TSP session only**, as
    /// [`export_backup`](Self::export_backup).
    ///
    /// The VTC restores (`confirm` true) only after a step-up bound to the
    /// uploaded bundle, which this call cannot answer: each call uploads
    /// another. Use the two steps to restore.
    pub async fn import_backup(
        &self,
        backup: &serde_json::Value,
        password: &str,
        confirm: bool,
    ) -> Result<serde_json::Value, VtcError> {
        let bundle_id = self.upload_backup(backup).await?;
        self.finalize_backup_import(&bundle_id, password, confirm)
            .await
    }

    /// Preview or restore an uploaded backup (`backup/finalize-import/0.1`).
    ///
    /// With `confirm` false this is a preview: the VTC decrypts and counts
    /// the rows and changes nothing. With `confirm` true it **replaces** the
    /// community's state, and the reply's `status` is `committed`.
    ///
    /// # Errors
    /// A restore needs a passkey gesture bound to this bundle: the
    /// [`VtcError::Refused`] that asks for it carries it
    /// ([`git_ns::step_up_request`]). Once it is made, call this again with
    /// the same `bundle_id`. [`VtcError::Parked`] when other administrators
    /// have to approve: the restore runs when they have.
    pub async fn finalize_backup_import(
        &self,
        bundle_id: &str,
        password: &str,
        confirm: bool,
    ) -> Result<serde_json::Value, VtcError> {
        use vti_specs::backup::finalize_import::v0_1 as finalize;
        let type_uri = <finalize::Payload as trust_tasks_rs::Payload>::TYPE_URI;
        let payload = serde_json::json!({
            "bundleId": bundle_id, "password": password, "confirm": confirm,
        });
        // The whole refusal is wanted, for the step-up in it.
        #[cfg(feature = "didcomm")]
        if self.documents.is_some() {
            return self
                .session_task(type_uri, payload, finalize::ERROR_CODES)
                .await;
        }
        self.backup_document(type_uri, payload, finalize::ERROR_CODES)
            .await
    }

    /// Upload a backup envelope with the `backup/*` chunked transfer
    /// (`initiate-import`, `put-chunk` per chunk) and return its bundle id,
    /// for [`finalize_backup_import`](Self::finalize_backup_import). The VTC
    /// drops a bundle five minutes after its last use.
    pub async fn upload_backup(&self, backup: &serde_json::Value) -> Result<String, VtcError> {
        use vti_specs::backup::{initiate_import::v0_1 as initiate, put_chunk::v0_1 as put_chunk};
        let bytes = serde_json::to_vec(backup).map_err(|e| VtcError::Http {
            status: 0,
            body: format!("serialise the backup: {e}"),
        })?;
        let chunks: Vec<&[u8]> = bytes.chunks(backup_chunks::CHUNK_SIZE as usize).collect();
        let digests: Vec<String> = chunks.iter().map(|c| backup_chunks::digest(c)).collect();

        let slot = self
            .backup_document(
                <initiate::Payload as trust_tasks_rs::Payload>::TYPE_URI,
                serde_json::json!({
                    "algorithm": backup_chunks::ALGORITHM,
                    "expectedSha256": backup_chunks::sha256_hex(&bytes),
                    "expectedSizeBytes": bytes.len(),
                    "chunks": {
                        "chunkSize": backup_chunks::CHUNK_SIZE,
                        "chunkCount": chunks.len(),
                        "chunkDigests": digests,
                    },
                }),
                initiate::ERROR_CODES,
            )
            .await?;
        let bundle_id = slot["descriptor"]["bundleId"]
            .as_str()
            .ok_or_else(|| VtcError::Http {
                status: 200,
                body: "the import slot names no bundle".into(),
            })?
            .to_string();
        for (index, chunk) in chunks.iter().enumerate() {
            self.backup_document(
                <put_chunk::Payload as trust_tasks_rs::Payload>::TYPE_URI,
                serde_json::json!({
                    "bundleId": bundle_id,
                    "index": index,
                    "digestMultibase": digests[index],
                    "data": backup_chunks::encode(chunk),
                }),
                put_chunk::ERROR_CODES,
            )
            .await?;
        }
        Ok(bundle_id)
    }

    /// One `backup/*` document over this client's session, or a refusal when
    /// the client has none: the VTC serves a backup only end to end.
    async fn backup_document(
        &self,
        type_uri: &str,
        payload: serde_json::Value,
        declared: &[trust_tasks_rs::DeclaredErrorCode],
    ) -> Result<serde_json::Value, VtcError> {
        #[cfg(feature = "didcomm")]
        if self.documents.is_some() {
            return self
                .document(type_uri, payload, declared, MAX_BACKUP_RESPONSE_BYTES)
                .await;
        }
        let _ = (type_uri, payload, declared);
        Err(VtcError::Session(
            "a community backup moves only over DIDComm or TSP: connect with connect_didcomm \
             or connect_tsp (the VTC refuses a backup over REST)"
                .into(),
        ))
    }
}

/// Read a `#response` document's payload as the verb's result type.
fn decode_payload<T: serde::de::DeserializeOwned>(
    payload: serde_json::Value,
    verb: &str,
) -> Result<T, VtcError> {
    serde_json::from_value(payload).map_err(|e| VtcError::Http {
        status: 200,
        body: format!("{verb} response payload has an unexpected shape: {e}"),
    })
}

/// Classify a `trust-task-error` document from the document endpoint.
///
/// [`VtcError::NotFound`] when the refusal carries one of the task's declared
/// codes **and** says the thing is absent — the spine marks that with
/// `details.reason` ([`vta_sdk::protocols::trust_task_reject_reasons::NOT_FOUND`]) beside the code (#1219) — and
/// [`VtcError::Http`] with the document's text otherwise.
fn document_error(
    status: u16,
    payload: &serde_json::Value,
    body: String,
    declared: &[trust_tasks_rs::DeclaredErrorCode],
) -> VtcError {
    let code = payload.get("code").and_then(serde_json::Value::as_str);
    let reason = payload
        .pointer("/details/reason")
        .and_then(serde_json::Value::as_str);
    if let Some(code) = code
        && declared.iter().any(|d| d.code == code)
        && (reason == Some(vta_sdk::protocols::trust_task_reject_reasons::NOT_FOUND)
            || status == 404)
    {
        return VtcError::NotFound {
            code: code.to_string(),
            message: payload
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string(),
        };
    }
    VtcError::Http { status, body }
}

/// The `policy/upsert/0.3` payload for a module serving `purpose`, built on
/// the generated type so the schema's bounds are checked before sending.
fn policy_upload_payload(
    purpose: &str,
    rego_source: &str,
) -> Result<policy_upsert::Payload, VtcError> {
    let key: policy_upsert::ExtKey = POLICY_PURPOSE_EXT_KEY
        .parse()
        .map_err(|e| VtcError::InvalidPayload(format!("ext key: {e}")))?;
    let ext = policy_upsert::Ext::from(std::collections::HashMap::from([(
        key,
        serde_json::Value::String(purpose.to_string()),
    )]));
    policy_upsert::Payload::try_from(
        policy_upsert::Payload::builder()
            .name(purpose)
            .module(rego_source)
            .ext(Some(ext)),
    )
    .map_err(|e| VtcError::InvalidPayload(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Discovery reads the `VTCRest` service by `type`, whatever its `#id`,
    /// and never mistakes a VTA's `VTARest` for it.
    #[test]
    fn api_base_is_read_from_the_vtc_rest_service_by_type() {
        let doc = serde_json::json!({
            "id": "did:webvh:Qm:vtc.example.com",
            "service": [
                { "id": "#rest", "type": "VTARest", "serviceEndpoint": "https://vta.example.com" },
                { "id": "#anything", "type": ["VTCRest"], "serviceEndpoint": "https://vtc.example.com/v1/" },
            ],
        });
        assert_eq!(
            api_base_from_did_document(&doc).as_deref(),
            Some("https://vtc.example.com/v1")
        );
        let vta_only = serde_json::json!({
            "service": [{ "id": "#vtc-rest", "type": "VTARest", "serviceEndpoint": "https://x" }],
        });
        assert_eq!(api_base_from_did_document(&vta_only), None);
        assert_eq!(api_base_from_did_document(&serde_json::json!({})), None);
    }

    /// KR-15: a DID minted before #1615 advertises the bare origin; it is read
    /// as the `/v1` mount, and an endpoint that names a path is left alone.
    #[test]
    fn a_bare_origin_vtc_rest_endpoint_is_read_as_the_v1_mount() {
        let with = |endpoint: &str| {
            api_base_from_did_document(&serde_json::json!({
                "service": [{ "type": "VTCRest", "serviceEndpoint": endpoint }],
            }))
        };
        for bare in ["https://vtc.example.com", "https://vtc.example.com/"] {
            assert_eq!(with(bare).as_deref(), Some("https://vtc.example.com/v1"));
        }
        assert_eq!(
            with("https://vtc.example.com:8443/v1").as_deref(),
            Some("https://vtc.example.com:8443/v1")
        );
        assert_eq!(
            with("https://example.com/vtc/v1").as_deref(),
            Some("https://example.com/vtc/v1")
        );
    }

    #[tokio::test]
    async fn vetting_admin_methods_without_a_key_are_not_authenticated() {
        let client = VtcClient::anonymous("https://vtc.example.com/v1", "did:web:vtc");
        assert!(matches!(
            client.list_vetter_grants().await,
            Err(VtcError::NotAuthenticated)
        ));
        assert!(matches!(
            client
                .grant_vetter(
                    &serde_json::from_value(serde_json::json!({ "memberDid": "did:key:z" }))
                        .unwrap()
                )
                .await,
            Err(VtcError::NotAuthenticated)
        ));
        assert!(matches!(
            client.revoke_endorsement("e1").await,
            Err(VtcError::NotAuthenticated)
        ));
        assert!(matches!(
            client.auto_grant().await,
            Err(VtcError::NotAuthenticated)
        ));
        assert!(matches!(
            client.branding().await,
            Err(VtcError::NotAuthenticated)
        ));
        assert!(matches!(
            client.vetting_revocations().await,
            Err(VtcError::NotAuthenticated)
        ));
    }

    #[test]
    fn a_withdrawal_row_deserializes_from_the_vtc_shape() {
        let row: VettingRevocation = serde_json::from_value(serde_json::json!({
            "issuer": "did:key:zCarol",
            "statementId": "urn:uuid:s1",
            "statementDigestMultibase": "zDigest",
            "reason": "mistake",
            "recordedAt": "2026-09-01T00:00:00Z",
            "reviewState": "needsReview",
            "affectedJoinRequests": ["3f1c9a52-8c1e-4f2b-9d7a-0b6e5c4d3a21"],
            "affectedMembers": ["did:key:zAlice"]
        }))
        .unwrap();
        assert_eq!(row.review_state, "needsReview");
        assert_eq!(row.affected_members, vec!["did:key:zAlice"]);
    }

    /// A holder on any DID method can name its verification method, which is
    /// the whole point of the general submit path.
    ///
    /// A `did:webvh` persona is what a VTA actually mints, so a client that
    /// could only sign as a `did:key` forced every such holder to borrow an
    /// identity it does not otherwise use — and the borrowed one is the DID
    /// that would have become the member.
    #[test]
    fn a_holder_key_names_any_did_method() {
        let webvh = HolderKey::new(
            "did:webvh:QmScid:example.com:glenn#key-0",
            "z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq",
        )
        .expect("a did:webvh verification method is a verification method");
        assert_eq!(webvh.holder_did(), "did:webvh:QmScid:example.com:glenn");

        // …and the `did:key` wrapper still derives its own, so the common case
        // keeps its shorter call.
        let key = HolderKey::from_did_key(
            "did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG",
            "z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq",
        )
        .expect("a did:key derives its verification method");
        assert!(key.verification_method().starts_with("did:key:"));
    }

    /// A verification method with no fragment names no key, and is refused at
    /// construction rather than producing a proof nothing can resolve.
    #[test]
    fn a_did_without_a_fragment_is_not_a_verification_method() {
        assert!(HolderKey::new("did:webvh:QmScid:example.com:glenn", "z3u2").is_err());
    }

    /// A refusal from the document endpoint that names a declared code and
    /// carries the `not_found` marker is the typed `NotFound` — whatever HTTP
    /// status it came with (the VTC answers a declared refusal with 422).
    #[test]
    fn a_declared_not_found_document_refusal_is_typed() {
        let code = members_credentials::error_codes::NOT_FOUND.code;
        let payload = serde_json::json!({
            "code": code,
            "message": "member not found",
            "details": { "reason": vta_sdk::protocols::trust_task_reject_reasons::NOT_FOUND },
        });
        match document_error(
            422,
            &payload,
            String::new(),
            members_credentials::ERROR_CODES,
        ) {
            VtcError::NotFound { code: got, message } => {
                assert_eq!(got, code);
                assert_eq!(message, "member not found");
            }
            other => panic!("expected NotFound, got {other:?}"),
        }
    }

    /// Neither half alone is enough: an undeclared code stays `Http`, and so
    /// does a declared code without the absence marker.
    #[test]
    fn a_document_refusal_is_not_found_only_when_both_halves_say_so() {
        let undeclared = serde_json::json!({
            "code": "permissionDenied",
            "details": { "reason": vta_sdk::protocols::trust_task_reject_reasons::NOT_FOUND },
        });
        assert!(matches!(
            document_error(
                403,
                &undeclared,
                "b".into(),
                members_credentials::ERROR_CODES
            ),
            VtcError::Http { status: 403, .. }
        ));
        let unmarked = serde_json::json!({
            "code": members_credentials::error_codes::NOT_FOUND.code,
        });
        assert!(matches!(
            document_error(422, &unmarked, "b".into(), members_credentials::ERROR_CODES),
            VtcError::Http { status: 422, .. }
        ));
    }

    /// The admin verbs say which argument is missing rather than failing as a
    /// malformed URL: a key-holding client with no REST base (and no session)
    /// has nowhere to post the signed document.
    #[tokio::test]
    async fn an_admin_verb_without_a_rest_base_says_so() {
        let key = HolderKey::from_did_key(
            "did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG",
            "z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq",
        )
        .unwrap();
        let client = VtcClient::with_key("", "did:webvh:QmScid:example.com:acme", key);
        let err = client
            .list_members(None)
            .await
            .expect_err("no REST base means no admin verb");
        assert!(
            matches!(err, VtcError::NoRestTransport(_)),
            "expected a missing-transport error, got {err:?}"
        );
    }

    /// `Debug` never prints the signing key, only whose it is.
    ///
    /// A credential that reaches a log has left.
    #[test]
    fn debug_does_not_leak_the_key() {
        let secret = "z3u2en7t5LR2WtQH5PfsqMWcBnEdwYc5CUs8JGPmAkxdRKBQ";
        let client = VtcClient::with_key(
            "https://vtc.example.com/v1",
            "did:webvh:QmScid:example.com:acme",
            HolderKey::from_did_key("did:key:z6MkOperator", secret).unwrap(),
        );
        let rendered = format!("{client:?}");
        assert!(
            !rendered.contains(secret),
            "the key is in Debug output: {rendered}"
        );
        assert!(rendered.contains("did:key:z6MkOperator"), "{rendered}");
    }

    #[test]
    fn member_page_deserializes_from_vtc_shape() {
        // A `Paginated<MemberResponse>` as the VTC serialises it (extra fields
        // present to prove they're ignored).
        let json = serde_json::json!({
            "items": [{
                "did": "did:key:z6MkStaffVta",
                "role": "member",
                "label": "Staff VTA",
                "joinedAt": "2026-06-23T00:00:00Z",
                "publishConsent": true,
                "departurePreference": "tombstone",
                "statusListIndex": 7,
                "currentVmcId": "urn:uuid:vmc-1",
                "extensions": {},
                "personhood": false,
                "joinedViaInvitation": true
            }],
            "nextCursor": null
        });
        let page: Page<MemberRecord> = serde_json::from_value(json).unwrap();
        assert_eq!(page.items.len(), 1);
        let m = &page.items[0];
        assert_eq!(m.did, "did:key:z6MkStaffVta");
        assert_eq!(m.role, "member");
        assert_eq!(m.status_list_index, Some(7));
        assert_eq!(m.current_vmc_id.as_deref(), Some("urn:uuid:vmc-1"));
        assert!(m.joined_via_invitation);
        assert!(page.next_cursor.is_none());
    }

    #[tokio::test]
    async fn list_members_without_a_key_is_not_authenticated() {
        let client = VtcClient {
            http: reqwest::Client::new(),
            base_url: "https://vtc.example.com/v1".into(),
            vtc_did: "did:web:vtc.example.com".into(),
            signer: None,
            reply_resolver: None,
            #[cfg(feature = "didcomm")]
            documents: None,
            #[cfg(feature = "didcomm")]
            session_did: None,
        };
        // With neither a session nor a key, nothing is sent.
        let err = client.list_members(None).await;
        assert!(matches!(err, Err(VtcError::NotAuthenticated)), "{err:?}");
    }

    #[test]
    fn decide_result_deserializes_camel_case() {
        let json = serde_json::json!({
            "requestId": "11111111-1111-1111-1111-111111111111",
            "status": "approved",
            "vmc": { "type": ["VerifiableCredential", "DTGCredential", "MembershipCredential"] },
            "roleVac": null
        });
        let d: DecideResult = serde_json::from_value(json).unwrap();
        assert_eq!(d.request_id, "11111111-1111-1111-1111-111111111111");
        assert_eq!(d.status, "approved");
        assert!(d.vmc.is_some());
        assert!(d.role_vac.is_none());
    }

    #[test]
    fn join_request_and_remove_results_deserialize() {
        let jr: JoinRequestSummary = serde_json::from_value(serde_json::json!({
            "id": "22222222-2222-2222-2222-222222222222",
            "applicantDid": "did:key:z6MkApplicant",
            "status": "pending",
            "submittedAt": "2026-06-23T00:00:00Z"
        }))
        .unwrap();
        assert_eq!(jr.applicant_did, "did:key:z6MkApplicant");
        assert_eq!(jr.status, "pending");

        let rm: RemoveResult = serde_json::from_value(serde_json::json!({
            "did": "did:key:z6MkGone",
            "disposition": "tombstone",
            "removed": true
        }))
        .unwrap();
        assert_eq!(rm.did, "did:key:z6MkGone");
        assert!(rm.removed);
    }

    #[tokio::test]
    async fn admin_methods_without_a_key_are_not_authenticated() {
        let client = VtcClient {
            http: reqwest::Client::new(),
            base_url: "https://vtc.example.com/v1".into(),
            vtc_did: "did:web:vtc.example.com".into(),
            signer: None,
            reply_resolver: None,
            #[cfg(feature = "didcomm")]
            documents: None,
            #[cfg(feature = "didcomm")]
            session_did: None,
        };
        assert!(matches!(
            client.list_join_requests(Some("pending")).await,
            Err(VtcError::NotAuthenticated)
        ));
        assert!(matches!(
            client.approve_join("req-1").await,
            Err(VtcError::NotAuthenticated)
        ));
        assert!(matches!(
            client.remove_member("did:key:x", Some("reason")).await,
            Err(VtcError::NotAuthenticated)
        ));
    }

    /// The instants in a member row and a withdrawal row re-serialize as
    /// chrono's serde wrote a `DateTime<Utc>`: `Z`, 0/3/6/9 fractional digits,
    /// an offset spelling normalised to UTC.
    #[test]
    fn wire_instants_keep_the_form_chrono_wrote() {
        for (sent, written) in [
            ("2026-06-23T00:00:00Z", "2026-06-23T00:00:00Z"),
            ("2026-06-23T00:00:00.123456Z", "2026-06-23T00:00:00.123456Z"),
            ("2026-06-23T00:00:00.5Z", "2026-06-23T00:00:00.500Z"),
            ("2026-06-23T02:00:00+02:00", "2026-06-23T00:00:00Z"),
        ] {
            let m: MemberRecord = serde_json::from_value(serde_json::json!({
                "did": "did:key:z", "role": "member", "joinedAt": sent
            }))
            .unwrap();
            assert_eq!(serde_json::to_value(&m).unwrap()["joinedAt"], written);

            let row: VettingRevocation = serde_json::from_value(serde_json::json!({
                "issuer": "did:key:zCarol",
                "statementId": "urn:uuid:s1",
                "statementDigestMultibase": "zDigest",
                "recordedAt": sent,
                "reviewState": "noAdmission",
            }))
            .unwrap();
            assert_eq!(serde_json::to_value(&row).unwrap()["recordedAt"], written);
        }
        let member = serde_json::json!({
            "did": "did:key:z", "role": "member", "label": null,
            "joinedAt": "2026-06-23T00:00:00.250Z", "statusListIndex": null,
            "currentVmcId": null, "personhood": false,
            "joinedViaInvitation": false, "extensions": null
        });
        let m: MemberRecord = serde_json::from_value(member.clone()).unwrap();
        assert_eq!(serde_json::to_value(&m).unwrap(), member);
    }

    #[test]
    fn member_extensions_default_and_parse() {
        let none: MemberRecord = serde_json::from_value(serde_json::json!({
            "did": "did:key:z", "role": "member", "joinedAt": "2026-06-23T00:00:00Z"
        }))
        .unwrap();
        assert!(none.extensions.is_null());
        let with: MemberRecord = serde_json::from_value(serde_json::json!({
            "did": "did:key:z", "role": "member", "joinedAt": "2026-06-23T00:00:00Z",
            "extensions": { "fleet_index": 3 }
        }))
        .unwrap();
        assert_eq!(with.extensions["fleet_index"], 3);
    }

    #[tokio::test]
    async fn policy_admin_methods_without_a_key_are_not_authenticated() {
        let client = VtcClient {
            http: reqwest::Client::new(),
            base_url: "https://vtc.example.com/v1".into(),
            vtc_did: "did:web:vtc.example.com".into(),
            signer: None,
            reply_resolver: None,
            #[cfg(feature = "didcomm")]
            documents: None,
            #[cfg(feature = "didcomm")]
            session_did: None,
        };
        assert!(matches!(
            client.list_policies().await,
            Err(VtcError::NotAuthenticated)
        ));
        assert!(matches!(
            client.get_policy("p1").await,
            Err(VtcError::NotAuthenticated)
        ));
        assert!(matches!(
            client.upload_policy("join", "package x").await,
            Err(VtcError::NotAuthenticated)
        ));
        assert!(matches!(
            client.member_credentials("did:key:z").await,
            Err(VtcError::NotAuthenticated)
        ));
        assert!(matches!(
            client.activate_policy("p1").await,
            Err(VtcError::NotAuthenticated)
        ));
        assert!(matches!(
            client
                .update_member_extensions("did:key:z", serde_json::json!({}))
                .await,
            Err(VtcError::NotAuthenticated)
        ));
    }

    /// The upload body is the canonical `policy/upsert/0.3` shape, asserted on
    /// the serialised JSON — what the VTC's `deny_unknown_fields` body sees.
    #[test]
    fn policy_upload_sends_the_canonical_upsert_shape() {
        let body = serde_json::to_value(policy_upload_payload("join", "package vtc.join").unwrap())
            .unwrap();
        assert_eq!(body["name"], "join");
        assert_eq!(body["module"], "package vtc.join");
        assert_eq!(body["ext"][POLICY_PURPOSE_EXT_KEY], "join");
        assert!(
            body.get("purpose").is_none(),
            "not a canonical member: {body}"
        );
        assert!(
            body.get("regoSource").is_none(),
            "renamed to module: {body}"
        );
    }

    #[test]
    fn an_empty_policy_module_is_refused_before_sending() {
        assert!(matches!(
            policy_upload_payload("join", ""),
            Err(VtcError::InvalidPayload(_))
        ));
    }

    /// A client with no session refuses a backup before anything is sent: the
    /// VTC serves a backup only over DIDComm or TSP.
    #[tokio::test]
    async fn a_backup_needs_a_session() {
        let client = VtcClient::anonymous("https://vtc.example.com/v1", "did:web:vtc");
        for err in [
            client
                .export_backup("a-long-enough-password", false)
                .await
                .unwrap_err(),
            client
                .import_backup(&serde_json::json!({}), "a-long-enough-password", false)
                .await
                .unwrap_err(),
        ] {
            assert!(
                matches!(&err, VtcError::Session(m) if m.contains("DIDComm or TSP")),
                "{err}"
            );
        }
    }

    /// The encoding round-trips, and the digests are those of the bytes.
    #[test]
    fn backup_chunks_encode_and_digest_consistently() {
        let bytes = b"community backup bytes";
        assert_eq!(
            backup_chunks::decode(&backup_chunks::encode(bytes)).unwrap(),
            bytes
        );
        assert_eq!(backup_chunks::digest(bytes), backup_chunks::digest(bytes));
        assert_ne!(
            backup_chunks::digest(bytes),
            backup_chunks::digest(b"other bytes")
        );
        assert_eq!(
            backup_chunks::sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
