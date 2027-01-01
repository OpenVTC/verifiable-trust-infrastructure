//! Canonical Trust-Task URIs for every VTA operation.
//!
//! One `pub const` per registered URI; grep `TASK_*` to enumerate the
//! full wire surface. Each URI is routed both on REST (via the
//! trust-task envelope's `type` field on `POST /trust-tasks` or
//! a dedicated unauth route) and on DIDComm (via the inbound message
//! `type`).
//!
//! ## URI shape (framework-canonical)
//!
//! ```text
//! https://trusttasks.org/spec/{namespace}/{op-path}/{maj}.{min}
//! ```
//!
//! Per framework SPEC.md §6.1 + the `slug` grammar in
//! `dtgwg-trust-tasks-tf/specs/spec.meta.schema.json` — hierarchical
//! slugs with `/`-delimited path segments are supported (the spec's
//! own example is `acl/grant`). The `/spec/` segment is mandatory;
//! `TypeUri::from_str` rejects URIs missing it (pinned by the
//! `framework_requires_canonical_uri_in_wire_type_field` test in
//! `vta-service::routes::trust_tasks`).
//!
//! Earlier drafts of this workspace used a flat form (no `/spec/`),
//! which deserialised cleanly as a Rust `&'static str` but failed
//! `serde_json::from_slice::<TrustTask<Value>>`. Resolved by adopting
//! the framework's canonical hierarchical-slug form throughout —
//! breaking change made before any external clients existed.
//!
//! ## Namespace
//!
//! - `https://trusttasks.org/spec/vta/...` — VTA operations (this module).
//! - `https://trusttasks.org/spec/did-hosting/...` — webvh-service.
//! - `https://trusttasks.org/spec/webvh/...` — webvh-protocol ops.
//!
//! ## Versioning
//!
//! `{maj}.{min}` only per the canonical Trust-Tasks spec — no patch
//! component. Bumping requires registering a NEW const at a new URL;
//! the old URL keeps routing to its handler until removed in a future
//! release. The router does NOT do version-family matching — `1.0` and
//! `1.1` are completely separate identifiers.
//!
//! ## Cross-crate consistency
//!
//! Every const here is reflected in the migration mapping in
//! `docs/05-design-notes/trust-task-uri-registry.md`. A parity harness
//! in `vta-service::routes::trust_tasks` confirms the dispatcher knows
//! about every const declared here.
//!
//! ## What lives here vs is planned
//!
//! v0.1 of this module ships the **auth slice only** — the six URIs
//! needed for the trust-task migration's Phase 2 "first-light" gate.
//! Remaining slices (keys, contexts, ACL, services, etc., ~70 more
//! URIs) land in Phase 3 of the migration initiative.

// ─── URIs of generated types ─────────────────────────────────────────────
//
// A constant for a task VTI generates a type for is that type's `TYPE_URI`,
// not a second spelling of it. The spec families are optional (`specs-*`), and
// this catalog is not: `retry_safety`, `budget`, `approvals` and every consumer
// that only names a task need the URI whether or not its family's types are
// compiled. So the constant is the literal, and with the family on a
// compile-time assertion holds it to the generated type's `TYPE_URI` — a
// literal that drifts from the pinned version fails the build of every
// configuration that has the type to compare against (the default has all).
macro_rules! spec_uri {
    (core, $ty:path, $uri:literal) => {{
        #[cfg(feature = "specs-core")]
        const _: () = assert_type_uri::<$ty>($uri);
        $uri
    }};
    (vta, $ty:path, $uri:literal) => {{
        #[cfg(feature = "specs-vta")]
        const _: () = assert_type_uri::<$ty>($uri);
        $uri
    }};
    (vtc, $ty:path, $uri:literal) => {{
        #[cfg(feature = "specs-vtc")]
        const _: () = assert_type_uri::<$ty>($uri);
        $uri
    }};
    (vtn, $ty:path, $uri:literal) => {{
        #[cfg(feature = "specs-vtn")]
        const _: () = assert_type_uri::<$ty>($uri);
        $uri
    }};
    (hcp, $ty:path, $uri:literal) => {{
        #[cfg(feature = "specs-hcp")]
        const _: () = assert_type_uri::<$ty>($uri);
        $uri
    }};
    (rooms, $ty:path, $uri:literal) => {{
        #[cfg(feature = "specs-rooms")]
        const _: () = assert_type_uri::<$ty>($uri);
        $uri
    }};
}

/// Fails const evaluation unless `uri` is `P::TYPE_URI`, byte for byte.
// Only the families this catalog names a generated type from.
#[cfg(any(
    feature = "specs-core",
    feature = "specs-vta",
    feature = "specs-hcp",
    feature = "specs-rooms"
))]
const fn assert_type_uri<P: trust_tasks_rs::Payload>(uri: &str) {
    assert!(
        same_str(uri, P::TYPE_URI),
        "a trust_tasks constant is not its generated type's TYPE_URI"
    );
}

/// `a == b`, in a const context. For holding a literal to the generated value
/// it stands in for when that value's family is compiled (`spec_uri!`, and the
/// declared error codes the always-compiled modules name).
#[cfg(any(
    feature = "specs-core",
    feature = "specs-vta",
    feature = "specs-vtc",
    feature = "specs-hcp",
    feature = "specs-rooms"
))]
pub(crate) const fn same_str(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

// ─── Auth slice — canonical cross-cutting specs ──────────────────────────
//
// These point at the framework's `spec/auth/*/0.1` canonical specs in the
// trusttasks-tf registry. VTA was the first implementer. The long-pending
// `_1_0` → actual-version rename pass landed with #854: every constant's
// suffix now matches its URI's version, and the constant's verb stem matches
// the canonical slug (`TASK_ACL_GRANT_0_3` for `acl/grant/0.3`, not the old
// `TASK_ACL_CREATE_1_0`). A `tests::constant_suffix_matches_uri_version`
// guard keeps it that way.

/// `spec/auth/challenge/0.1` — request a one-time nonce for a subject DID.
/// Pre-session: no prior session or ACL standing is required to ask for one.
/// Served on `/trust-tasks` by a family-owned dispatch
/// (`vta-service::trust_tasks::auth`), not the generic ACL-gated pipeline —
/// see [`REST_ROUTED_URIS`].
pub const TASK_AUTH_CHALLENGE_0_1: &str = "https://trusttasks.org/spec/auth/challenge/0.1";

/// `spec/auth/authenticate/0.3` — present the signed challenge inside a
/// proof-bearing Trust Task document; the proof IS the authentication. An
/// optional `sessionKey` a producer may ask the VTA to bind is not yet
/// honoured (refused as `sessionKeyUnsupported`), and an optional `principal`
/// with `delegationEvidence` for a proxied login (a delegate authenticating on a
/// principal's behalf) is refused as `delegationNotRecognized` when the
/// `principal` is not the document's own signer: this VTA recognizes no
/// delegation-evidence kind yet. Supersedes 0.1 and 0.2, which this VTA no
/// longer serves. Pre-session; see [`TASK_AUTH_CHALLENGE_0_1`].
///
/// Superseded by [`TASK_AUTH_AUTHENTICATE_0_4`] and still served: a
/// self-authenticating document is the same at both.
#[allow(deprecated)] // 0.3 is superseded by 0.4 and still served beside it.
pub const TASK_AUTH_AUTHENTICATE_0_3: &str = spec_uri!(
    core,
    vti_specs::auth::authenticate::v0_3::Payload,
    "https://trusttasks.org/spec/auth/authenticate/0.3"
);

/// `spec/auth/authenticate/0.4` — 0.3 with a `principal` and a `sessionKey` of
/// up to 4,096 characters each (trust-tasks-tf #1552), so a post-quantum
/// `did:key` (an ML-DSA-87 one is up to 3,552) fits, and with `scope` bounded
/// (at most 64 tags of at most 256 characters) — which is why 0.4 does not
/// extend 0.3. Refused and honoured as 0.3 is. Pre-session; see
/// [`TASK_AUTH_CHALLENGE_0_1`].
#[allow(deprecated)] // 0.4 is superseded by 0.5 and still served beside it.
pub const TASK_AUTH_AUTHENTICATE_0_4: &str = spec_uri!(
    core,
    vti_specs::auth::authenticate::v0_4::Payload,
    "https://trusttasks.org/spec/auth/authenticate/0.4"
);

/// `spec/auth/authenticate/0.5` — 0.4 with a `principal` of up to 8,192
/// characters, the bound the registry sets for every DID member
/// (trust-tasks-tf #1648), so a post-quantum `did:peer:2` client fits.
/// `sessionKey` stays at 4,096: it is always a `did:key`. Refused and honoured
/// as 0.4 is. Pre-session; see [`TASK_AUTH_CHALLENGE_0_1`].
pub const TASK_AUTH_AUTHENTICATE_0_5: &str = spec_uri!(
    core,
    vti_specs::auth::authenticate::v0_5::Payload,
    "https://trusttasks.org/spec/auth/authenticate/0.5"
);

/// `spec/auth/refresh/0.2` — exchange a refresh token for a fresh access
/// token. Scope-monotonic. Supersedes 0.1, which this VTA no longer serves.
/// Carries no proof — the opaque refresh token is the credential.
/// Pre-session; see [`TASK_AUTH_CHALLENGE_0_1`].
pub const TASK_AUTH_REFRESH_0_2: &str = spec_uri!(
    core,
    vti_specs::auth::refresh::v0_2::Payload,
    "https://trusttasks.org/spec/auth/refresh/0.2"
);

/// `spec/auth/revoke-session/0.2` — end one named session, every session of
/// the caller (`all: true`), or every session of a `subject` the caller may
/// manage in the ACL (VTI-SES-043 / VTI-ACL-050). Supersedes 0.1, which had no
/// way to name another subject; 0.1 is no longer served — every 0.1 payload is
/// a valid 0.2 payload, so a client moves by changing the URI.
///
/// Superseded by [`TASK_AUTH_REVOKE_SESSION_0_3`] and still served.
#[allow(deprecated)] // 0.2 is superseded by 0.3 and still served beside it.
pub const TASK_AUTH_REVOKE_SESSION_0_2: &str = spec_uri!(
    core,
    vti_specs::auth::revoke_session::v0_2::Payload,
    "https://trusttasks.org/spec/auth/revoke-session/0.2"
);

/// `spec/auth/revoke-session/0.3` — 0.2 with a `subject` of up to 4,096
/// characters (trust-tasks-tf #1552), so the sessions of a subject whose DID
/// is a post-quantum `did:key` can be revoked. Extends 0.2.
#[allow(deprecated)] // 0.3 is superseded by 0.4 and still served beside it.
pub const TASK_AUTH_REVOKE_SESSION_0_3: &str = spec_uri!(
    core,
    vti_specs::auth::revoke_session::v0_3::Payload,
    "https://trusttasks.org/spec/auth/revoke-session/0.3"
);

/// `spec/auth/revoke-session/0.4` — 0.3 with a `subject` of up to 8,192
/// characters (trust-tasks-tf #1648), so the sessions of a post-quantum
/// `did:peer:2` client can be revoked.
pub const TASK_AUTH_REVOKE_SESSION_0_4: &str = spec_uri!(
    core,
    vti_specs::auth::revoke_session::v0_4::Payload,
    "https://trusttasks.org/spec/auth/revoke-session/0.4"
);

/// `spec/auth/whoami/0.1` — introspect the caller's current session: the
/// live `acr`/`amr` (reflecting any step-up since the token was minted) plus
/// freshly-resolved roles/scopes. Authenticated (bearer JWT); no token re-issue.
pub const TASK_AUTH_WHOAMI_0_1: &str = "https://trusttasks.org/spec/auth/whoami/0.1";

/// `spec/auth/sessions/list/0.1` — enumerate every active session the VTA
/// holds for the caller's subject (multi-device management). Companion to
/// whoami (single-session). Authenticated (bearer JWT); read-only.
pub const TASK_AUTH_SESSIONS_LIST_0_1: &str = "https://trusttasks.org/spec/auth/sessions/list/0.1";

/// `spec/auth/passkey/login/start/0.2` — begin a WebAuthn assertion
/// ceremony. Same wire form serves initial login AND AAL step-up via the
/// payload's `purpose` field (`login` / `stepUp`). Supersedes 0.1, whose
/// `purpose` spelt `step-up`; the 0.1 constant is gone.
pub const TASK_AUTH_PASSKEY_LOGIN_START_0_2: &str =
    "https://trusttasks.org/spec/auth/passkey/login/start/0.2";

/// `spec/auth/passkey/login/finish/0.2` — submit the WebAuthn assertion.
/// On success the consumer issues a session (`purpose: login`) or elevates
/// an existing session's acr (`purpose: stepUp`). Supersedes 0.1.
pub const TASK_AUTH_PASSKEY_LOGIN_FINISH_0_2: &str =
    "https://trusttasks.org/spec/auth/passkey/login/finish/0.2";

/// `spec/auth/step-up/approve-response/0.7` — an approver's ratification of a
/// pending AAL step-up, backed by the approver's own evidence. The relying
/// party verifies the carried gate (a did-signed Data Integrity proof, or a
/// WebAuthn assertion by a passkey registered to the approver) and elevates
/// the session's `amr`/`acr` — or, for a step-up bound to one operation,
/// records the approval (`recorded`) and elevates nothing.
///
/// Supersedes 0.1–0.6, which this VTA no longer serves. 0.6 added the
/// `approverSigned` gate, which this VTA never offers and so refuses as
/// `noGate`; 0.7 lets a `webauthn` approval come without a proof (the
/// assertion is the evidence), never counts a delegated key's proof as the
/// approver's, and still requires the approver's proof on a `didSigned`
/// answer and on every denial.
pub const TASK_AUTH_STEP_UP_APPROVE_RESPONSE_0_7: &str = spec_uri!(
    core,
    vti_specs::auth::step_up::approve_response::v0_7::Payload,
    "https://trusttasks.org/spec/auth/step-up/approve-response/0.7"
);

/// `auth/step-up/approve-response/0.8` — 0.7's payload, with the approver's
/// proof (`didSigned`, `approverSigned`, every denial) made for
/// `authentication` rather than `assertionMethod`: the version an approver at
/// key level 2 or 3 signs with its `operational` key (VTI-KEY-089). Served
/// beside 0.7, which a level-1 approver may still send (VTI-KEY-234).
pub const TASK_AUTH_STEP_UP_APPROVE_RESPONSE_0_8: &str = spec_uri!(
    core,
    vti_specs::auth::step_up::approve_response::v0_8::Payload,
    "https://trusttasks.org/spec/auth/step-up/approve-response/0.8"
);

// ─── Device slice (spec/device/*) ────────────────────────────────────────
// Canonical Trust Task registry shapes (dtgwg `device/*`). Companion/Service
// lifecycle on the VTA: register a device, heartbeat, list, disable, wipe, and
// set the push wake channel (the opaque gateway handle conveyed by the device).

/// `device/register/0.2` — a Companion/Service claims its DeviceBinding after
/// the provision-integration + acl/swap-key bootstrap.
pub const TASK_DEVICE_REGISTER_0_2: &str = "https://trusttasks.org/spec/device/register/0.2";

/// `device/heartbeat/0.3` — periodic check-in; refreshes `lastSeenAt` and
/// delivers queued operations. The response names the maintainer's clock
/// `respondedAt`.
pub const TASK_DEVICE_HEARTBEAT_0_3: &str = "https://trusttasks.org/spec/device/heartbeat/0.3";

/// `device/list/0.3` — list the maintainer's registered devices, paged by
/// `cursor` + `limit` → `nextCursor`.
pub const TASK_DEVICE_LIST_0_3: &str = "https://trusttasks.org/spec/device/list/0.3";

/// `device/disable/0.1` — disable a device (cannot authenticate; record kept).
pub const TASK_DEVICE_DISABLE_0_1: &str = "https://trusttasks.org/spec/device/disable/0.1";

/// `device/wipe/0.2` — issue a wipe instruction for a device. The `scope` is
/// `cache`, `cacheAndKeys` or `full`.
pub const TASK_DEVICE_WIPE_0_2: &str = "https://trusttasks.org/spec/device/wipe/0.2";

/// `device/set-wake/0.2` — the device conveys its opaque push `WakeHandle` to
/// the VTA, which owns the trigger allowlist and provisions the push gateway.
pub const TASK_DEVICE_SET_WAKE_0_2: &str = "https://trusttasks.org/spec/device/set-wake/0.2";

// ─── ACL slice (canonical spec/acl/*) ────────────────────────────────────

/// `acl/list/0.4` — list ACL entries (AclEntry 0.3), filtered by role,
/// context (with an explicit `direction`), capability or subject prefix, and
/// paged by `limit` / `nextCursor`. Payload:
/// [`crate::protocols::acl_management::v0_2::ListBody`].
pub const TASK_ACL_LIST_0_4: &str = "https://trusttasks.org/spec/acl/list/0.4";

/// `acl/grant/0.3` — add an ACL entry, every authority axis stated
/// explicitly. Payload: [`crate::protocols::acl_management::v0_2::GrantBody`].
/// Auth: Admin or Initiator.
pub const TASK_ACL_GRANT_0_3: &str = "https://trusttasks.org/spec/acl/grant/0.3";

/// `acl/show/0.3` — retrieve a single entry, or `entry: null`. Payload:
/// [`crate::protocols::acl_management::v0_2::ShowBody`].
pub const TASK_ACL_SHOW_0_3: &str = "https://trusttasks.org/spec/acl/show/0.3";

/// `acl/update/0.3` — replace axes of an existing entry. Payload:
/// [`crate::protocols::acl_management::v0_2::UpdateBody`]. Auth: Admin only.
///
/// **Does not change roles** ([`TASK_ACL_CHANGE_ROLE_0_3`]) and **does not
/// narrow `act`** ([`TASK_ACL_REVOKE_0_3`]); it does narrow capabilities,
/// keys and approve authority, each audited as a reduction.
pub const TASK_ACL_UPDATE_0_3: &str = "https://trusttasks.org/spec/acl/update/0.3";

/// `acl/change-role/0.3` — transition a subject's role, guarded by a
/// compare-and-swap on their current one. Payload:
/// [`crate::protocols::acl_management::change_role::ChangeRoleBody`].
/// Auth: Admin only.
///
/// Separate from [`TASK_ACL_UPDATE_0_3`] because role is the one
/// attribute where losing an update is a privilege change: two admins
/// editing concurrently could otherwise silently overwrite each other,
/// and the loser's intent — say a demotion — would vanish with no
/// error. The producer declares `fromRole`; a mismatch against the
/// stored role is rejected instead of applied.
pub const TASK_ACL_CHANGE_ROLE_0_3: &str = "https://trusttasks.org/spec/acl/change-role/0.3";

/// `acl/revoke/0.3` — remove an entry (`{kind: entry}`) or narrow its act
/// scope (`{kind: act}`). Payload:
/// [`crate::protocols::acl_management::v0_2::RevokeBody`].
/// Auth: Admin or Initiator.
pub const TASK_ACL_REVOKE_0_3: &str = "https://trusttasks.org/spec/acl/revoke/0.3";

/// `acl/revoke/0.4` — remove an entry, stating whether everything it wrote is
/// transferred to a named adopting administrator or suspended (or stating it
/// compromised, which suspends everything), or narrow its act scope
/// (VTI-ACL-074 – 076). Auth: Admin or Initiator.
pub const TASK_ACL_REVOKE_0_4: &str = "https://trusttasks.org/spec/acl/revoke/0.4";

/// `acl/show/0.5` — read one entry as AclEntry 0.5: with its `writer`,
/// `version`, `claimBy` and any `suspension`.
pub const TASK_ACL_SHOW_0_5: &str = "https://trusttasks.org/spec/acl/show/0.5";

/// `acl/suspended/list/0.1` — the suspended dependants of departed
/// administrators the caller's act scope covers, earliest deadline first
/// (VTI-ACL-078).
pub const TASK_ACL_SUSPENDED_LIST_0_1: &str = "https://trusttasks.org/spec/acl/suspended/list/0.1";

/// `acl/revoke/0.5` — [`TASK_ACL_REVOKE_0_4`] on AclEntry 0.6: a narrowing
/// answers with an entry whose suspension may be `removed`.
pub const TASK_ACL_REVOKE_0_5: &str = "https://trusttasks.org/spec/acl/revoke/0.5";

/// `acl/show/0.6` — read one entry as AclEntry 0.6, whose suspension may be
/// `removed`: its writer departed by a removal that was not a revocation
/// (VTI-ACL-078). [`TASK_ACL_SHOW_0_5`] answers such an entry as absent.
pub const TASK_ACL_SHOW_0_6: &str = "https://trusttasks.org/spec/acl/show/0.6";

/// `acl/list/0.7` — the entries as AclEntry 0.6, suspended ones included,
/// with the filters of [`TASK_ACL_LIST_0_4`].
pub const TASK_ACL_LIST_0_7: &str = "https://trusttasks.org/spec/acl/list/0.7";

/// `acl/suspended/list/0.2` — [`TASK_ACL_SUSPENDED_LIST_0_1`] on AclEntry
/// 0.6: every suspended dependant under its own cause, `removed` included.
pub const TASK_ACL_SUSPENDED_LIST_0_2: &str = "https://trusttasks.org/spec/acl/suspended/list/0.2";

/// `acl/suspended/re-establish/0.1` — the caller adopts one suspended
/// dependant, unchanged, so it confers authority again (VTI-ACL-077).
pub const TASK_ACL_SUSPENDED_REESTABLISH_0_1: &str =
    "https://trusttasks.org/spec/acl/suspended/re-establish/0.1";

/// `spec/acl/swap-key/0.1` — self-service rotation of the caller's own ACL
/// entry onto a new subject DID, proven by a `link_proof` VP-JWT. Payload:
/// [`crate::protocols::acl_management::swap::SwapKeyBody`]. Auth: any
/// authenticated caller (the operation binds `currentSubject` to the sender).
///
/// Registry alias of [`crate::protocols::acl_management::ACL_SWAP_KEY`] so the
/// dispatcher can route it through the shared spine (previously it was bespoke
/// on both REST `/acl/swap` and the DIDComm router).
pub const TASK_ACL_SWAP_KEY_0_1: &str = crate::protocols::acl_management::ACL_SWAP_KEY;

// ─── Contexts slice (spec/vta/contexts/*) ────────────────────────────────

/// `spec/vta/contexts/list/1.0` — list contexts visible to caller.
/// Payload: [`crate::protocols::context_management::list::ListContextsBody`]
/// (empty). Auth: any authenticated user.
pub const TASK_CONTEXTS_LIST_1_0: &str = "https://trusttasks.org/spec/vta/contexts/list/1.0";

/// `spec/vta/contexts/create/1.0` — create a new context. Payload:
/// [`crate::protocols::context_management::create::CreateContextBody`].
/// Auth: Super Admin only.
pub const TASK_CONTEXTS_CREATE_1_0: &str = "https://trusttasks.org/spec/vta/contexts/create/1.0";

/// `spec/vta/contexts/get/1.0` — retrieve a context by id. Payload:
/// [`crate::protocols::context_management::get::GetContextBody`].
pub const TASK_CONTEXTS_GET_1_0: &str = "https://trusttasks.org/spec/vta/contexts/get/1.0";

/// `spec/vta/contexts/secrets/1.0` — the private keys of a context's own DID,
/// for the service that operates it.
///
/// **What a service needs to be itself.** An integration whose identity the VTA
/// manages — a mediator, a room-host, a did-hosting service — has to hold that
/// DID's private keys to decrypt what is addressed to it. It cannot delegate
/// that per-frame, so it fetches them once at startup and caches them.
///
/// Auth: the **`key-export`** capability, and only for a context the caller may
/// act in. Releasing a DID's private keys is an export, and VTI-VTA-003 gates
/// export on a capability distinct from the one to use the key. Only `admin`
/// derives `key-export`, so the service operating a context's DID is an admin
/// **scoped to that context** — what `provision-integration` mints. Scope is
/// checked separately: an admin of one context gets no other context's keys.
/// A refusal is `permissionDenied` naming the `pnm acl` command that fixes it.
///
/// Payload:
/// [`crate::protocols::context_management::secrets::GetContextSecretsBody`].
/// Returns a
/// [`crate::protocols::context_management::secrets::ContextSecretsResultBody`]
/// — the spec's lowerCamelCase wire form of a
/// [`crate::did_secrets::DidSecretsBundle`].
///
/// The response carries private keys in the clear, which is why the dispatch
/// entry classifies it `Discloses::Secret` and why it must not be logged,
/// cached in a shared store, or put in a diagnostic bundle.
///
/// Replaces the use of `seeds/export-mnemonic/1.0` for this, which was never a
/// mnemonic export: it took a `key_id` and returned one key, and a caller
/// assembling a bundle made one Admin-gated call per key.
pub const TASK_CONTEXTS_SECRETS_1_0: &str = "https://trusttasks.org/spec/vta/contexts/secrets/1.0";

/// `spec/vta/contexts/secrets/2.0` — the private keys of a context's own DID,
/// sealed with sealed transfer v3 to the request's single-use ML-KEM-1024
/// `sealingKey` (`ContextSecretsPayload`, never in the clear).
///
/// Served under the additive capability `context-secrets-release` (VTI-CTX-030
/// – 037): an entry acting in exactly the named context, over TSP or DIDComm.
/// Payload and response: `vti_specs::vta::contexts::secrets::v2_0`.
pub const TASK_CONTEXTS_SECRETS_2_0: &str = "https://trusttasks.org/spec/vta/contexts/secrets/2.0";

/// `spec/vta/contexts/secrets/changed/0.2` — sent by the VTA, never served: a
/// one-way notice to a holder of record that a change to the keys it holds
/// needs it to act (VTI-KEY-228, VTI-KEY-229). It names keys and carries none.
/// Payload: `vti_specs::vta::contexts::secrets::changed::v0_2`.
pub const TASK_CONTEXTS_SECRETS_CHANGED_0_2: &str =
    "https://trusttasks.org/spec/vta/contexts/secrets/changed/0.2";

/// `spec/vta/contexts/secrets/changed/0.3` — the same notice, with the phase
/// `removed`: keys the holder has were removed, or replaced under their ids,
/// without waiting for it (VTI-KEY-233). The VTA sends that phase alone at 0.3.
/// Payload: `vti_specs::vta::contexts::secrets::changed::v0_3`.
pub const TASK_CONTEXTS_SECRETS_CHANGED_0_3: &str =
    "https://trusttasks.org/spec/vta/contexts/secrets/changed/0.3";

/// `spec/vta/contexts/secrets/adopted/0.2` — the holder's answer to
/// [`TASK_CONTEXTS_SECRETS_CHANGED_0_2`]: it loaded, switched to, retired or
/// destroyed the keys, with a proof of possession of each new one.
///
/// Accepted from a holder of record of the DID alone, whatever else its entry
/// allows. Payload and response:
/// `vti_specs::vta::contexts::secrets::adopted::v0_2`.
pub const TASK_CONTEXTS_SECRETS_ADOPTED_0_2: &str =
    "https://trusttasks.org/spec/vta/contexts/secrets/adopted/0.2";

/// `spec/vta/contexts/secrets/adopted/0.3` —
/// [`TASK_CONTEXTS_SECRETS_ADOPTED_0_2`] with the phase `removed`, the answer to
/// [`TASK_CONTEXTS_SECRETS_CHANGED_0_3`]. Payload and response:
/// `vti_specs::vta::contexts::secrets::adopted::v0_3`.
pub const TASK_CONTEXTS_SECRETS_ADOPTED_0_3: &str =
    "https://trusttasks.org/spec/vta/contexts/secrets/adopted/0.3";

/// `spec/vta/contexts/update/1.0` — update name/did/description.
/// Payload: [`crate::protocols::context_management::update::UpdateContextBody`].
/// Auth: Super Admin only.
pub const TASK_CONTEXTS_UPDATE_1_0: &str = "https://trusttasks.org/spec/vta/contexts/update/1.0";

/// `spec/vta/contexts/update-did/1.2` — set the context's bound DID, or clear
/// it with `did: null`. A string `did` must be an identity the VTA holds in
/// that context (`notHeld`) of a class that may be its identity
/// (`didClassConflict`). The only way to retire a context's last DID: a DID's
/// delete refuses one a context still acts as. Auth: Admin with context access.
pub const TASK_CONTEXTS_UPDATE_DID_1_2: &str = spec_uri!(
    vta,
    vti_specs::vta::contexts::update_did::v1_2::Payload,
    "https://trusttasks.org/spec/vta/contexts/update-did/1.2"
);

/// `spec/vta/contexts/preview-delete/2.0` — preview resources affected
/// by deletion, every DID of every method in `dids`. Payload:
/// [`crate::protocols::context_management::delete::DeleteContextPreviewBody`].
/// Auth: Admin with context access.
pub const TASK_CONTEXTS_PREVIEW_DELETE_2_0: &str = spec_uri!(
    vta,
    vti_specs::vta::contexts::preview_delete::v2_0::Payload,
    "https://trusttasks.org/spec/vta/contexts/preview-delete/2.0"
);

/// `spec/vta/contexts/delete/1.2` — delete a context and its associated
/// resources, every DID of every method deleted as its own delete task
/// deletes it. Whatever that needs on a hosting server — a did:webvh log
/// removed, a did:webs deactivation published and its slot removed — is
/// settled before anything local goes, and anything unconfirmed refuses the
/// deletion (`vta/contexts/delete:hostCleanupFailed`) unless
/// `abandonHostCopies` is set.
pub const TASK_CONTEXTS_DELETE_1_2: &str = spec_uri!(
    vta,
    vti_specs::vta::contexts::delete::v1_2::Payload,
    "https://trusttasks.org/spec/vta/contexts/delete/1.2"
);

// ─── Method-neutral DIDs (spec/vta/dids/*) ──────────────────────────────
//
// What every identity the VTA holds is, whatever its method: the question
// `vta/webvh/dids/list` and `vta/webs/dids/list` used to answer one method at
// a time (docs/05-design-notes/did-management.md).

/// `spec/vta/dids/list/0.1` — every identity the caller may see, any method
/// and level, as one `DidSummary` each, paged. Auth: context access per DID.
pub const TASK_VTA_DIDS_LIST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::list::v0_1::Payload,
    "https://trusttasks.org/spec/vta/dids/list/0.1"
);

/// `spec/vta/dids/get/0.1` — one identity's `DidSummary`; `notFound` for one
/// the VTA holds no record of or the caller cannot reach. Its `did` admits
/// 2,048 characters, so an ML-DSA-65 or -87 `did:key` is asked for at 0.2.
#[allow(deprecated)] // superseded by 0.2, still served
pub const TASK_VTA_DIDS_GET_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::get::v0_1::Payload,
    "https://trusttasks.org/spec/vta/dids/get/0.1"
);

/// `spec/vta/dids/get/0.2` — 0.1 with a `did` of up to 4,096 characters
/// (trust-tasks-tf #1552), which every `did:key` fits, ML-DSA-87's included.
#[allow(deprecated)] // superseded by 0.3, still served
pub const TASK_VTA_DIDS_GET_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::get::v0_2::Payload,
    "https://trusttasks.org/spec/vta/dids/get/0.2"
);

/// `spec/vta/dids/get/0.3` — 0.2 with a `did` of up to 8,192 characters
/// (trust-tasks-tf #1648), so a post-quantum `did:peer:2` can be asked for.
pub const TASK_VTA_DIDS_GET_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::get::v0_3::Payload,
    "https://trusttasks.org/spec/vta/dids/get/0.3"
);

/// `spec/vta/dids/create/1.2` — create a key-role identity at key assurance
/// level 2 or 3 from a key-role template (`schemaVersion` 3), under preview and
/// approval: a request with no `previewId` returns the preview (or, when a
/// step-up is required, a `trust-task-next-step` carrying it), and the same
/// request with the `previewId`, once its bound step-up is approved, applies
/// it. Auth: context access and key minting (CONVENTIONS §4, §6, §7).
#[allow(deprecated)] // superseded, still served
pub const TASK_VTA_DIDS_CREATE_1_2: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::create::v1_2::Payload,
    "https://trusttasks.org/spec/vta/dids/create/1.2"
);

/// `spec/vta/dids/create/1.3` — as 1.2 over `vta/dids/_shared/0.3`: a signing
/// role may hold an `mldsa87` key (CONVENTIONS §2.2), and the request's arrays
/// are bounded.
#[allow(deprecated)] // superseded, still served
pub const TASK_VTA_DIDS_CREATE_1_3: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::create::v1_3::Payload,
    "https://trusttasks.org/spec/vta/dids/create/1.3"
);

/// `spec/vta/dids/keys/list/1.1` — a key-role identity's keys, role by role:
/// each role's keys and states, the update authority and whether a recovery
/// key is committed, the level a verifier would establish, and on request the
/// rotation history — in the `public` projection for any ACL role reaching the
/// identity's context, the `custody` projection for its administrators
/// (CONVENTIONS §7, §11). `vta/dids:notKeyRoleIdentity` for a level-1
/// identity.
#[allow(deprecated)] // superseded, still served
pub const TASK_VTA_DIDS_KEYS_LIST_1_1: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::keys::list::v1_1::Payload,
    "https://trusttasks.org/spec/vta/dids/keys/list/1.1"
);

/// `spec/vta/dids/update/1.1` — change a key-role identity's non-key members
/// (services, `alsoKnownAs`, method parameters), under preview and a step-up
/// bound to it; under did:webvh every change also moves the update key to its
/// committed successor (`updateKeyRotates`). Keys, relationships, `keyRoles`
/// and `keyAssurance` are refused (`vta/dids/update:keyMembersManaged`).
/// Auth: context `admin` or `super-admin` (CONVENTIONS §7).
#[allow(deprecated)] // superseded by 1.2, still served
pub const TASK_VTA_DIDS_UPDATE_1_1: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::update::v1_1::Payload,
    "https://trusttasks.org/spec/vta/dids/update/1.1"
);

/// `spec/vta/dids/update/1.2` — as 1.1 over `vta/dids/_shared/0.3`.
#[allow(deprecated)] // superseded, still served
pub const TASK_VTA_DIDS_UPDATE_1_2: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::update::v1_2::Payload,
    "https://trusttasks.org/spec/vta/dids/update/1.2"
);

/// `spec/vta/dids/keys/add/1.1` — add a newly minted key to the
/// `attestation`, `operational` or `messaging` role of a key-role identity,
/// under preview and a step-up bound to it; under did:webvh the change also
/// moves the update key to its committed successor. Auth: context `admin` or
/// `super-admin`; `super-admin` for `attestation` (CONVENTIONS §7).
#[allow(deprecated)] // superseded by 1.2, still served
pub const TASK_VTA_DIDS_KEYS_ADD_1_1: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::keys::add::v1_1::Payload,
    "https://trusttasks.org/spec/vta/dids/keys/add/1.1"
);

/// `spec/vta/dids/keys/add/1.2` — as 1.1 over `vta/dids/_shared/0.3`, whose
/// `KeyType` adds `mldsa87`.
#[allow(deprecated)] // superseded by 1.3, still served
pub const TASK_VTA_DIDS_KEYS_ADD_1_2: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::keys::add::v1_2::Payload,
    "https://trusttasks.org/spec/vta/dids/keys/add/1.2"
);

/// `spec/vta/dids/keys/add/1.3` — as 1.2, declaring the family codes it
/// reaches: `vta/dids:methodNotEligible` and `vta/dids:assuranceLevelMismatch`.
#[allow(deprecated)] // superseded, still served
pub const TASK_VTA_DIDS_KEYS_ADD_1_3: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::keys::add::v1_3::Payload,
    "https://trusttasks.org/spec/vta/dids/keys/add/1.3"
);

/// `spec/vta/dids/keys/rotate/1.1` — the planned rotation of one role of a
/// key-role identity, under preview and a step-up bound to it: the `update`
/// authority moved to its committed successor in one change, or a successor
/// staged beside each key of another role and switched in at the cache
/// horizon. Auth: context `admin` or `super-admin`; `super-admin` for
/// `attestation` and `update` (CONVENTIONS §7).
#[allow(deprecated)] // superseded by 1.2, still served
pub const TASK_VTA_DIDS_KEYS_ROTATE_1_1: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::keys::rotate::v1_1::Payload,
    "https://trusttasks.org/spec/vta/dids/keys/rotate/1.1"
);

/// `spec/vta/dids/keys/rotate/1.2` — as 1.1 over `vta/dids/_shared/0.3`,
/// whose `KeyType` adds `mldsa87`.
#[allow(deprecated)] // superseded, still served
pub const TASK_VTA_DIDS_KEYS_ROTATE_1_2: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::keys::rotate::v1_2::Payload,
    "https://trusttasks.org/spec/vta/dids/keys/rotate/1.2"
);

/// `spec/vta/dids/keys/retire/1.1` — retire a sound key of a key-role
/// identity on schedule, under preview and a step-up bound to it: completing
/// a rotation (its predecessor, never before the switch) or aborting one (its
/// successor), or removing a key `keys/add` added. Auth: context `admin` or
/// `super-admin`; `super-admin` for `attestation` (CONVENTIONS §7).
#[allow(deprecated)] // superseded by 1.2, still served
pub const TASK_VTA_DIDS_KEYS_RETIRE_1_1: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::keys::retire::v1_1::Payload,
    "https://trusttasks.org/spec/vta/dids/keys/retire/1.1"
);

/// `spec/vta/dids/keys/retire/1.2` — as 1.1 over `vta/dids/_shared/0.3`,
/// whose `KeyType` adds `mldsa87`.
#[allow(deprecated)] // superseded by 1.3, still served
pub const TASK_VTA_DIDS_KEYS_RETIRE_1_2: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::keys::retire::v1_2::Payload,
    "https://trusttasks.org/spec/vta/dids/keys/retire/1.2"
);

/// `spec/vta/dids/keys/revoke/1.1` — revoke a key of a key-role identity for
/// compromise: no overlap, `revoked` set to `compromisedSince`, an emergency
/// replacement where the role would be empty, and for `update` a move to the
/// committed routine successor (CONVENTIONS §9). Auth: context `admin` or
/// `super-admin`; `super-admin` for `update` (CONVENTIONS §7).
#[allow(deprecated)] // superseded by 1.2, still served
pub const TASK_VTA_DIDS_KEYS_REVOKE_1_1: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::keys::revoke::v1_1::Payload,
    "https://trusttasks.org/spec/vta/dids/keys/revoke/1.1"
);

/// `spec/vta/dids/keys/revoke/1.2` — as 1.1 over `vta/dids/_shared/0.3`,
/// whose `KeyType` adds `mldsa87`.
#[allow(deprecated)] // superseded by 1.3, still served
pub const TASK_VTA_DIDS_KEYS_REVOKE_1_2: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::keys::revoke::v1_2::Payload,
    "https://trusttasks.org/spec/vta/dids/keys/revoke/1.2"
);

/// `spec/vta/dids/upgrade/1.1` — raise an identity's key assurance level,
/// from level 1 by splitting its single key into roles (CONVENTIONS §3.5).
/// Auth: `super-admin`.
#[allow(deprecated)] // superseded by 1.2, still served
pub const TASK_VTA_DIDS_UPGRADE_1_1: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::upgrade::v1_1::Payload,
    "https://trusttasks.org/spec/vta/dids/upgrade/1.1"
);

/// `spec/vta/dids/upgrade/1.2` — as 1.1 over `vta/dids/_shared/0.3`, whose
/// `KeyType` adds `mldsa87`.
#[allow(deprecated)] // superseded, still served
pub const TASK_VTA_DIDS_UPGRADE_1_2: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::upgrade::v1_2::Payload,
    "https://trusttasks.org/spec/vta/dids/upgrade/1.2"
);

// ─── vta/dids over vta/dids/_shared/0.4: ML-KEM key agreement ─────────────
//
// `KeyType` gains `mlkem768` and `mlkem1024`, and `messaging` admits
// `mlkem1024` beside `x25519` (CONVENTIONS §2.2). Otherwise each is its
// predecessor. A door at an earlier version refuses a layout or key it cannot
// name.

/// `spec/vta/dids/create/1.4` — as 1.3 over `vta/dids/_shared/0.4`.
#[allow(deprecated)] // superseded by create 1.5 (vta/dids/_shared/0.5), still served
pub const TASK_VTA_DIDS_CREATE_1_4: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::create::v1_4::Payload,
    "https://trusttasks.org/spec/vta/dids/create/1.4"
);

/// `spec/vta/dids/keys/list/1.2` — as 1.1 over `vta/dids/_shared/0.4`.
#[allow(deprecated)] // superseded by keys/list 1.3 (vta/dids/_shared/0.5), still served
pub const TASK_VTA_DIDS_KEYS_LIST_1_2: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::keys::list::v1_2::Payload,
    "https://trusttasks.org/spec/vta/dids/keys/list/1.2"
);

/// `spec/vta/dids/attest/0.1` — sign an attestation artefact (a verifiable
/// credential or a status list credential) as a key-role identity the VTA
/// holds, with every active `attestation` key, as one proof set (VTI-VTA-009,
/// VTI-KEY-103). Gated on `sign-attestation` (Appendix C.2).
pub const TASK_VTA_DIDS_ATTEST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::attest::v0_1::Payload,
    "https://trusttasks.org/spec/vta/dids/attest/0.1"
);

/// `spec/vta/dids/attest/0.2` — 0.1 with a `did` of up to 8,192 characters and
/// a `verificationMethod` of up to 16,384. Every 0.1 document is a 0.2 one.
pub const TASK_VTA_DIDS_ATTEST_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::attest::v0_2::Payload,
    "https://trusttasks.org/spec/vta/dids/attest/0.2"
);

/// `spec/vta/dids/update/1.3` — as 1.2 over `vta/dids/_shared/0.4`.
#[allow(deprecated)] // superseded by update 1.4 (vta/dids/_shared/0.5), still served
pub const TASK_VTA_DIDS_UPDATE_1_3: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::update::v1_3::Payload,
    "https://trusttasks.org/spec/vta/dids/update/1.3"
);

/// `spec/vta/dids/keys/add/1.4` — as 1.3 over `vta/dids/_shared/0.4`: an
/// `mlkem1024` key may join `messaging`.
#[allow(deprecated)] // superseded by keys/add 1.5 (vta/dids/_shared/0.5), still served
pub const TASK_VTA_DIDS_KEYS_ADD_1_4: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::keys::add::v1_4::Payload,
    "https://trusttasks.org/spec/vta/dids/keys/add/1.4"
);

/// `spec/vta/dids/keys/rotate/1.6` — as 1.3 over `vta/dids/_shared/0.7`. Where
/// a service holds the role's keys, the new ones go to it first and the answer
/// is `waitingForHolder` with the change to follow (VTI-KEY-228, VTI-KEY-229);
/// every earlier version is refused `heldElsewhere` there.
pub const TASK_VTA_DIDS_KEYS_ROTATE_1_6: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::keys::rotate::v1_6::Payload,
    "https://trusttasks.org/spec/vta/dids/keys/rotate/1.6"
);

/// `spec/vta/dids/changes/list/0.1` — the changes to keys that services hold,
/// and what each waits for, in the contexts the caller administers.
#[allow(deprecated)] // 0.1 is superseded and still served beside 0.3.
pub const TASK_VTA_DIDS_CHANGES_LIST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::changes::list::v0_1::Payload,
    "https://trusttasks.org/spec/vta/dids/changes/list/0.1"
);

/// `spec/vta/dids/changes/advance/0.1` — an administrator's word, in place of a
/// service's answer, that it has done what a change waits for.
#[allow(deprecated)] // 0.1 is superseded by 0.3 and still served beside it.
pub const TASK_VTA_DIDS_CHANGES_ADVANCE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::changes::advance::v0_1::Payload,
    "https://trusttasks.org/spec/vta/dids/changes/advance/0.1"
);

/// `spec/vta/dids/changes/list/0.3` — [`TASK_VTA_DIDS_CHANGES_LIST_0_1`], with
/// a revocation that nobody answered shown as `unanswered`, which 0.1 leaves out.
#[allow(deprecated)] // 0.4 adds what a holder declined, which the VTA cannot record yet.
pub const TASK_VTA_DIDS_CHANGES_LIST_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::changes::list::v0_3::Payload,
    "https://trusttasks.org/spec/vta/dids/changes/list/0.3"
);

/// `spec/vta/dids/changes/advance/0.3` —
/// [`TASK_VTA_DIDS_CHANGES_ADVANCE_0_1`], for the changes
/// [`TASK_VTA_DIDS_CHANGES_LIST_0_3`] shows.
pub const TASK_VTA_DIDS_CHANGES_ADVANCE_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::changes::advance::v0_3::Payload,
    "https://trusttasks.org/spec/vta/dids/changes/advance/0.3"
);

/// `spec/vta/dids/changes/abort/0.1` — end a change before anything of it is
/// published.
pub const TASK_VTA_DIDS_CHANGES_ABORT_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::changes::abort::v0_1::Payload,
    "https://trusttasks.org/spec/vta/dids/changes/abort/0.1"
);

/// `spec/vta/dids/keys/rotate/1.3` — as 1.2 over `vta/dids/_shared/0.4`.
#[allow(deprecated)] // superseded by keys/rotate 1.4 (vta/dids/_shared/0.5), still served
pub const TASK_VTA_DIDS_KEYS_ROTATE_1_3: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::keys::rotate::v1_3::Payload,
    "https://trusttasks.org/spec/vta/dids/keys/rotate/1.3"
);

/// `spec/vta/dids/keys/retire/1.3` — as 1.2 over `vta/dids/_shared/0.4`: an
/// `mlkem1024` key may be retired, completing or aborting its rotation.
#[allow(deprecated)] // superseded by keys/retire 1.4 (vta/dids/_shared/0.5), still served
pub const TASK_VTA_DIDS_KEYS_RETIRE_1_3: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::keys::retire::v1_3::Payload,
    "https://trusttasks.org/spec/vta/dids/keys/retire/1.3"
);

/// `spec/vta/dids/keys/revoke/1.3` — as 1.2 over `vta/dids/_shared/0.4`: an
/// `mlkem1024` key may be revoked, and its replacement is an ML-KEM key of
/// the same or a higher parameter set (CONVENTIONS §14 item 7).
#[allow(deprecated)] // superseded by keys/revoke 1.4 (vta/dids/_shared/0.5), still served
pub const TASK_VTA_DIDS_KEYS_REVOKE_1_3: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::keys::revoke::v1_3::Payload,
    "https://trusttasks.org/spec/vta/dids/keys/revoke/1.3"
);

/// `spec/vta/dids/upgrade/1.3` — as 1.2 over `vta/dids/_shared/0.4`.
#[allow(deprecated)] // superseded by upgrade 1.4 (vta/dids/_shared/0.5), still served
pub const TASK_VTA_DIDS_UPGRADE_1_3: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::upgrade::v1_3::Payload,
    "https://trusttasks.org/spec/vta/dids/upgrade/1.3"
);

// ─── vta/dids over vta/dids/_shared/0.5: cryptographic posture ────────────
//
// CONVENTIONS §21: an identity's posture — `classical`, `hybrid` or `pq` —
// fixes the post-quantum keys it holds, its DIDComm `accept` lists, its
// pre-rotation and its `cryptoPosture` declaration.

/// `spec/vta/dids/create/1.5` — as 1.4 over `vta/dids/_shared/0.5`, with
/// `posture`: the new identity's cryptographic posture.
pub const TASK_VTA_DIDS_CREATE_1_5: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::create::v1_5::Payload,
    "https://trusttasks.org/spec/vta/dids/create/1.5"
);

/// `spec/vta/dids/posture/set/1.0` — move an identity to a cryptographic
/// posture: preview, then apply, one version. Auth: super-admin.
#[allow(deprecated)] // superseded by 1.1, still served
pub const TASK_VTA_DIDS_POSTURE_SET_1_0: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::posture::set::v1_0::Payload,
    "https://trusttasks.org/spec/vta/dids/posture/set/1.0"
);

// ─── Keys held outside the VTA (`vta/dids/_shared/0.6` §22) ────────────────
//
// The next version of every break-before-make key change on a held identity:
// a typed `acknowledgeHolderBreak` member (the stop-gap
// `ext["org.openvtc.holder-break"]` on the versions before) and the declared
// refusal codes `heldElsewhere`, `wouldStrandTransport` and `lastKeyOfRole`
// (VTI-KEY-230, VTI-KEY-231, VTI-KEY-233).

/// `spec/vta/dids/upgrade/1.5` — as 1.3 over `vta/dids/_shared/0.6`, with
/// `acknowledgeHolderBreak` and the held-key refusal codes.
pub const TASK_VTA_DIDS_UPGRADE_1_5: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::upgrade::v1_5::Payload,
    "https://trusttasks.org/spec/vta/dids/upgrade/1.5"
);

/// `spec/vta/dids/keys/retire/1.5` — as 1.3 over `vta/dids/_shared/0.6`, with
/// `acknowledgeHolderBreak` and the held-key refusal codes.
pub const TASK_VTA_DIDS_KEYS_RETIRE_1_5: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::keys::retire::v1_5::Payload,
    "https://trusttasks.org/spec/vta/dids/keys/retire/1.5"
);

/// `spec/vta/dids/keys/revoke/1.5` — as 1.3 over `vta/dids/_shared/0.6`, with
/// the declared `lastKeyOfRole` and `wouldStrandTransport` (no override: a
/// revocation is never acknowledged online, §22.4).
pub const TASK_VTA_DIDS_KEYS_REVOKE_1_5: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::keys::revoke::v1_5::Payload,
    "https://trusttasks.org/spec/vta/dids/keys/revoke/1.5"
);

/// `spec/vta/dids/posture/set/1.1` — as 1.0, with `acknowledgeHolderBreak`
/// and the held-key refusal codes.
pub const TASK_VTA_DIDS_POSTURE_SET_1_1: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::posture::set::v1_1::Payload,
    "https://trusttasks.org/spec/vta/dids/posture/set/1.1"
);

/// `spec/vta/dids/methods/list/0.1` — the DID methods the VTA holds, lists and
/// will create now, and the tasks that serve each. Auth: any authenticated.
pub const TASK_VTA_DIDS_METHODS_LIST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::methods::list::v0_1::Payload,
    "https://trusttasks.org/spec/vta/dids/methods/list/0.1"
);

/// `spec/vta/dids/resolve/0.1` — resolve **any** DID through the caller's own
/// VTA, under its public-hosts-only egress policy, and get the W3C DID
/// Resolution result back. For a client that cannot vet the address it
/// connects to (a browser extension), so a DID whose host rebinds to a private
/// address never turns it into a request forger. Auth: any authenticated.
/// Its `did` admits 2,048 characters, so an ML-DSA-65 or -87 `did:key` is
/// resolved at 0.2.
#[allow(deprecated)] // superseded by 0.2, still served
pub const TASK_VTA_DIDS_RESOLVE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::resolve::v0_1::Payload,
    "https://trusttasks.org/spec/vta/dids/resolve/0.1"
);

/// `spec/vta/dids/resolve/0.2` — 0.1 with a `did` of up to 4,096 characters
/// and a request of up to 32,768 bytes (trust-tasks-tf #1552), so an
/// ML-DSA-87 `did:key` is resolved and a request signed by one fits.
#[allow(deprecated)] // superseded by 0.3, still served
pub const TASK_VTA_DIDS_RESOLVE_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::resolve::v0_2::Payload,
    "https://trusttasks.org/spec/vta/dids/resolve/0.2"
);

/// `spec/vta/dids/resolve/0.3` — 0.2 with a `did` of up to 8,192 characters
/// and a request of up to 65,536 bytes (trust-tasks-tf #1648), so a
/// post-quantum `did:peer:2` is resolved and a request signed by one fits.
pub const TASK_VTA_DIDS_RESOLVE_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::dids::resolve::v0_3::Payload,
    "https://trusttasks.org/spec/vta/dids/resolve/0.3"
);

// ─── Keys under owner namespaces (keys/_shared/0.2, VTI-B084) ──────────────
//
// The versions that pin `keys/_shared/0.2`: a free-standing key's name is unique
// per owner, a request may name another owner's namespace with `keyOwner`, and
// a key the caller may not act on is answered exactly as one that does not
// exist (CONVENTIONS §6).

/// `keys/list/0.3` — owner namespaces (CONVENTIONS §6).
#[allow(deprecated)] // superseded, still served
pub const TASK_KEYS_LIST_0_3: &str = spec_uri!(
    core,
    vti_specs::keys::list::v0_3::Payload,
    "https://trusttasks.org/spec/keys/list/0.3"
);

/// `keys/create/0.2` — owner namespaces (CONVENTIONS §6).
#[allow(deprecated)] // superseded, still served
pub const TASK_KEYS_CREATE_0_2: &str = spec_uri!(
    core,
    vti_specs::keys::create::v0_2::Payload,
    "https://trusttasks.org/spec/keys/create/0.2"
);

/// `keys/show/0.2` — owner namespaces (CONVENTIONS §6).
#[allow(deprecated)] // superseded, still served
pub const TASK_KEYS_SHOW_0_2: &str = spec_uri!(
    core,
    vti_specs::keys::show::v0_2::Payload,
    "https://trusttasks.org/spec/keys/show/0.2"
);

/// `keys/import/0.2` — owner namespaces (CONVENTIONS §6).
#[allow(deprecated)] // superseded, still served
pub const TASK_KEYS_IMPORT_0_2: &str = spec_uri!(
    core,
    vti_specs::keys::import::v0_2::Payload,
    "https://trusttasks.org/spec/keys/import/0.2"
);

/// `keys/import/0.3` — 0.2 without the `privateKeyJwe` carrier: a key arrives
/// sealed (`privateKeySealed`, v1 or the post-quantum v2) or not at all. 0.1
/// and 0.2 are still served, and with them the JWE opener; it goes when they
/// are unpinned.
#[allow(deprecated)] // superseded, still served
pub const TASK_KEYS_IMPORT_0_3: &str = spec_uri!(
    core,
    vti_specs::keys::import::v0_3::Payload,
    "https://trusttasks.org/spec/keys/import/0.3"
);

/// `keys/rename/0.2` — owner namespaces (CONVENTIONS §6).
pub const TASK_KEYS_RENAME_0_2: &str = spec_uri!(
    core,
    vti_specs::keys::rename::v0_2::Payload,
    "https://trusttasks.org/spec/keys/rename/0.2"
);

/// `keys/revoke/0.2` — owner namespaces (CONVENTIONS §6).
pub const TASK_KEYS_REVOKE_0_2: &str = spec_uri!(
    core,
    vti_specs::keys::revoke::v0_2::Payload,
    "https://trusttasks.org/spec/keys/revoke/0.2"
);

/// `keys/set-exportability/0.2` — owner namespaces (CONVENTIONS §6).
#[allow(deprecated)] // superseded, still served
pub const TASK_KEYS_SET_EXPORTABILITY_0_2: &str = spec_uri!(
    core,
    vti_specs::keys::set_exportability::v0_2::Payload,
    "https://trusttasks.org/spec/keys/set-exportability/0.2"
);

/// `keys/export-secret/0.2` — owner namespaces (CONVENTIONS §6).
#[allow(deprecated)] // superseded, still served
pub const TASK_KEYS_EXPORT_SECRET_0_2: &str = spec_uri!(
    core,
    vti_specs::keys::export_secret::v0_2::Payload,
    "https://trusttasks.org/spec/keys/export-secret/0.2"
);

/// `keys/sign/0.2` — owner namespaces (CONVENTIONS §6).
#[allow(deprecated)] // superseded, still served
pub const TASK_KEYS_SIGN_0_2: &str = spec_uri!(
    core,
    vti_specs::keys::sign::v0_2::Payload,
    "https://trusttasks.org/spec/keys/sign/0.2"
);

/// `keys/sign-sshsig/0.2` — owner namespaces (CONVENTIONS §6).
pub const TASK_KEYS_SIGN_SSHSIG_0_2: &str = spec_uri!(
    core,
    vti_specs::keys::sign_sshsig::v0_2::Payload,
    "https://trusttasks.org/spec/keys/sign-sshsig/0.2"
);

/// `keys/sign-jws/0.2` — owner namespaces (CONVENTIONS §6).
#[allow(deprecated)] // superseded, still served
pub const TASK_KEYS_SIGN_JWS_0_2: &str = spec_uri!(
    core,
    vti_specs::keys::sign_jws::v0_2::Payload,
    "https://trusttasks.org/spec/keys/sign-jws/0.2"
);

/// `keys/sign-csr/0.2` — owner namespaces (CONVENTIONS §6).
pub const TASK_KEYS_SIGN_CSR_0_2: &str = spec_uri!(
    core,
    vti_specs::keys::sign_csr::v0_2::Payload,
    "https://trusttasks.org/spec/keys/sign-csr/0.2"
);

/// `keys/sign-document/0.2` — owner namespaces (CONVENTIONS §6).
#[allow(deprecated)] // superseded, still served
pub const TASK_KEYS_SIGN_DOCUMENT_0_2: &str = spec_uri!(
    core,
    vti_specs::keys::sign_document::v0_2::Payload,
    "https://trusttasks.org/spec/keys/sign-document/0.2"
);

// ─── Keys over keys/_shared/0.3: ML-DSA-87 ─────────────────────────────────
//
// The versions that pin `keys/_shared/0.3`: `KeyType` gains `mldsa87` and
// `SignAlgorithm` gains `ML-DSA-87`. Otherwise each is its predecessor, owner
// namespaces included. A door at an earlier version never answers with an
// `mldsa87` key or an `ML-DSA-87` signature, since its schema lists neither.

/// `keys/list/0.4` — `keys/list/0.3` over `keys/_shared/0.3`.
#[allow(deprecated)] // superseded, still served
pub const TASK_KEYS_LIST_0_4: &str = spec_uri!(
    core,
    vti_specs::keys::list::v0_4::Payload,
    "https://trusttasks.org/spec/keys/list/0.4"
);

/// `keys/create/0.3` — `keys/create/0.2` over `keys/_shared/0.3`.
#[allow(deprecated)] // superseded, still served
pub const TASK_KEYS_CREATE_0_3: &str = spec_uri!(
    core,
    vti_specs::keys::create::v0_3::Payload,
    "https://trusttasks.org/spec/keys/create/0.3"
);

/// `keys/show/0.3` — `keys/show/0.2` over `keys/_shared/0.3`.
#[allow(deprecated)] // superseded, still served
pub const TASK_KEYS_SHOW_0_3: &str = spec_uri!(
    core,
    vti_specs::keys::show::v0_3::Payload,
    "https://trusttasks.org/spec/keys/show/0.3"
);

/// `keys/import/0.4` — `keys/import/0.3` over `keys/_shared/0.3`.
#[allow(deprecated)] // superseded, still served
pub const TASK_KEYS_IMPORT_0_4: &str = spec_uri!(
    core,
    vti_specs::keys::import::v0_4::Payload,
    "https://trusttasks.org/spec/keys/import/0.4"
);

/// `keys/set-exportability/0.3` — `keys/set-exportability/0.2` over
/// `keys/_shared/0.3`.
#[allow(deprecated)] // superseded, still served
pub const TASK_KEYS_SET_EXPORTABILITY_0_3: &str = spec_uri!(
    core,
    vti_specs::keys::set_exportability::v0_3::Payload,
    "https://trusttasks.org/spec/keys/set-exportability/0.3"
);

/// `keys/export-secret/0.3` — `keys/export-secret/0.2` over `keys/_shared/0.3`.
#[allow(deprecated)] // superseded, still served
pub const TASK_KEYS_EXPORT_SECRET_0_3: &str = spec_uri!(
    core,
    vti_specs::keys::export_secret::v0_3::Payload,
    "https://trusttasks.org/spec/keys/export-secret/0.3"
);

/// `keys/sign/0.3` — `keys/sign/0.2`, and an ML-DSA-87 key signs as
/// `ML-DSA-87`.
pub const TASK_KEYS_SIGN_0_3: &str = spec_uri!(
    core,
    vti_specs::keys::sign::v0_3::Payload,
    "https://trusttasks.org/spec/keys/sign/0.3"
);

/// `keys/sign-jws/0.3` — `keys/sign-jws/0.2`, and an ML-DSA-87 key signs with
/// `alg` `ML-DSA-87` (RFC 9964).
pub const TASK_KEYS_SIGN_JWS_0_3: &str = spec_uri!(
    core,
    vti_specs::keys::sign_jws::v0_3::Payload,
    "https://trusttasks.org/spec/keys/sign-jws/0.3"
);

/// `keys/sign-http-message/0.1` — an RFC 9421 HTTP message signature from a
/// key the VTA holds. The VTA checks every covered component, writes
/// `created`, `expires`, `alg` and `keyid` itself and builds the signature
/// base, so the result verifies as an HTTP message signature and as nothing
/// else.
/// Payload: [`crate::protocols::key_management::sign_http_message::SignHttpMessagePayload`].
/// Auth: write, plus the `sign-http-message` capability (`sign` is not
/// accepted).
pub const TASK_KEYS_SIGN_HTTP_MESSAGE_0_1: &str = spec_uri!(
    core,
    vti_specs::keys::sign_http_message::v0_1::Payload,
    "https://trusttasks.org/spec/keys/sign-http-message/0.1"
);

/// `keys/sign-document/0.3` — `keys/sign-document/0.2`, and an ML-DSA-87 key
/// signs as `mldsa87-jcs-2024` (ML-DSA-87 over JCS hash data with SHA-512,
/// `proofValue` base58btc). A signer DID over the 2,048 characters `signerDid`
/// admits is refused `failedPrecondition` before signing.
#[allow(deprecated)] // superseded by 0.4, still served
pub const TASK_KEYS_SIGN_DOCUMENT_0_3: &str = spec_uri!(
    core,
    vti_specs::keys::sign_document::v0_3::Payload,
    "https://trusttasks.org/spec/keys/sign-document/0.3"
);

/// `keys/sign-document/0.4` — `keys/sign-document/0.3`, and an ML-DSA-44 or
/// ML-DSA-65 key signs as the W3C Quantum-Resistant `mldsa44-jcs-2024`
/// (SHA-256) or `mldsa65-jcs-2024` (SHA-384), whose `proofValue` is base64url
/// without padding (`u`). Each suite fixes its base, and a proof in the other
/// is refused (VTI-KEY-222 asks a proof per published ML-DSA attestation key
/// algorithm). Not declared to extend 0.3: widening `proofValue` is not an
/// addition. A signer DID over the 2,048 characters its `signerDid` admits is
/// refused `failedPrecondition` before signing.
#[allow(deprecated)] // superseded by 0.5, still served
pub const TASK_KEYS_SIGN_DOCUMENT_0_4: &str = spec_uri!(
    core,
    vti_specs::keys::sign_document::v0_4::Payload,
    "https://trusttasks.org/spec/keys/sign-document/0.4"
);

/// `keys/sign-document/0.5` — `keys/sign-document/0.4` (which it extends), with
/// `signerDid` admitting 4,096 characters instead of 2,048, so an ML-DSA-65 or
/// ML-DSA-87 key's own `did:key` (at most 3,552 characters) may sign. A signer
/// DID over 4,096 characters is still refused `failedPrecondition` before
/// signing.
#[allow(deprecated)] // superseded by 0.6, still served
pub const TASK_KEYS_SIGN_DOCUMENT_0_5: &str = spec_uri!(
    core,
    vti_specs::keys::sign_document::v0_5::Payload,
    "https://trusttasks.org/spec/keys/sign-document/0.5"
);

/// `keys/sign-document/0.6` — 0.5 with `signerDid` admitting 8,192 characters
/// (trust-tasks-tf #1648), the bound the registry sets for every DID member.
/// A signer DID over 8,192 characters is refused `failedPrecondition` before
/// signing.
pub const TASK_KEYS_SIGN_DOCUMENT_0_6: &str = spec_uri!(
    core,
    vti_specs::keys::sign_document::v0_6::Payload,
    "https://trusttasks.org/spec/keys/sign-document/0.6"
);

// ─── Keys over keys/_shared/0.4: ML-KEM ──────────────────────────────────
//
// The versions that pin `keys/_shared/0.4`: `KeyType` gains `mlkem768` and
// `mlkem1024`. Otherwise each is its predecessor. A door at an earlier version
// never answers with an `mlkem1024` key. The signing tasks keep 0.3: an ML-KEM
// key never signs.

/// `keys/list/0.5` — `keys/list/0.4` over `keys/_shared/0.4`.
pub const TASK_KEYS_LIST_0_5: &str = spec_uri!(
    core,
    vti_specs::keys::list::v0_5::Payload,
    "https://trusttasks.org/spec/keys/list/0.5"
);

/// `keys/create/0.4` — `keys/create/0.3` over `keys/_shared/0.4`.
#[allow(deprecated)] // 0.4 is superseded by 0.6 and still served.
pub const TASK_KEYS_CREATE_0_4: &str = spec_uri!(
    core,
    vti_specs::keys::create::v0_4::Payload,
    "https://trusttasks.org/spec/keys/create/0.4"
);

/// `keys/show/0.4` — `keys/show/0.3` over `keys/_shared/0.4`.
pub const TASK_KEYS_SHOW_0_4: &str = spec_uri!(
    core,
    vti_specs::keys::show::v0_4::Payload,
    "https://trusttasks.org/spec/keys/show/0.4"
);

/// `keys/import/0.5` — `keys/import/0.4` over `keys/_shared/0.4`.
pub const TASK_KEYS_IMPORT_0_5: &str = spec_uri!(
    core,
    vti_specs::keys::import::v0_5::Payload,
    "https://trusttasks.org/spec/keys/import/0.5"
);

/// `keys/set-exportability/0.4` — `keys/set-exportability/0.3` over
/// `keys/_shared/0.4`.
pub const TASK_KEYS_SET_EXPORTABILITY_0_4: &str = spec_uri!(
    core,
    vti_specs::keys::set_exportability::v0_4::Payload,
    "https://trusttasks.org/spec/keys/set-exportability/0.4"
);

/// `keys/export-secret/0.4` — `keys/export-secret/0.3` over `keys/_shared/0.4`.
#[allow(deprecated)] // 0.4 is superseded by 0.6 and still served.
pub const TASK_KEYS_EXPORT_SECRET_0_4: &str = spec_uri!(
    core,
    vti_specs::keys::export_secret::v0_4::Payload,
    "https://trusttasks.org/spec/keys/export-secret/0.4"
);

// ─── Keys slice (spec/vta/keys/*) ────────────────────────────────────────

/// `spec/vta/keys/list/1.0` — list key records (paginated, filterable).
/// Payload: [`crate::protocols::key_management::list::ListKeysBody`].
pub const TASK_KEYS_LIST_0_2: &str = "https://trusttasks.org/spec/keys/list/0.2";

/// `spec/vta/keys/create/1.0` — derive a new key from the active seed.
/// Payload: [`crate::protocols::key_management::create::CreateKeyBody`].
/// Auth: Admin.
pub const TASK_KEYS_CREATE_0_1: &str = "https://trusttasks.org/spec/keys/create/0.1";

/// `spec/vta/keys/get/1.0` — retrieve a single key record.
/// Payload: [`crate::protocols::key_management::get::GetKeyBody`].
pub const TASK_KEYS_SHOW_0_1: &str = "https://trusttasks.org/spec/keys/show/0.1";

/// `vta/webvh/servers/domains/0.1` — ask the VTA which hosting domains it may
/// use on one of the servers it has registered. The VTA authenticates to that
/// server and relays its caller-scoped view; the response items are the
/// canonical `did-management` `DomainEntry`, unfiltered.
/// Payload: [`crate::protocols::did_management::servers::ListWebvhServerDomainsBody`].
/// `vta/webvh/servers/reconcile/0.1` — ask the VTA to compare the DIDs a hosting
/// server holds for it against its own records, and report the divergences.
///
/// The VTA is the only party that can answer this: it holds the host
/// credentials, and it holds the local records. Read-only — it names what is
/// out of step and repairs nothing, because the two divergences want opposite
/// remedies.
/// Payload: [`crate::protocols::did_management::servers::ReconcileWebvhServerDidsBody`].
pub const TASK_WEBVH_SERVERS_RECONCILE_0_1: &str =
    "https://trusttasks.org/spec/vta/webvh/servers/reconcile/0.1";

/// `vta/webvh/servers/retire-orphan/0.1` — remove a slot the hosting server
/// serves for this VTA and the VTA holds no record of.
///
/// The remedy for the one divergence
/// [`TASK_WEBVH_SERVERS_RECONCILE_0_1`] can name but nothing could repair. No
/// ordinary delete reaches an orphan: every delete addresses a DID through its
/// local record, so the lookup fails before a request leaves the VTA.
///
/// The VTA re-derives orphanhood itself and refuses if it holds any record for
/// the slot — the caller does not get to assert it. Destructive, no undo, and
/// never performed on a sweep.
/// Payload: [`crate::protocols::did_management::servers::RetireOrphanSlotBody`].
pub const TASK_WEBVH_SERVERS_RETIRE_ORPHAN_0_1: &str =
    "https://trusttasks.org/spec/vta/webvh/servers/retire-orphan/0.1";

pub const TASK_WEBVH_SERVERS_DOMAINS_0_1: &str =
    "https://trusttasks.org/spec/vta/webvh/servers/domains/0.1";

/// `keys/import/0.1` — hand an externally-created private key to the VTA,
/// which stores it and thereafter exercises it like any key it derived.
/// Payload: [`crate::protocols::key_management::import::ImportKeyBody`].
/// Auth: Admin.
///
/// **The cleartext `privateKeyMultibase` carrier is refused on this task.**
/// One dispatcher serves the trust-task surface over REST, DIDComm and TSP, so
/// a handler here cannot tell whether the transport that carried the request
/// was end-to-end confidential — and the spec's rule is that cleartext is
/// admissible only where it was. Refusing unconditionally is the reading that
/// cannot leak a key; sealed and JWE carriers work on every transport.
pub const TASK_KEYS_IMPORT_0_1: &str = "https://trusttasks.org/spec/keys/import/0.1";

/// `spec/keys/import-wrapping-key/0.1` — a fresh, single-use, 60-second
/// wrapping key to seal a private key to before sending it in
/// [`TASK_KEYS_IMPORT_0_1`]'s `privateKeySealed` carrier. The key comes back as
/// an Ed25519 `did:key`; seal to its X25519 counterpart. The response is the
/// VTA's signed document, and a client **must** verify it before sealing — an
/// unverified wrapping key is one the transport's intermediary may have chosen.
/// Replaces `GET /keys/import/wrapping-key`.
#[allow(deprecated)] // superseded, still served
pub const TASK_KEYS_IMPORT_WRAPPING_KEY_0_1: &str = spec_uri!(
    core,
    vti_specs::keys::import_wrapping_key::v0_1::Payload,
    "https://trusttasks.org/spec/keys/import-wrapping-key/0.1"
);

/// `spec/keys/import-wrapping-key/0.2` — [`TASK_KEYS_IMPORT_WRAPPING_KEY_0_1`]
/// plus `kemKey`, an X-Wing key generated with the wrapping key for this
/// response alone. A client seals to it under the post-quantum sealed transfer
/// v2; the VTA opens a bundle of either version with the one key pair's
/// private halves.
#[allow(deprecated)] // superseded, still served
pub const TASK_KEYS_IMPORT_WRAPPING_KEY_0_2: &str = spec_uri!(
    core,
    vti_specs::keys::import_wrapping_key::v0_2::Payload,
    "https://trusttasks.org/spec/keys/import-wrapping-key/0.2"
);

/// `spec/keys/import-wrapping-key/0.3` — [`TASK_KEYS_IMPORT_WRAPPING_KEY_0_2`]
/// plus `mlKem1024Key`, an ML-KEM-1024 key generated with the wrapping key for
/// this response alone. A client seals to it under the post-quantum sealed
/// transfer v3; the VTA opens a bundle of any version with the one entry's
/// private halves.
pub const TASK_KEYS_IMPORT_WRAPPING_KEY_0_3: &str = spec_uri!(
    core,
    vti_specs::keys::import_wrapping_key::v0_3::Payload,
    "https://trusttasks.org/spec/keys/import-wrapping-key/0.3"
);

/// `spec/vta/keys/rename/1.0` — rename a key's identifier.
/// Payload: [`crate::protocols::key_management::rename::RenameKeyBody`].
/// Auth: Admin.
pub const TASK_KEYS_RENAME_0_1: &str = "https://trusttasks.org/spec/keys/rename/0.1";

/// `spec/vta/keys/revoke/1.0` — invalidate a key.
/// Payload: [`crate::protocols::key_management::revoke::RevokeKeyBody`].
/// Auth: Admin.
pub const TASK_KEYS_REVOKE_0_1: &str = "https://trusttasks.org/spec/keys/revoke/0.1";

/// `spec/keys/set-exportability/0.1` — whether a key's private half may be
/// released to a caller.
///
/// **The two directions do not carry the same entitlement, and that asymmetry
/// is the point.** Imposing the restriction forecloses something and needs
/// admin of the key's context. Lifting it restores an ability that was
/// deliberately taken away, and needs strictly more: super-admin, or a live
/// step-up on the session.
///
/// A restriction that whoever imposed it can lift again protects against
/// accident but not against a compromised caller holding that party's
/// credentials — which is the case the restriction exists for.
///
/// Payload:
/// [`crate::protocols::key_management::set_exportability::SetKeyExportabilityBody`].
/// Returns the key record; never any private material.
pub const TASK_KEYS_SET_EXPORTABILITY_0_1: &str =
    "https://trusttasks.org/spec/keys/set-exportability/0.1";

/// `spec/keys/export-secret/0.1` — release the private half of one named key.
///
/// The honest name for what `vta/seeds/export-mnemonic/1.0` actually did, in
/// the family it belongs to. That URI exports no mnemonic and no seed: it is a
/// per-key secret export that kept the name of the thing it was migrated from,
/// and it had no published spec at all.
///
/// Auth: admin of the key's own scope — not the global Admin the old URI
/// demanded, which gave a caller wanting one key authority over every other
/// context in the VTA.
///
/// Two refusals hold regardless of authority, and are the reason this belongs
/// in the `keys` family: an internal key is never released to anyone, and a key
/// marked non-exportable ([`TASK_KEYS_SET_EXPORTABILITY_0_1`]) is refused about
/// the *key* rather than the asker.
///
/// Payload: [`crate::protocols::key_management::secret::GetKeySecretBody`].
/// Returns
/// [`crate::protocols::key_management::secret::GetKeySecretResultBody`] —
/// private key material in the clear, so never log or cache the response.
pub const TASK_KEYS_EXPORT_SECRET_0_1: &str = "https://trusttasks.org/spec/keys/export-secret/0.1";

/// `spec/vta/keys/sign/1.0` — sign a base64url-encoded payload with a
/// stored key (raw-bytes signing oracle).
/// Payload: [`crate::protocols::key_management::sign::SignRequestBody`].
/// Auth: write (Application or higher).
pub const TASK_KEYS_SIGN_0_1: &str = "https://trusttasks.org/spec/keys/sign/0.1";

/// `keys/sign-sshsig/0.1` — an SSHSIG signature (git's SSH commit-signing
/// format) over a message digest. The VTA builds the signed data itself, so
/// unlike [`TASK_KEYS_SIGN_0_1`] it is not a general oracle: the result verifies
/// as an SSHSIG statement in the named namespace and as nothing else.
/// Payload: [`crate::protocols::key_management::sign_sshsig::SignSshsigPayload`].
/// Auth: write, plus the `sign-sshsig` capability. A VTA may accept `sign` for
/// a transition period; grant `sign-sshsig`.
// The 0.1 version, superseded by 0.2: named directly, since the SDK's
// `sign_sshsig` types are 0.2's.
#[allow(deprecated)]
pub const TASK_KEYS_SIGN_SSHSIG_0_1: &str = spec_uri!(
    core,
    vti_specs::keys::sign_sshsig::v0_1::Payload,
    "https://trusttasks.org/spec/keys/sign-sshsig/0.1"
);

/// `keys/sign-jws/0.1` — a compact JWS from a key the VTA holds. The VTA sets
/// `alg` from the key and builds the signing input itself, so the result
/// verifies as a JWS and as nothing else.
/// Payload: [`crate::protocols::key_management::sign_jws::SignJwsPayload`].
/// Auth: write, plus the `sign-jws` capability (`sign` is not accepted).
// The 0.1 version, superseded by 0.2: named directly, since the SDK's
// `sign_jws` types are 0.2's.
#[allow(deprecated)]
pub const TASK_KEYS_SIGN_JWS_0_1: &str = spec_uri!(
    core,
    vti_specs::keys::sign_jws::v0_1::Payload,
    "https://trusttasks.org/spec/keys/sign-jws/0.1"
);

/// `keys/sign-csr/0.1` — a PKCS#10 certificate signing request for a key the
/// VTA holds, built by the VTA from a structured subject and the key's own
/// public key.
/// Payload: [`crate::protocols::key_management::sign_csr::SignCsrPayload`].
/// Auth: write, plus the `sign-csr` capability (`sign` is not accepted).
// The 0.1 version, superseded by 0.2: named directly, since the SDK's
// `sign_csr` types are 0.2's.
#[allow(deprecated)]
pub const TASK_KEYS_SIGN_CSR_0_1: &str = spec_uri!(
    core,
    vti_specs::keys::sign_csr::v0_1::Payload,
    "https://trusttasks.org/spec/keys/sign-csr/0.1"
);

/// `keys/sign-document/0.1` — an `eddsa-jcs-2022` proof over a JSON document
/// that names its signer, from a key the VTA holds, made only as the DID the
/// document names.
/// Payload: [`crate::protocols::key_management::sign_document::SignDocumentPayload`].
/// Auth: write, plus the `sign-document` capability (`sign` is not accepted).
// The 0.1 version, superseded by 0.2: named directly, since the SDK's
// `sign_document` types are 0.2's.
#[allow(deprecated)]
pub const TASK_KEYS_SIGN_DOCUMENT_0_1: &str = spec_uri!(
    core,
    vti_specs::keys::sign_document::v0_1::Payload,
    "https://trusttasks.org/spec/keys/sign-document/0.1"
);

/// `spec/vta/keys/derive-and-sign/1.0` — derive a key at a BIP-32 path from the
/// seed, sign a base64url payload, and return `{ public_key, signature }`
/// WITHOUT persisting a key record (ephemeral signing oracle over the seed's
/// derivation tree).
/// Payload: [`crate::protocols::key_management::derive_and_sign::DeriveAndSignBody`].
/// Auth: admin.
pub const TASK_KEYS_DERIVE_AND_SIGN_0_1: &str =
    "https://trusttasks.org/spec/keys/derive-and-sign/0.1";

/// `spec/vta/keys/derive-and-sign-document/1.0` — derive a key at a BIP-32 path
/// from the seed and attach an `eddsa-jcs-2022` Data-Integrity proof to a
/// document, signed *as the derived key*, persisting no key record. The
/// DI-signing counterpart of derive-and-sign.
/// Payload: [`crate::protocols::key_management::derive_and_sign_document::DeriveAndSignDocumentBody`].
/// Auth: admin.
pub const TASK_KEYS_DERIVE_AND_SIGN_DOCUMENT_0_1: &str =
    "https://trusttasks.org/spec/keys/derive-and-sign-document/0.1";

// ─── Seeds slice (spec/vta/seeds/*) ──────────────────────────────────────

/// `spec/vta/seeds/list/1.0` — list all seed records.
/// Payload: [`crate::protocols::seed_management::list::ListSeedsBody`]
/// (empty). Auth: Admin.
pub const TASK_SEEDS_LIST_1_0: &str = "https://trusttasks.org/spec/vta/seeds/list/1.0";

/// `spec/vta/seeds/rotate/1.0` — rotate the active seed, optionally
/// supplying a new mnemonic.
/// Payload: [`crate::protocols::seed_management::rotate::RotateSeedBody`].
/// Auth: Admin.
pub const TASK_SEEDS_ROTATE_1_0: &str = "https://trusttasks.org/spec/vta/seeds/rotate/1.0";

// ─── Services slice (spec/vta/services/*) ────────────────────────────────
//
// The transports the agent advertises in its own DID document: DIDComm
// mediation, a REST endpoint, TSP mediation, a WebAuthn origin. Every mutation
// here edits `service` in the did:webvh document and republishes the signed
// log, so none is a runtime flag flip — the log entry IS the change.
//
// **Parameterised, not one family per transport.** `service` names the
// transport and `config` carries its settings; the two MUST agree, and a
// payload naming one kind with another's config is malformed rather than
// carrying a harmlessly ignored field. That is what keeps a fifth transport to
// a config variant instead of four new specs.

/// `spec/vta/services/list/1.1` — every transport the agent knows about,
/// advertised or not. Payload: empty. Auth: super-admin.
///
/// A kind absent from the answer has never been configured; a kind present
/// with `enabled: false` is known and deliberately not advertised.
pub const TASK_SERVICES_LIST_1_1: &str = spec_uri!(
    vta,
    vti_specs::vta::services::list::v1_1::Payload,
    "https://trusttasks.org/spec/vta/services/list/1.1"
);

/// `spec/vta/services/get/1.1` — one transport's current state.
/// Payload: `{ service }`. Auth: super-admin.
pub const TASK_SERVICES_GET_1_1: &str = spec_uri!(
    vta,
    vti_specs::vta::services::get::v1_1::Payload,
    "https://trusttasks.org/spec/vta/services/get/1.1"
);

/// `spec/vta/services/enable/1.1` — advertise a transport.
/// Payload: `{ service, config }`. Auth: super-admin.
///
/// Not idempotent on purpose: enabling one already enabled is a conflict, so a
/// typo cannot quietly re-point a working transport.
pub const TASK_SERVICES_ENABLE_1_1: &str = spec_uri!(
    vta,
    vti_specs::vta::services::enable::v1_1::Payload,
    "https://trusttasks.org/spec/vta/services/enable/1.1"
);

/// `spec/vta/services/update/1.2` — replace the settings on a transport that
/// is already advertised. Payload: `{ service, config, drainTtlSeconds? }`.
/// Auth: super-admin. `drainTtlSeconds`, for the mediated transports
/// (`didcomm`, `tsp`), is how long the replaced mediator keeps accepting
/// delivery; one mediator carrying both drains once for both.
///
/// Refused when the transport is not enabled — that case is `enable`.
pub const TASK_SERVICES_UPDATE_1_2: &str = spec_uri!(
    vta,
    vti_specs::vta::services::update::v1_2::Payload,
    "https://trusttasks.org/spec/vta/services/update/1.2"
);

/// `spec/vta/services/disable/1.1` — stop advertising a transport.
/// Payload: `{ service, drainTtlSeconds? }`. Auth: super-admin.
///
/// For `didcomm` this schedules a drain rather than cutting delivery, and the
/// TTL is a request rather than an instruction: over a DIDComm-carried task the
/// agent enforces a floor, because tearing down the mediator the request
/// arrived through would discard the reply. Read `drainEndsAt` in the result.
pub const TASK_SERVICES_DISABLE_1_1: &str = spec_uri!(
    vta,
    vti_specs::vta::services::disable::v1_1::Payload,
    "https://trusttasks.org/spec/vta/services/disable/1.1"
);

/// `spec/vta/services/rollback/1.2` — restore a transport's previous settings
/// by writing a NEW log entry. Payload: `{ service, drainTtlSeconds? }`. Auth:
/// super-admin.
///
/// May legitimately write nothing: if the previous state already equals the
/// current one it answers `kind: noOp` with no `logEntryVersionId`, which is a
/// success — the requested state holds.
pub const TASK_SERVICES_ROLLBACK_1_2: &str = spec_uri!(
    vta,
    vti_specs::vta::services::rollback::v1_2::Payload,
    "https://trusttasks.org/spec/vta/services/rollback/1.2"
);

/// `spec/vta/services/drain/list/1.1` — DIDComm mediators still accepting
/// delivery after being unadvertised, each with its `drainEndsAt`. Payload:
/// empty. Auth: super-admin.
pub const TASK_SERVICES_DRAIN_LIST_1_1: &str = spec_uri!(
    vta,
    vti_specs::vta::services::drain::list::v1_1::Payload,
    "https://trusttasks.org/spec/vta/services/drain/list/1.1"
);

/// `spec/vta/services/drain/cancel/1.0` — end a drain early.
/// Payload: `{ mediatorDid }`. Auth: super-admin.
///
/// **Destructive**: messages still in flight through that mediator are lost,
/// which is the whole reason the drain window existed.
pub const TASK_SERVICES_DRAIN_CANCEL_1_0: &str =
    "https://trusttasks.org/spec/vta/services/drain/cancel/1.0";

/// `spec/vta/services/report/0.2` — per-mediator inbound counts and each
/// sender's last-seen mediator over a window, across every mediated transport.
/// Payload: `{ since?, until? }`. Auth: super-admin — it is a contact log of
/// other parties' DIDs.
pub const TASK_SERVICES_REPORT_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::services::report::v0_2::Payload,
    "https://trusttasks.org/spec/vta/services/report/0.2"
);

// ─── Audit slice (canonical spec/audit/*, plus spec/vta/audit/*) ─────────

/// `audit/verify/0.1` — walk the audit log's hash chain and report whether it
/// is internally consistent, locating the first break if it is not. Payload:
/// [`crate::protocols::audit_management::verify::VerifyChainBody`]; result:
/// [`crate::protocols::audit_management::verify::AuditChainReport`].
///
/// Auth: admin. Whether the record of what everyone did is intact is itself a
/// privileged question — a caller who cannot read the log has no business
/// learning whether it has been altered.
pub const TASK_AUDIT_VERIFY_0_1: &str = "https://trusttasks.org/spec/audit/verify/0.1";

/// `audit/list/0.2` — page through the audit log, newest first, with
/// optional filters and an opaque continuation cursor. Payload:
/// [`crate::protocols::audit_management::list::ListAuditLogsBody`].
/// Supersedes 0.1 (`pageSize` → `limit`, `cursor`/`truncated` → `nextCursor`),
/// which this VTA no longer serves.
///
/// Auth: unrestricted admin for the whole-log tail; a context-scoped
/// admin must supply `contextId` within their own scope.
pub const TASK_AUDIT_LIST_0_2: &str = spec_uri!(
    core,
    vti_specs::audit::list::v0_2::Payload,
    "https://trusttasks.org/spec/audit/list/0.2"
);

/// `spec/vta/audit/get-retention/1.0` — read the current retention
/// period. Payload:
/// [`crate::protocols::audit_management::retention::GetRetentionBody`]
/// (empty). Auth: Admin.
pub const TASK_AUDIT_GET_RETENTION_1_0: &str =
    "https://trusttasks.org/spec/vta/audit/get-retention/1.0";

/// `spec/vta/audit/update-retention/1.0` — update retention period.
/// Payload:
/// [`crate::protocols::audit_management::retention::UpdateRetentionBody`].
/// Auth: Super Admin only.
pub const TASK_AUDIT_UPDATE_RETENTION_1_0: &str =
    "https://trusttasks.org/spec/vta/audit/update-retention/1.0";

/// `spec/trust-task-discovery/0.4` — **the canonical capability negotiation.**
///
/// 0.4 adds the responder's **expiry horizon** to the acceptance window: how
/// far after `issuedAt` a stated `expiresAt` is honoured in place of the
/// maximum age. A VTI node advertises its thirty-day horizon (VTI-OPS-028,
/// VTI-TRN-047). Without one, the maximum age applies to every document.
///
/// Everything else is as [`TASK_TRUST_TASK_DISCOVERY_0_3`] describes.
///
/// Auth: any authenticated user.
// trust-tasks-rs 0.46 marks 0.4 superseded by trust-task-discovery/0.5, which
// this workspace does not serve yet; 0.4 is what it advertises.
#[allow(deprecated)]
pub const TASK_TRUST_TASK_DISCOVERY_0_4: &str =
    <trust_tasks_rs::specs::trust_task_discovery::v0_4::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// `spec/trust-task-discovery/0.3` — superseded by
/// [`TASK_TRUST_TASK_DISCOVERY_0_4`], and still served for the clients that
/// ask it. Its window has no horizon.
///
/// A client asks which Trust Task types this agent serves, optionally narrowed
/// by slug-glob patterns (`*`, `acl/*`, or an exact slug), and receives the
/// matching Type URIs plus the framework version the agent targets.
///
/// This is a *published* family from the dtgwg-trust-tasks-tf registry, already
/// carried by `trust-tasks-rs` — not something this workspace invented. The VTA
/// answers it from its own dispatch table, so the reply cannot drift from what
/// is actually wired up.
///
/// # What it does and does not settle
///
/// It answers "do we both know this task, at this version". It does **not**
/// answer "do we agree on how its payload is spelled" — two peers can both
/// serve `contexts/create/1.0` and still disagree about `basePath` vs
/// `base_path`, which is what #1033 was. Discovery is not a substitute for
/// moving a wire change through the published schema.
///
/// 0.3 adds the responder's **acceptance window**: how long after `issuedAt` it
/// still accepts a document, and its clock-skew tolerance, in whole seconds.
/// A VTI node advertises the window it applies, at response level
/// (VTI-TRN-047); a sender holding a document before delivery uses it to
/// decide when to issue a new attempt instead (VTI-TRN-045). Absence means the
/// discoverer learnt nothing, never "no window". Supersedes 0.1, which this
/// VTA no longer serves.
///
/// Auth: any authenticated user.
#[allow(deprecated)] // superseded by 0.4, still served
pub const TASK_TRUST_TASK_DISCOVERY_0_3: &str =
    <trust_tasks_rs::specs::trust_task_discovery::v0_3::Payload as trust_tasks_rs::Payload>::TYPE_URI;

// ─── Vault slice (spec/vault/*/0.1) ──────────────────────────────────────
//
// Canonical public Trust Tasks from the dtgwg-trust-tasks-tf registry.
// M1 ships the two read-only tasks (list + get); upsert, delete, sync,
// proxy-login, release, usage land in M2+.

/// `spec/vault/list/0.4` — query the metadata view of stored vault
/// entries (filtered by context, target, secret kind, tag, …), paged by
/// `cursor` + `limit` → `nextCursor`. Secrets are never returned. Auth:
/// VaultRead.
pub const TASK_VAULT_LIST_0_4: &str = "https://trusttasks.org/spec/vault/list/0.4";

/// `spec/vault/get/0.3` — fetch the metadata view of a single entry by
/// id. Same auth as vault/list.
pub const TASK_VAULT_GET_0_3: &str = "https://trusttasks.org/spec/vault/get/0.3";

/// `spec/vault/upsert/0.4` — create a new vault entry or update an
/// existing one. Secret material rides inside a pluggable cipher
/// envelope (see vault/_shared/0.3/sealed-envelope); the response's
/// `wasCreated` says which happened. Auth: VaultWrite.
pub const TASK_VAULT_UPSERT_0_4: &str = "https://trusttasks.org/spec/vault/upsert/0.4";

/// `spec/vault/delete/0.1` — soft-delete (tombstone) an entry with a
/// maintainer-defined grace window; the entry stays recoverable via
/// [`TASK_VAULT_RESTORE_0_1`] until the sweeper hard-purges it at
/// `grace_until`. A `force: true` body bypasses the window and hard-deletes
/// immediately (no recovery), equivalent to [`TASK_VAULT_PURGE_0_1`]. Auth:
/// VaultWrite. No 0.2 spec exists upstream; stays on 0.1.
pub const TASK_VAULT_DELETE_0_1: &str = "https://trusttasks.org/spec/vault/delete/0.1";

/// `spec/vault/archive/0.1` — soft-disable an entry: it is hidden from the
/// default `vault/list` and refused for use (release / proxy-login /
/// sign-trust-task) but fully restorable via [`TASK_VAULT_UNARCHIVE_0_1`].
/// Auth: VaultWrite. openvtc lifecycle extension (no upstream 0.2).
pub const TASK_VAULT_ARCHIVE_0_1: &str = "https://trusttasks.org/spec/vault/archive/0.1";

/// `spec/vault/unarchive/0.1` — return an `Archived` entry to `Active`.
/// Auth: VaultWrite. openvtc lifecycle extension.
pub const TASK_VAULT_UNARCHIVE_0_1: &str = "https://trusttasks.org/spec/vault/unarchive/0.1";

/// `spec/vault/restore/0.1` — undelete a soft-deleted (`Deleted`) entry back
/// to `Active`, allowed only while still inside the grace window. Auth:
/// VaultWrite. openvtc lifecycle extension.
pub const TASK_VAULT_RESTORE_0_1: &str = "https://trusttasks.org/spec/vault/restore/0.1";

/// `spec/vault/purge/0.1` — irreversibly hard-delete an entry (typically an
/// already-`Deleted` tombstone, but valid on any entry), skipping the grace
/// window. The secret bytes are zeroised on removal; no recovery. Auth:
/// VaultWrite. openvtc lifecycle extension.
pub const TASK_VAULT_PURGE_0_1: &str = "https://trusttasks.org/spec/vault/purge/0.1";

/// `spec/vault/release/0.2` — release the cleartext secret material of an
/// entry inside a pluggable cipher envelope sealed to the requesting
/// consumer. Auth: FillRelease.
pub const TASK_VAULT_RELEASE_0_2: &str = "https://trusttasks.org/spec/vault/release/0.2";

/// `spec/vault/proxy-login/0.2` — the VTA performs an authentication at
/// the third-party site on the holder's behalf using the entry's secret
/// material and returns a SessionBlob (cookies + headers + optional
/// localStorage) wrapped in a pluggable cipher envelope sealed to the
/// requesting consumer. The long-term credential never leaves the VTA.
/// Auth: ProxyLogin.
pub const TASK_VAULT_PROXY_LOGIN_0_2: &str = "https://trusttasks.org/spec/vault/proxy-login/0.2";

/// `spec/vault/sign-trust-task/0.2` — the VTA attaches an eddsa-jcs-2022
/// Data Integrity proof to a Trust Task envelope, signing as the
/// principal DID of a `did-self-issued` or `didcomm-peer` vault entry.
/// The long-term signing key never leaves the VTA. Per-envelope signing
/// complement to proxy-login's session-credential minting — used when a
/// consumer needs to issue follow-up tasks during a proxy-login'd
/// session and the RP expects them signed by the session DID.
/// Auth: SignTrustTask capability.
pub const TASK_VAULT_SIGN_TRUST_TASK_0_2: &str =
    "https://trusttasks.org/spec/vault/sign-trust-task/0.2";

/// `spec/vault/sign-trust-task/0.4` — 0.2's signature, with item 7a: an
/// approval signed for `authentication` (`auth/oob/grant/0.5`,
/// `auth/step-up/approve-response/0.8`, `task-consent/decision/0.3`) that does
/// not decline is signed only on the principal's user verification for that
/// envelope, carried in `userVerification` (VTI-KEY-089). The proof purpose is
/// decided by the envelope's type and version (item 9).
/// Auth: SignTrustTask capability.
pub const TASK_VAULT_SIGN_TRUST_TASK_0_4: &str =
    "https://trusttasks.org/spec/vault/sign-trust-task/0.4";

// ─── Credential-vault slice (spec/vault/credentials/*) ───────────────────
//
// The VTA's *credential* vault — the W3C / SD-JWT-VC credentials a holder
// holds (invitations, memberships, roles, …), distinct from the
// password-manager vault above (same keyspace, disjoint `cred:` namespace).
// Receive verifies + stores; query is a DCQL-shaped filtered search
// (no-enumeration); get fetches one credential's body for presentation.

/// `spec/vault/credentials/receive/0.1` — verify + store a received credential
/// (requires `VaultWrite`).
pub const TASK_VAULT_CREDENTIALS_RECEIVE_0_1: &str =
    "https://trusttasks.org/spec/vault/credentials/receive/0.1";

/// `spec/vault/credentials/query/0.1` — filtered (DCQL-shaped) search returning
/// body-free descriptors (requires `VaultRead`).
pub const TASK_VAULT_CREDENTIALS_QUERY_0_1: &str =
    "https://trusttasks.org/spec/vault/credentials/query/0.1";

/// `spec/vault/credentials/get/0.2` — fetch one stored credential's full body
/// by id, for presentation (requires `VaultRead`): `credential` (a JSON object)
/// or `credentialBase64` (an SD-JWT, an mdoc), with its `format`.
pub const TASK_VAULT_CREDENTIALS_GET_0_2: &str =
    "https://trusttasks.org/spec/vault/credentials/get/0.2";

/// `spec/vault/credentials/present/0.1` — present one stored credential to a
/// verifier the caller names, bound to its nonce, disclosing only the named
/// claims (requires `CredentialPresent`).
pub const TASK_VAULT_CREDENTIALS_PRESENT_0_1: &str =
    "https://trusttasks.org/spec/vault/credentials/present/0.1";

// Credential archival lifecycle (openvtc extension). Mirrors the
// password-vault lifecycle above but gated on `CredentialWrite` (not
// `VaultWrite`) — removing a holder's credentials is a higher-trust action
// than receiving them. The archival `lifecycle` state is orthogonal to a
// credential's `CredentialStatus` (validity, status-list driven); query/get
// exclude non-Active credentials by default.

/// `spec/vault/credentials/archive/0.1` — soft-disable a credential (hidden
/// from default query, refused for presentation, restorable). Auth:
/// CredentialWrite.
pub const TASK_VAULT_CREDENTIALS_ARCHIVE_0_1: &str =
    "https://trusttasks.org/spec/vault/credentials/archive/0.1";

/// `spec/vault/credentials/unarchive/0.1` — return an archived credential to
/// `Active`. Auth: CredentialWrite.
pub const TASK_VAULT_CREDENTIALS_UNARCHIVE_0_1: &str =
    "https://trusttasks.org/spec/vault/credentials/unarchive/0.1";

/// `spec/vault/credentials/delete/0.1` — soft-delete (tombstone) a credential
/// with a grace window; recoverable via restore until the sweeper purges it.
/// `force: true` hard-deletes immediately (tears down the `idx:` secondary
/// index too). Auth: CredentialWrite.
pub const TASK_VAULT_CREDENTIALS_DELETE_0_1: &str =
    "https://trusttasks.org/spec/vault/credentials/delete/0.1";

/// `spec/vault/credentials/restore/0.1` — undelete a soft-deleted credential
/// while still inside the grace window. Auth: CredentialWrite.
pub const TASK_VAULT_CREDENTIALS_RESTORE_0_1: &str =
    "https://trusttasks.org/spec/vault/credentials/restore/0.1";

/// `spec/vault/credentials/purge/0.1` — irreversibly hard-delete a credential
/// (and its index rows), skipping the grace window. Auth: CredentialWrite.
pub const TASK_VAULT_CREDENTIALS_PURGE_0_1: &str =
    "https://trusttasks.org/spec/vault/credentials/purge/0.1";

// Issued-credential lifecycle (canonical `spec/vta/credentials/*` from the
// merged `dtgwg-trust-tasks-tf` registry). Distinct from the credential-vault
// slice above (which stores credentials the holder *holds*): these MINT a new
// VTA-signed W3C VC to a holder DID and revoke it by id. Both are
// dispatcher-routed and gated by operator step-up (AAL2) + an admin capability
// check. See `vta-service::trust_tasks::credentials`.

/// `spec/vta/credentials/issue/0.2` — issue a scoped, time-boxed Verifiable
/// Credential to a holder DID. Auth: Admin + operator step-up (AAL2).
pub const TASK_VTA_CREDENTIALS_ISSUE_0_2: &str =
    "https://trusttasks.org/spec/vta/credentials/issue/0.2";

/// `spec/vta/credentials/revoke/0.1` — revoke a previously-issued credential by
/// id. Auth: Admin + operator step-up (AAL2).
pub const TASK_VTA_CREDENTIALS_REVOKE_0_1: &str =
    "https://trusttasks.org/spec/vta/credentials/revoke/0.1";

/// `vta/credentials/list/0.2` — enumerate what this agent has issued, as
/// metadata.
///
/// Bodies are not returned: `vault/list/0.1` states the rule this follows —
/// *list exists to enumerate; release exists to use*. An issuer that needs a
/// body minted it and got it back from `issue`.
///
/// Exists because `revoke` is keyed on a `credentialId` that `issue` returns
/// exactly once. Before this, a caller that did not record it at that moment
/// could not recover it from the agent at all.
pub const TASK_VTA_CREDENTIALS_LIST_0_2: &str =
    "https://trusttasks.org/spec/vta/credentials/list/0.2";

// ─── Agent-memory slice (spec/vta/memory/*) ──────────────────────────────
//
// A per-context key/value store for AI-agent memory. Dispatcher-routed like
// the issued-credential slice above, but gated on **context access** (the
// caller must be permitted to act in `payload.contextId`, the same
// `require_context` ACL check the context-scoped key tasks use) rather than
// operator step-up. The context gate enforces per-domain memory isolation: a
// context-A agent cannot touch context-B memory. See
// `vta-service::trust_tasks::memory`.

/// `spec/vta/memory/put/0.1` — upsert a value under a `(contextId, key)` pair.
/// Auth: context access (`require_context(contextId)`). Payload:
/// [`crate::protocols::memory::MemoryPutBody`].
pub const TASK_VTA_MEMORY_PUT_0_1: &str = "https://trusttasks.org/spec/vta/memory/put/0.1";

/// `spec/vta/memory/list/0.1` — list every entry in a context. Auth: context
/// access. Payload: [`crate::protocols::memory::MemoryListBody`].
pub const TASK_VTA_MEMORY_LIST_0_1: &str = "https://trusttasks.org/spec/vta/memory/list/0.1";

/// `spec/vta/memory/put/0.2` — store a memory item, optionally conditional on
/// the version last read (`expectedVersion`, 0 = create only); a failed
/// precondition is `versionConflict` carrying the current version and value
/// (#2115). Auth: `memoryWrite` + context access.
#[allow(deprecated)] // superseded by 0.3, and still served and sent
pub const TASK_VTA_MEMORY_PUT_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::memory::put::v0_2::Payload,
    "https://trusttasks.org/spec/vta/memory/put/0.2"
);

/// `spec/vta/memory/delete/0.2` — forget a memory item, leaving a tombstone the
/// change feed carries; optionally conditional on its version. Auth:
/// `memoryWrite` + context access.
#[allow(deprecated)] // superseded by 0.3, and still served and sent
pub const TASK_VTA_MEMORY_DELETE_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::memory::delete::v0_2::Payload,
    "https://trusttasks.org/spec/vta/memory/delete/0.2"
);

/// `spec/vta/memory/list/0.2` — a page of a context's memory: a snapshot
/// (prefix, cursor) or the change feed from `sinceVersion`, tombstones
/// included. Auth: `memoryRead` + context access.
#[allow(deprecated)] // superseded by 0.3, and still served and sent
pub const TASK_VTA_MEMORY_LIST_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::memory::list::v0_2::Payload,
    "https://trusttasks.org/spec/vta/memory/list/0.2"
);

/// `spec/vta/memory/get/0.1` — up to 256 named memory items, each answered in
/// `items`, `missing` or `deferred`. Auth: `memoryRead` + context access.
#[allow(deprecated)] // superseded by 0.2, and still served and sent
pub const TASK_VTA_MEMORY_GET_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::memory::get::v0_1::Payload,
    "https://trusttasks.org/spec/vta/memory/get/0.1"
);

/// `spec/vta/memory/put/0.3` — 0.2's put, with the `purpose` the caller will
/// use a conflict's disclosed value for (VTI-ACL-100 – 110); a purpose its
/// entry does not grant is `purposeNotGranted`.
pub const TASK_VTA_MEMORY_PUT_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::memory::put::v0_3::Payload,
    "https://trusttasks.org/spec/vta/memory/put/0.3"
);

/// `spec/vta/memory/delete/0.3` — 0.2's delete, with a `purpose` as
/// [`TASK_VTA_MEMORY_PUT_0_3`].
pub const TASK_VTA_MEMORY_DELETE_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::memory::delete::v0_3::Payload,
    "https://trusttasks.org/spec/vta/memory/delete/0.3"
);

/// `spec/vta/memory/list/0.3` — 0.2's list, with the `purpose` the caller will
/// use the values for; a listing with values is refused for a purpose the
/// caller's entry does not grant.
#[allow(deprecated)] // superseded by 0.4, and still served and sent
pub const TASK_VTA_MEMORY_LIST_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::memory::list::v0_3::Payload,
    "https://trusttasks.org/spec/vta/memory/list/0.3"
);

/// `spec/vta/memory/get/0.2` — 0.1's get, with the `purpose` the caller will
/// use the items for; every recall is purpose-bound.
#[allow(deprecated)] // superseded by 0.3, and still served and sent
pub const TASK_VTA_MEMORY_GET_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::memory::get::v0_2::Payload,
    "https://trusttasks.org/spec/vta/memory/get/0.2"
);

/// `spec/vta/memory/list/0.4` — 0.3's list, each item naming its `writer`:
/// the DID the VTA authenticated as the caller of the write that produced it,
/// or null where it holds no record.
pub const TASK_VTA_MEMORY_LIST_0_4: &str = spec_uri!(
    vta,
    vti_specs::vta::memory::list::v0_4::Payload,
    "https://trusttasks.org/spec/vta/memory/list/0.4"
);

/// `spec/vta/memory/get/0.3` — 0.2's get, each item naming its `writer`, as
/// [`TASK_VTA_MEMORY_LIST_0_4`].
pub const TASK_VTA_MEMORY_GET_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::memory::get::v0_3::Payload,
    "https://trusttasks.org/spec/vta/memory/get/0.3"
);

/// `spec/rooms/keys/present/0.2` — an agent asks the VTA holding its
/// principal's room credentials to mint a presentation for **one** room
/// operation. The credentials never cross to the agent; only the presentation
/// does, it is scoped to the action it was asked for, and it is granted to the
/// caller — so it is worthless to anybody who captures it.
/// Auth: `roomPresent` capability, plus context access for the principal's key.
pub const TASK_ROOMS_KEYS_PRESENT_0_2: &str = "https://trusttasks.org/spec/rooms/keys/present/0.2";

/// `spec/rooms/keys/present/0.3` — [`TASK_ROOMS_KEYS_PRESENT_0_2`], plus two optional
/// members: `validUntil`, an earlier end for the minted leaf (the VTA takes the earliest of
/// it, the caller's entry's end time for the room, the entry's leaf-lifetime cap and four
/// hours; a value at or before now is `malformedRequest`), and `grantId`, an opaque
/// identifier recorded in the VTA's audit row and nothing else. Neither affects
/// authorization. Auth: `roomPresent` capability, plus context access for the principal's
/// key.
pub const TASK_ROOMS_KEYS_PRESENT_0_3: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::present::v0_3::Payload,
    "https://trusttasks.org/spec/rooms/keys/present/0.3"
);

/// `spec/rooms/keys/open/0.2` — an agent sends a sealed record and gets its
/// plaintext; the key never crosses. `unknownEpoch` declares its `details`:
/// `reason` is `notDelivered` (catch up and retry), `beyondChain` (the retained
/// chain does not reach the epoch) or `removed` (never retry).
/// Auth: `roomOpen` capability.
#[allow(deprecated)] // superseded by 0.3, and still served
pub const TASK_ROOMS_KEYS_OPEN_0_2: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::open::v0_2::Payload,
    "https://trusttasks.org/spec/rooms/keys/open/0.2"
);

/// `spec/rooms/keys/open/0.3` — 0.2's, with the `purpose` the caller will use what
/// it opens for (VTI-ACL-100 – 110); a purpose its entry does not grant is
/// `purposeNotGranted`.
pub const TASK_ROOMS_KEYS_OPEN_0_3: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::open::v0_3::Payload,
    "https://trusttasks.org/spec/rooms/keys/open/0.3"
);

/// `spec/rooms/keys/key-package/0.2` — mint an MLS KeyPackage so a room's owner has
/// something to add; the KeyPackage already held for the same room, member and
/// invitation is returned (`alreadyMinted: true`) while it is outstanding, so any
/// surface can finish an acceptance another began. Auth: a valid invitation for that
/// room, required.
pub const TASK_ROOMS_KEYS_KEY_PACKAGE_0_2: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::key_package::v0_2::Payload,
    "https://trusttasks.org/spec/rooms/keys/key-package/0.2"
);

/// `spec/rooms/keys/welcome/0.1` — a room's owner delivers an MLS Welcome and
/// this VTA joins the group. Auth: the invitation, consumed.
pub const TASK_ROOMS_KEYS_WELCOME_0_1: &str = "https://trusttasks.org/spec/rooms/keys/welcome/0.1";

/// `spec/rooms/keys/commit/0.1` — a room's owner delivers an MLS Commit and
/// this VTA advances one epoch. Auth: the group itself.
pub const TASK_ROOMS_KEYS_COMMIT_0_1: &str = "https://trusttasks.org/spec/rooms/keys/commit/0.1";

/// `spec/rooms/keys/chain/0.2` — the principal hands this VTA the room's epoch key
/// chain, so it can open records sealed before they joined, and the room's epoch floor
/// relayed with the rungs (or alone): this VTA discards what it holds below it and never
/// stores it again (trust-tasks-tf #869). Auth: `roomOpen` capability.
pub const TASK_ROOMS_KEYS_CHAIN_0_2: &str = "https://trusttasks.org/spec/rooms/keys/chain/0.2";

/// `spec/rooms/keys/backfill/0.2` — fetch the room's epoch key chain from its host
/// (`rooms/epoch/chain/0.2`) and keep it, so history written before the principal joined
/// becomes readable; the floor it carries is applied before answering and reported
/// (trust-tasks-tf #869). A surface that reaches only its own agent cannot make the
/// middle hop itself, which is why this exists.
pub const TASK_ROOMS_KEYS_BACKFILL_0_2: &str =
    "https://trusttasks.org/spec/rooms/keys/backfill/0.2";

/// `spec/rooms/keys/chain/0.3` — `rooms/keys/chain/0.2`, with the floor's authority: the
/// room admin's signed `rooms/epoch/prune` request relayed exactly as the host served it.
/// This VTA raises its floor only on an authority that verifies (`EpochFloorAuthority`,
/// trust-tasks-tf #1477); a bare `epochFloor`, at any version, raises nothing. Auth:
/// `roomOpen` capability, from the principal's own client.
pub const TASK_ROOMS_KEYS_CHAIN_0_3: &str = "https://trusttasks.org/spec/rooms/keys/chain/0.3";

/// `spec/rooms/keys/backfill/0.3` — `rooms/keys/backfill/0.2`, fetched with
/// `rooms/epoch/chain/0.3` so the floor the host serves comes with the room's authority
/// for it, which this VTA verifies before raising its floor (trust-tasks-tf #1477).
pub const TASK_ROOMS_KEYS_BACKFILL_0_3: &str =
    "https://trusttasks.org/spec/rooms/keys/backfill/0.3";

/// `spec/rooms/owner/anchor/0.1` — write the room's current state into the
/// room's own witnessed log.
///
/// The one statement in this family a host does not make, cannot forge, and
/// cannot show two members two versions of. Auth: `credentialWrite` capability,
/// because it publishes in the room's name.
pub const TASK_ROOMS_OWNER_ANCHOR_0_1: &str = "https://trusttasks.org/spec/rooms/owner/anchor/0.1";

/// `spec/rooms/keys/read/0.1` — read one record from a room's host, check what
/// the host asserted about it, and open it.
///
/// Four acts by the only party that can do the fourth: the epoch key never
/// leaves the key holder, so a surface that fetched the record itself would
/// still come back here to open it, holding a half-verified record in between.
/// Auth: `roomOpen` capability.
pub const TASK_ROOMS_KEYS_READ_0_1: &str = "https://trusttasks.org/spec/rooms/keys/read/0.1";

/// `spec/rooms/keys/read/0.2` — [`TASK_ROOMS_KEYS_READ_0_1`], passing through the
/// `createdAt`, `createdBy` and `bodyStoredAt` the host's `rooms/records/get/0.3` serves,
/// and reading up to 32 records in one request (`keys`), each answered on its own in
/// `results` — a record or that key's own error, `notAttempted` for a key not come to
/// within the response's size or time budget. Repairs are made once per request. Auth:
/// `roomOpen` capability. The version this SDK sends.
#[allow(deprecated)] // superseded by 0.3, and still served
pub const TASK_ROOMS_KEYS_READ_0_2: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::read::v0_2::Payload,
    "https://trusttasks.org/spec/rooms/keys/read/0.2"
);

/// `spec/rooms/keys/read/0.3` — 0.2's, with the `purpose` the caller will use what
/// it opens for (VTI-ACL-100 – 110); a purpose its entry does not grant is
/// `purposeNotGranted`.
#[allow(deprecated)] // superseded by the DID-length version (trust-tasks-tf #1552), and still served
pub const TASK_ROOMS_KEYS_READ_0_3: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::read::v0_3::Payload,
    "https://trusttasks.org/spec/rooms/keys/read/0.3"
);

/// `spec/rooms/keys/read/0.4` — [`TASK_ROOMS_KEYS_READ_0_3`], its `createdBy` admitting a 4,096-character DID
/// (`rooms/_shared/0.4`), so a record written by a member identified by an ML-DSA-65 or
/// ML-DSA-87 `did:key` is answered (trust-tasks-tf #1552).
pub const TASK_ROOMS_KEYS_READ_0_4: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::read::v0_4::Payload,
    "https://trusttasks.org/spec/rooms/keys/read/0.4"
);

/// `spec/rooms/keys/browse/0.3` — list a room's records at its host, and check the
/// listing against what the host committed to, with the room's `lastPrune` passed through
/// from the host's `rooms/records/list/0.5`, its instant named `prunedAt`
/// (`rooms/_shared/0.2`), so a caller keeping its own copy of the room knows to rebuild it.
///
/// Never returns bodies; that is a property of the task rather than of the tier,
/// and is why browsing and reading are two. Auth: `roomOpen` capability.
#[allow(deprecated)] // superseded by 0.4, and still served
pub const TASK_ROOMS_KEYS_BROWSE_0_3: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::browse::v0_3::Payload,
    "https://trusttasks.org/spec/rooms/keys/browse/0.3"
);

/// `spec/rooms/keys/browse/0.4` — [`TASK_ROOMS_KEYS_BROWSE_0_3`], its rows the
/// `RecordMetadataV3` the host's `rooms/records/list/0.6` serves, passed through exactly as
/// served: `createdAt` and `bodyStoredAt`, `createdBy` (`open` and `attributed`), `kind`
/// (`open`) and `blobs`. Auth: `roomOpen` capability.
#[allow(deprecated)] // superseded by 0.5, and still served
pub const TASK_ROOMS_KEYS_BROWSE_0_4: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::browse::v0_4::Payload,
    "https://trusttasks.org/spec/rooms/keys/browse/0.4"
);

/// `spec/rooms/keys/browse/0.5` — [`TASK_ROOMS_KEYS_BROWSE_0_4`], and `order` passed
/// through to the host's `rooms/records/list/0.7` (`newestFirst` opens a conversation at
/// its head), `maxPages` to stop after so many host pages, and `cursor` / `nextCursor` to
/// come back for the next (trust-tasks-tf #1088). Auth: `roomOpen` capability. Sent to a
/// VTA that predates 0.6.
#[allow(deprecated)] // superseded by 0.6, and still served
pub const TASK_ROOMS_KEYS_BROWSE_0_5: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::browse::v0_5::Payload,
    "https://trusttasks.org/spec/rooms/keys/browse/0.5"
);

/// `spec/rooms/keys/browse/0.6` — [`TASK_ROOMS_KEYS_BROWSE_0_5`], and `beforeVersion`
/// passed through to the host's `rooms/records/list/0.8`: an exclusive upper bound on
/// `version`, so a surface loads older records from the lowest version it holds without
/// keeping the host's cursor (trust-tasks-tf #1289). A host that cannot apply it is
/// `hostRefused`. Auth: `roomOpen` capability. Sent to a VTA that predates 0.7.
#[allow(deprecated)] // superseded by the DID-length version (trust-tasks-tf #1552), and still served
pub const TASK_ROOMS_KEYS_BROWSE_0_6: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::browse::v0_6::Payload,
    "https://trusttasks.org/spec/rooms/keys/browse/0.6"
);

/// `spec/rooms/keys/browse/0.7` — [`TASK_ROOMS_KEYS_BROWSE_0_6`], its member and `createdBy` admitting a
/// 4,096-character DID (`rooms/_shared/0.4`, trust-tasks-tf #1552). Auth: `roomOpen`
/// capability. The version this SDK sends.
pub const TASK_ROOMS_KEYS_BROWSE_0_7: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::browse::v0_7::Payload,
    "https://trusttasks.org/spec/rooms/keys/browse/0.7"
);

/// `spec/rooms/keys/seal/0.2` — seal one record body with the room's current epoch key;
/// it does not write. With `signAsPrincipal` the VTA signs the
/// record body as its `author` (a member the caller acts as) before sealing it, so the
/// record is attributed to the member rather than to the client that wrote it. Auth:
/// `roomOpen` capability; `signAsPrincipal` is refused to a delegate.
#[allow(deprecated)] // superseded by 0.3, and still served and sent
pub const TASK_ROOMS_KEYS_SEAL_0_2: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::seal::v0_2::Payload,
    "https://trusttasks.org/spec/rooms/keys/seal/0.2"
);

/// `spec/rooms/keys/seal/0.3` — [`TASK_ROOMS_KEYS_SEAL_0_2`], accepting under
/// `signAsPrincipal` a body carrying `kind`, `inReplyTo`, `writtenAt` or `editedAt`, or a
/// file with `width`, `height` or `preview`, which 0.2 refuses `bodyInvalid`. The key holder
/// does not check them against the room's `recordMembers`: that is the writer's rule. A VTA
/// serves both; this SDK still sends 0.2.
pub const TASK_ROOMS_KEYS_SEAL_0_3: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::seal::v0_3::Payload,
    "https://trusttasks.org/spec/rooms/keys/seal/0.3"
);

/// `spec/rooms/keys/act/0.8` — the member's own client hands the VTA an unsigned
/// host-bound room request, or a request to a community about the rooms it offers the
/// member; the VTA completes it **as the member** (the member's own authority narrowed to
/// the one action the type needs and granted to the member, issuer = member, the member's
/// `authentication` proof) and returns it to send unchanged. Its table has
/// `vtc/rooms/offers/list/0.4`, `rooms/records/put/0.3`, `rooms/records/list/0.5`,
/// `rooms/info/0.3`, `rooms/epoch/chain/0.2`, and `rooms/records/prune/0.2` and
/// `rooms/records/retention/set/0.1` as `admin`. Auth: `roomPresent` capability; refused to
/// a delegate, which uses `present`.
#[allow(deprecated)] // superseded by 0.9, and still served: pnm-browser-plugin sends 0.8
pub const TASK_ROOMS_KEYS_ACT_0_8: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::act::v0_8::Payload,
    "https://trusttasks.org/spec/rooms/keys/act/0.8"
);

/// `spec/rooms/keys/act/0.9` — [`TASK_ROOMS_KEYS_ACT_0_8`], with `rooms/records/put/0.4`
/// in its table, so a member writes an open room's file record. Superseded by 0.10, and
/// still served for a client not yet moved.
#[allow(deprecated)] // superseded by 0.10, and still served: a client not yet moved sends 0.9
pub const TASK_ROOMS_KEYS_ACT_0_9: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::act::v0_9::Payload,
    "https://trusttasks.org/spec/rooms/keys/act/0.9"
);

/// `spec/rooms/keys/act/0.10` — [`TASK_ROOMS_KEYS_ACT_0_9`], with
/// `vtc/rooms/memberships/list/0.2` among its community types, so a member reads where each
/// of the community's rooms stands (archived, scheduled for removal, removed) and which of
/// their admissions are `suspended`. The version this SDK sends; a VTA still serves 0.9,
/// and 0.8, which `pnm-browser-plugin` sends.
#[allow(deprecated)] // superseded by 0.11, and still served and sent
pub const TASK_ROOMS_KEYS_ACT_0_10: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::act::v0_10::Payload,
    "https://trusttasks.org/spec/rooms/keys/act/0.10"
);

/// `spec/rooms/keys/act/0.11` — [`TASK_ROOMS_KEYS_ACT_0_10`], with
/// `rooms/records/put/0.5` (`write`), `rooms/records/list/0.6` and `rooms/records/get/0.3`
/// (`read`) in its table, so a member writes a message, a reply or a reaction to an open
/// room. A VTA serves it beside 0.10, which this SDK still sends.
#[allow(deprecated)] // superseded by 0.12, and still served and sent
pub const TASK_ROOMS_KEYS_ACT_0_11: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::act::v0_11::Payload,
    "https://trusttasks.org/spec/rooms/keys/act/0.11"
);

/// `spec/rooms/keys/act/0.12` — [`TASK_ROOMS_KEYS_ACT_0_11`], with `rooms/watch/0.1`
/// (`read`) in its table, for a client that receives Trust Task documents at an address of
/// its own; that address may not be the client's own identifier, the VTA's or the
/// member's (Producer item 6). A client with no such address asks its VTA to watch for it
/// with [`TASK_ROOMS_KEYS_WATCH_0_1`].
#[allow(deprecated)] // superseded by the DID-length version (trust-tasks-tf #1552), and still served
pub const TASK_ROOMS_KEYS_ACT_0_12: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::act::v0_12::Payload,
    "https://trusttasks.org/spec/rooms/keys/act/0.12"
);

/// `spec/rooms/keys/act/0.13` — [`TASK_ROOMS_KEYS_ACT_0_12`], the document's `issuer` and `recipient` and the
/// response's `principal` admitting a 4,096-character DID, so a member identified by an
/// ML-DSA-65 or ML-DSA-87 `did:key` acts (trust-tasks-tf #1552). The table is 0.12's.
pub const TASK_ROOMS_KEYS_ACT_0_13: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::act::v0_13::Payload,
    "https://trusttasks.org/spec/rooms/keys/act/0.13"
);

/// `spec/rooms/keys/watch/0.1` — a member's own client asks its VTA to watch up to 64 rooms
/// at one host for it: the VTA arms `rooms/watch/0.1` at the host for each room as the
/// member, at an address of its own used for that one watch, and passes each signal on to
/// the client with [`TASK_ROOMS_KEYS_CHANGED_0_1`]. One outcome per room.
#[allow(deprecated)] // superseded by 0.2, and still served and sent for one-shot watches
pub const TASK_ROOMS_KEYS_WATCH_0_1: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::watch::v0_1::Payload,
    "https://trusttasks.org/spec/rooms/keys/watch/0.1"
);

/// `spec/rooms/keys/watch/0.2` — [`TASK_ROOMS_KEYS_WATCH_0_1`], and `live: true`: the VTA
/// arms `rooms/watch/0.2` live at the host and passes on **every** signal, not just the
/// first, while the client renews it (about once a minute; the host leases at most 120 s).
/// Only on a room whose signal delay is `none`; the host's refusal is reported as
/// `hostRefused` with `hostCode` `rooms/watch:liveNotPermitted` (trust-tasks-tf #1087).
#[allow(deprecated)] // superseded by the DID-length version (trust-tasks-tf #1552), and still served
pub const TASK_ROOMS_KEYS_WATCH_0_2: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::watch::v0_2::Payload,
    "https://trusttasks.org/spec/rooms/keys/watch/0.2"
);

/// `spec/rooms/keys/watch/0.3` — [`TASK_ROOMS_KEYS_WATCH_0_2`], its `member` and `host` admitting a 4,096-character DID
/// (trust-tasks-tf #1552).
pub const TASK_ROOMS_KEYS_WATCH_0_3: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::watch::v0_3::Payload,
    "https://trusttasks.org/spec/rooms/keys/watch/0.3"
);

/// `spec/rooms/keys/changed/0.1` — the VTA passes a room host's signal on to the client that
/// armed the watch with [`TASK_ROOMS_KEYS_WATCH_0_1`]: the room, the member, the host and the
/// room's latest version, nothing else, and no response. Sent once per arming, the way
/// `task-consent/granted` is. Not in [`ALL_URIS`]: a VTA sends it and serves nothing under
/// it.
#[allow(deprecated)] // superseded by the DID-length version (trust-tasks-tf #1552), and still served
pub const TASK_ROOMS_KEYS_CHANGED_0_1: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::changed::v0_1::Payload,
    "https://trusttasks.org/spec/rooms/keys/changed/0.1"
);

/// `spec/rooms/keys/changed/0.2` — [`TASK_ROOMS_KEYS_CHANGED_0_1`], its `member` and `host` admitting a 4,096-character
/// DID. Sent in place of 0.1 only where 0.1 cannot carry the member or host (a watch armed
/// at [`TASK_ROOMS_KEYS_WATCH_0_3`] for such a member). Not in [`ALL_URIS`]: sent, never
/// served.
pub const TASK_ROOMS_KEYS_CHANGED_0_2: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::changed::v0_2::Payload,
    "https://trusttasks.org/spec/rooms/keys/changed/0.2"
);

/// `rooms/changed/0.1` — a room's host tells a watch's address that the room moved past
/// the version its member had read to: the room and its latest version, nothing about what
/// changed, and no response. A VTA receives it when its own DID is the address.
pub const TASK_ROOMS_CHANGED_0_1: &str = spec_uri!(
    rooms,
    vti_specs::rooms::changed::v0_1::Payload,
    "https://trusttasks.org/spec/rooms/changed/0.1"
);

/// `spec/rooms/keys/file-key/0.2` — one file's key, for the member's own client to
/// seal or open that file itself, so file bytes never pass through the VTA. A third
/// `unknownEpoch` reason, `removed` (with `removedAtEpoch`), marks a file sealed at or
/// after the member's removal, which no commit will make derivable. Auth: `roomOpen`
/// capability.
#[allow(deprecated)] // superseded by 0.3, and still served
pub const TASK_ROOMS_KEYS_FILE_KEY_0_2: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::file_key::v0_2::Payload,
    "https://trusttasks.org/spec/rooms/keys/file-key/0.2"
);

/// `spec/rooms/keys/file-key/0.3` — 0.2's, with the `purposeOfUse` the caller will use what
/// it opens for (VTI-ACL-100 – 110); a purpose its entry does not grant is
/// `purposeNotGranted`.
pub const TASK_ROOMS_KEYS_FILE_KEY_0_3: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::file_key::v0_3::Payload,
    "https://trusttasks.org/spec/rooms/keys/file-key/0.3"
);

/// `spec/rooms/keys/list/0.2` — which rooms this VTA can open, and how far back each
/// reads: one entry per room **and member** (each names its `member`), for the members
/// the caller may act as; `includePersonal` adds each entry's personal label
/// (`rooms/keys/label/0.1`). Auth: `roomOpen` capability.
#[allow(deprecated)] // superseded by 0.3, still served for older clients.
pub const TASK_ROOMS_KEYS_LIST_0_2: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::list::v0_2::Payload,
    "https://trusttasks.org/spec/rooms/keys/list/0.2"
);

/// `spec/rooms/keys/list/0.3` — [`TASK_ROOMS_KEYS_LIST_0_2`], with `includePersonal` also
/// adding each entry's read marker ([`TASK_ROOMS_KEYS_READ_MARKER_SET_0_1`]) where one is
/// held. Auth: `roomOpen` capability.
#[allow(deprecated)] // superseded by the DID-length version (trust-tasks-tf #1552), and still served
pub const TASK_ROOMS_KEYS_LIST_0_3: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::list::v0_3::Payload,
    "https://trusttasks.org/spec/rooms/keys/list/0.3"
);

/// `spec/rooms/keys/list/0.4` — [`TASK_ROOMS_KEYS_LIST_0_3`], each entry's `member` admitting a 4,096-character DID
/// (trust-tasks-tf #1552). Older versions leave out an entry whose member they cannot
/// carry. Auth: `roomOpen` capability.
pub const TASK_ROOMS_KEYS_LIST_0_4: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::list::v0_4::Payload,
    "https://trusttasks.org/spec/rooms/keys/list/0.4"
);

/// `spec/rooms/keys/read-marker/set/0.1` — tell the VTA where the member has now seen one
/// room's conversation up to, so every one of their devices agrees on what is unread. Only
/// forward (the greater `version`, then the later `createdAt`) unless `rewind`; answers the
/// marker in force and whether it `moved`. Kept beside the group state, sent to nobody but
/// the member's own clients. Auth: `roomOpen` capability, and acting as the named `member`;
/// a delegate is refused.
#[allow(deprecated)] // superseded by the DID-length version (trust-tasks-tf #1552), and still served
pub const TASK_ROOMS_KEYS_READ_MARKER_SET_0_1: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::read_marker::set::v0_1::Payload,
    "https://trusttasks.org/spec/rooms/keys/read-marker/set/0.1"
);

/// `spec/rooms/keys/read-marker/set/0.2` — [`TASK_ROOMS_KEYS_READ_MARKER_SET_0_1`], its `member` admitting a 4,096-character DID
/// (trust-tasks-tf #1552).
pub const TASK_ROOMS_KEYS_READ_MARKER_SET_0_2: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::read_marker::set::v0_2::Payload,
    "https://trusttasks.org/spec/rooms/keys/read-marker/set/0.2"
);

/// `spec/rooms/keys/read-marker/moved/0.1` — the VTA tells the member's other clients
/// watching a room ([`TASK_ROOMS_KEYS_WATCH_0_1`]) that the member's read marker moved: the
/// room, the member and the marker in force, no response. Not in [`ALL_URIS`]: a VTA sends
/// it and serves nothing under it.
#[allow(deprecated)] // superseded by the DID-length version (trust-tasks-tf #1552), and still served
pub const TASK_ROOMS_KEYS_READ_MARKER_MOVED_0_1: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::read_marker::moved::v0_1::Payload,
    "https://trusttasks.org/spec/rooms/keys/read-marker/moved/0.1"
);

/// `spec/rooms/keys/read-marker/moved/0.2` — [`TASK_ROOMS_KEYS_READ_MARKER_MOVED_0_1`], its `member` admitting a 4,096-character DID.
/// Sent in place of 0.1 only where 0.1 cannot carry the member. Not in [`ALL_URIS`].
pub const TASK_ROOMS_KEYS_READ_MARKER_MOVED_0_2: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::read_marker::moved::v0_2::Payload,
    "https://trusttasks.org/spec/rooms/keys/read-marker/moved/0.2"
);

/// `spec/rooms/keys/label/0.1` — set, change or remove the member's own private
/// name, description, notes and tags for one room they hold, kept by this VTA
/// beside the group state and sent nowhere else. Auth: `roomOpen` capability, and
/// acting as the named `member`; a delegate is refused.
#[allow(deprecated)] // superseded by the DID-length version (trust-tasks-tf #1552), and still served
pub const TASK_ROOMS_KEYS_LABEL_0_1: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::label::v0_1::Payload,
    "https://trusttasks.org/spec/rooms/keys/label/0.1"
);

/// `spec/rooms/keys/label/0.2` — [`TASK_ROOMS_KEYS_LABEL_0_1`], its `member` admitting a 4,096-character DID
/// (trust-tasks-tf #1552). Auth: as 0.1.
pub const TASK_ROOMS_KEYS_LABEL_0_2: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::label::v0_2::Payload,
    "https://trusttasks.org/spec/rooms/keys/label/0.2"
);

/// `spec/rooms/keys/profile/read/0.1` — what a room calls itself: the agent finds the
/// room's profile where only a key holder can compute it (`profile_key(E)`, from the epoch's
/// storage key), fetches and opens it as the member, and returns the newest one whose
/// author held `curate` or `admin` — reporting any it ignored. Auth: `roomOpen` capability.
#[allow(deprecated)] // superseded by the DID-length version (trust-tasks-tf #1552), and still served
pub const TASK_ROOMS_KEYS_PROFILE_READ_0_1: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::profile::read::v0_1::Payload,
    "https://trusttasks.org/spec/rooms/keys/profile/read/0.1"
);

/// `spec/rooms/keys/profile/read/0.2` — [`TASK_ROOMS_KEYS_PROFILE_READ_0_1`], its `host` and each statement's `author` admitting
/// a 4,096-character DID (trust-tasks-tf #1552).
pub const TASK_ROOMS_KEYS_PROFILE_READ_0_2: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::profile::read::v0_2::Payload,
    "https://trusttasks.org/spec/rooms/keys/profile/read/0.2"
);

/// `spec/rooms/keys/profile/write/0.1` — name a room for its members: the agent signs the
/// profile as the member, with their authority chain inside it, seals it under the current
/// epoch and stores it at the host as the member; or retracts it (`clear`). Auth:
/// `roomOpen` capability, and never a delegate — it signs as the principal.
#[allow(deprecated)] // superseded by the DID-length version (trust-tasks-tf #1552), and still served
pub const TASK_ROOMS_KEYS_PROFILE_WRITE_0_1: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::profile::write::v0_1::Payload,
    "https://trusttasks.org/spec/rooms/keys/profile/write/0.1"
);

/// `spec/rooms/keys/profile/write/0.2` — [`TASK_ROOMS_KEYS_PROFILE_WRITE_0_1`], its `host` admitting a 4,096-character DID
/// (trust-tasks-tf #1552).
pub const TASK_ROOMS_KEYS_PROFILE_WRITE_0_2: &str = spec_uri!(
    rooms,
    vti_specs::rooms::keys::profile::write::v0_2::Payload,
    "https://trusttasks.org/spec/rooms/keys/profile/write/0.2"
);

/// `spec/rooms/owner/invite/0.1` — mint a Verifiable Invitation Credential in the
/// room's own name. Joining is consent, and this is the artefact.
/// Auth: `credentialWrite` capability, plus whatever the key oracle says about
/// naming the room's signing key.
pub const TASK_ROOMS_OWNER_INVITE_0_1: &str = "https://trusttasks.org/spec/rooms/owner/invite/0.1";

/// `spec/rooms/owner/register/0.2` — ask this agent to register a room with a host
/// (`rooms/create` performed by the agent, for the surfaces that cannot reach a host
/// themselves). A registration the host accepted is answered
/// with success whatever became of the room's revocation list, reported in `revocation`
/// (`inForce`, `pending` or `refused`). Anything but `inForce` is a room its host serves
/// without its withdrawals; the agent goes on delivering a `pending` list on its own.
#[allow(deprecated)] // superseded by 0.3, and still served and sent when 0.3 adds nothing
pub const TASK_ROOMS_OWNER_REGISTER_0_2: &str = spec_uri!(
    rooms,
    vti_specs::rooms::owner::register::v0_2::Payload,
    "https://trusttasks.org/spec/rooms/owner/register/0.2"
);

/// `spec/rooms/owner/register/0.3` — [`TASK_ROOMS_OWNER_REGISTER_0_2`], with the room's
/// `recordRetention` and `signalDelay` passed through to the host's `rooms/create` 0.3, so
/// a room meant as a conversation states `signalDelay: none` from its first message. An
/// agent whose host does not accept `rooms/create` 0.3 refuses `hostRefused` rather than
/// register the room without them (trust-tasks-tf #1084).
pub const TASK_ROOMS_OWNER_REGISTER_0_3: &str = spec_uri!(
    rooms,
    vti_specs::rooms::owner::register::v0_3::Payload,
    "https://trusttasks.org/spec/rooms/owner/register/0.3"
);

/// `spec/rooms/owner/issue-membership/0.1` — mint the membership credential a member
/// presents on every subsequent room operation. The room has no roster; this
/// credential IS the membership.
/// Auth: `credentialWrite` capability, plus whatever the key oracle says about
/// naming the room's signing key.
pub const TASK_ROOMS_OWNER_ISSUE_MEMBERSHIP_0_1: &str =
    "https://trusttasks.org/spec/rooms/owner/issue-membership/0.1";

/// `spec/rooms/owner/issue-authority/0.2` — mint a Verifiable Authority Credential — a
/// chain root at the room's scope, conferring read/write/curate/admin. `validUntil` is
/// REQUIRED: a root is the grant nothing else can withdraw, so expiry is the only way it
/// ends short of revocation.
/// Auth: `credentialWrite` capability, plus whatever the key oracle says about
/// naming the room's signing key.
pub const TASK_ROOMS_OWNER_ISSUE_AUTHORITY_0_2: &str =
    "https://trusttasks.org/spec/rooms/owner/issue-authority/0.2";

/// `spec/rooms/owner/issue-authority/0.3` — 0.2, and the `purposes` the credential grants
/// its subject (VTI-ACL-110), stated in it unchanged; absent, it states none, which grants
/// `any`. Purposes wider than the caller's own entry are refused (VTI-ACL-107).
/// Auth: as 0.2.
pub const TASK_ROOMS_OWNER_ISSUE_AUTHORITY_0_3: &str =
    "https://trusttasks.org/spec/rooms/owner/issue-authority/0.3";

/// `spec/rooms/owner/group/create/0.1` — found a sealed room's MLS group with the owner
/// as its only member, at room epoch 1. Every other member joins by a Welcome; nobody can
/// welcome the owner.
/// Auth: `credentialWrite` capability, plus control of the room's signing key — the gate
/// issuing its credentials uses.
pub const TASK_ROOMS_OWNER_GROUP_CREATE_0_1: &str =
    "https://trusttasks.org/spec/rooms/owner/group/create/0.1";

/// `spec/rooms/owner/group/create/0.2` — [`TASK_ROOMS_OWNER_GROUP_CREATE_0_1`], its DIDs admitting 4,096 characters
/// (trust-tasks-tf #1552).
pub const TASK_ROOMS_OWNER_GROUP_CREATE_0_2: &str = spec_uri!(
    rooms,
    vti_specs::rooms::owner::group::create::v0_2::Payload,
    "https://trusttasks.org/spec/rooms/owner/group/create/0.2"
);

/// `spec/rooms/owner/group/add/0.3` — admit a member's KeyPackage to a room's group:
/// advance the room's epoch at its host first, then this agent's group, and return the
/// Welcome for the caller to deliver with `rooms/keys/welcome`. A request that repeats the
/// admission the agent last applied for the room (same `member`, same `KeyPackageRef`,
/// within 24 hours and before the next advance) is answered with that admission's Welcome
/// (item 8). A pending removal it settles first is
/// settled by `rooms/owner/group/remove/0.4` item 8 and reported as this task's own: refused
/// `earlierRemovalRefused` (`{member, code, listKept}`) when settling discards it, or
/// `hostUnreachable` at `stage: revocation` when its list goes unanswered — none of this
/// request's own work done either way. `hostRefused` means only that the host declined this
/// request's own advance (`{code, reason}`).
/// Auth: `credentialWrite` capability, plus the caller's `admin` authority credential for
/// the room in this agent's vault.
#[allow(deprecated)] // superseded by the DID-length version (trust-tasks-tf #1552), and still served
pub const TASK_ROOMS_OWNER_GROUP_ADD_0_3: &str = spec_uri!(
    rooms,
    vti_specs::rooms::owner::group::add::v0_3::Payload,
    "https://trusttasks.org/spec/rooms/owner/group/add/0.3"
);

/// `spec/rooms/owner/group/add/0.4` — [`TASK_ROOMS_OWNER_GROUP_ADD_0_3`], its `member` and `host` admitting a 4,096-character
/// DID, so a member identified by an ML-DSA-65 or ML-DSA-87 `did:key` is admitted
/// (trust-tasks-tf #1552). An earlier removal is settled as at 0.3.
pub const TASK_ROOMS_OWNER_GROUP_ADD_0_4: &str = spec_uri!(
    rooms,
    vti_specs::rooms::owner::group::add::v0_4::Payload,
    "https://trusttasks.org/spec/rooms/owner/group/add/0.4"
);

/// `spec/rooms/owner/group/remove/0.4` — remove a member from a sealed room, either tier.
/// On an `attributed` room, withdraw first: the agent signs the room's next revocation list
/// (a `subject` entry for the member), delivers it to the host and only then advances the
/// room, so the host refuses the member's credentials at once (`withdrawn: true`). On a
/// `private` room, whose host cannot be told whom to refuse, it removes the member's leaf
/// and advances the room alone, builds no list, and answers `withdrawn: false` — their
/// credentials stay valid at the host until they expire. A pending removal whose list the
/// host refuses when it is delivered again is settled by what the refusal shows; the
/// request at which it settled is refused `earlierRemovalRefused` (`{member, code,
/// listKept}`) and does none of its own work.
/// Auth: `credentialWrite` capability, the caller's `admin` authority credential for the
/// room in this agent's vault, and — on an `attributed` room — control of the room's signing
/// key (`signingKeyId`, refused `noSigningKey` when absent there).
#[allow(deprecated)] // superseded by the DID-length version (trust-tasks-tf #1552), and still served
pub const TASK_ROOMS_OWNER_GROUP_REMOVE_0_4: &str = spec_uri!(
    rooms,
    vti_specs::rooms::owner::group::remove::v0_4::Payload,
    "https://trusttasks.org/spec/rooms/owner/group/remove/0.4"
);

/// `spec/rooms/owner/group/remove/0.5` — [`TASK_ROOMS_OWNER_GROUP_REMOVE_0_4`], its `member` and `host` admitting a
/// 4,096-character DID (trust-tasks-tf #1552). Settles an earlier removal as 0.4 does.
pub const TASK_ROOMS_OWNER_GROUP_REMOVE_0_5: &str = spec_uri!(
    rooms,
    vti_specs::rooms::owner::group::remove::v0_5::Payload,
    "https://trusttasks.org/spec/rooms/owner/group/remove/0.5"
);

/// `spec/rooms/owner/revoke/0.1` — withdraw credentials a room issued: the agent signs the
/// room's next revocation list as the room, keeps it, and delivers it to each host serving
/// the room with `rooms/revocations/put`. With nothing to withdraw, it re-delivers the list
/// it holds. Auth: `credentialWrite`, control of the room's signing key, and the caller's
/// `admin` authority credential for the room in this agent's vault.
#[allow(deprecated)] // superseded by the DID-length version (trust-tasks-tf #1552), and still served
pub const TASK_ROOMS_OWNER_REVOKE_0_1: &str = spec_uri!(
    rooms,
    vti_specs::rooms::owner::revoke::v0_1::Payload,
    "https://trusttasks.org/spec/rooms/owner/revoke/0.1"
);

/// `spec/rooms/owner/revoke/0.2` — [`TASK_ROOMS_OWNER_REVOKE_0_1`], each `subject` and host admitting a 4,096-character DID
/// (trust-tasks-tf #1552).
pub const TASK_ROOMS_OWNER_REVOKE_0_2: &str = spec_uri!(
    rooms,
    vti_specs::rooms::owner::revoke::v0_2::Payload,
    "https://trusttasks.org/spec/rooms/owner/revoke/0.2"
);

/// `spec/rooms/owner/retire/0.1` — retire a data room through its owner (VTI-VTA-021,
/// VTI-KEY-064): the key holder withdraws everything the room issued at every host,
/// deactivates the room's identifier, stops acting for it and destroys its keys.
pub const TASK_ROOMS_OWNER_RETIRE_0_1: &str = spec_uri!(
    rooms,
    vti_specs::rooms::owner::retire::v0_1::Payload,
    "https://trusttasks.org/spec/rooms/owner/retire/0.1"
);

/// `spec/rooms/owner/group/renew/0.2` — renew a sealed room: advance its group with a
/// commit that adds and removes nobody, and the room's epoch at its host with that commit
/// (host first, then this agent's group). The only correct renewal of an `attributed` or
/// `private` room; an `open` room renews with `rooms/epoch/mint` directly. A pending
/// removal it settles first is reported as this task's own, as `rooms/owner/group/add/0.3`
/// reports it (`earlierRemovalRefused`; `hostUnreachable` at a `stage`; `hostRefused` for
/// this request's own advance only).
/// Auth: `credentialWrite` capability, plus the caller's `admin` authority credential for
/// the room in this agent's vault.
#[allow(deprecated)] // superseded by the DID-length version (trust-tasks-tf #1552), and still served
pub const TASK_ROOMS_OWNER_GROUP_RENEW_0_2: &str = spec_uri!(
    rooms,
    vti_specs::rooms::owner::group::renew::v0_2::Payload,
    "https://trusttasks.org/spec/rooms/owner/group/renew/0.2"
);

/// `spec/rooms/owner/group/renew/0.3` — [`TASK_ROOMS_OWNER_GROUP_RENEW_0_2`], its `host` admitting a 4,096-character DID
/// (trust-tasks-tf #1552). Settles an earlier removal as 0.2 does.
pub const TASK_ROOMS_OWNER_GROUP_RENEW_0_3: &str = spec_uri!(
    rooms,
    vti_specs::rooms::owner::group::renew::v0_3::Payload,
    "https://trusttasks.org/spec/rooms/owner/group/renew/0.3"
);

/// `spec/vta/memory/delete/0.1` — remove one entry by key (`not_found` if
/// absent). Auth: context access. Payload:
/// [`crate::protocols::memory::MemoryDeleteBody`].
pub const TASK_VTA_MEMORY_DELETE_0_1: &str = "https://trusttasks.org/spec/vta/memory/delete/0.1";

// ─── Persona slice (spec/persona/*) ──────────────────────────────────────
//
// The holder's own identity: the attribute pool, the profiles that project
// over it, the bindings that assign a profile to a persona DID, and the
// contacts peers disclose. Eleven of these are **holder-only** and unreachable
// from inside a context — see `vta-service`'s `trust_tasks::persona` for the
// classification and the census test that pins it.

/// `spec/persona/attribute/put/1.1`
pub const TASK_PERSONA_ATTRIBUTE_PUT_1_1: &str =
    "https://trusttasks.org/spec/persona/attribute/put/1.1";

/// `spec/persona/attribute/get/1.0`
pub const TASK_PERSONA_ATTRIBUTE_GET_1_0: &str =
    "https://trusttasks.org/spec/persona/attribute/get/1.0";

/// `spec/persona/attribute/list/1.0`
pub const TASK_PERSONA_ATTRIBUTE_LIST_1_0: &str =
    "https://trusttasks.org/spec/persona/attribute/list/1.0";

/// `spec/persona/attribute/delete/1.0`
pub const TASK_PERSONA_ATTRIBUTE_DELETE_1_0: &str =
    "https://trusttasks.org/spec/persona/attribute/delete/1.0";

/// `spec/persona/attribute/purge-version/1.0`
pub const TASK_PERSONA_ATTRIBUTE_PURGE_VERSION_1_0: &str =
    "https://trusttasks.org/spec/persona/attribute/purge-version/1.0";

/// `spec/persona/attribute/promote/1.1`
pub const TASK_PERSONA_ATTRIBUTE_PROMOTE_1_1: &str =
    "https://trusttasks.org/spec/persona/attribute/promote/1.1";

/// `spec/persona/profile/compose/1.1`
pub const TASK_PERSONA_PROFILE_COMPOSE_1_1: &str =
    "https://trusttasks.org/spec/persona/profile/compose/1.1";

/// `spec/persona/profile/compose/1.2` — extends its predecessor: a DID member admits
/// 4,096 characters, so an ML-DSA-65 or -87 `did:key` fits
/// (trust-tasks-tf #1552).
pub const TASK_PERSONA_PROFILE_COMPOSE_1_2: &str =
    "https://trusttasks.org/spec/persona/profile/compose/1.2";

/// `spec/persona/profile/retire/1.0`
pub const TASK_PERSONA_PROFILE_RETIRE_1_0: &str =
    "https://trusttasks.org/spec/persona/profile/retire/1.0";

/// `spec/persona/profile/reinstate/1.0`
pub const TASK_PERSONA_PROFILE_REINSTATE_1_0: &str =
    "https://trusttasks.org/spec/persona/profile/reinstate/1.0";

/// `spec/persona/profile/usage/1.0`
pub const TASK_PERSONA_PROFILE_USAGE_1_0: &str =
    "https://trusttasks.org/spec/persona/profile/usage/1.0";

/// `spec/persona/profile/timeline/1.1` — what has happened to a face; each
/// event names its instant `occurredAt`.
pub const TASK_PERSONA_PROFILE_TIMELINE_1_1: &str =
    "https://trusttasks.org/spec/persona/profile/timeline/1.1";

/// `spec/persona/profile/put/1.1`
pub const TASK_PERSONA_PROFILE_PUT_1_1: &str =
    "https://trusttasks.org/spec/persona/profile/put/1.1";

/// `spec/persona/profile/get/1.0`
pub const TASK_PERSONA_PROFILE_GET_1_0: &str =
    "https://trusttasks.org/spec/persona/profile/get/1.0";

/// `spec/persona/profile/list/1.0`
pub const TASK_PERSONA_PROFILE_LIST_1_0: &str =
    "https://trusttasks.org/spec/persona/profile/list/1.0";

/// `spec/persona/profile/delete/1.0`
pub const TASK_PERSONA_PROFILE_DELETE_1_0: &str =
    "https://trusttasks.org/spec/persona/profile/delete/1.0";

/// `spec/persona/world/put/1.1`
pub const TASK_PERSONA_WORLD_PUT_1_1: &str = "https://trusttasks.org/spec/persona/world/put/1.1";

/// `spec/persona/world/list/1.0`
pub const TASK_PERSONA_WORLD_LIST_1_0: &str = "https://trusttasks.org/spec/persona/world/list/1.0";

/// `spec/persona/world/delete/1.0`
pub const TASK_PERSONA_WORLD_DELETE_1_0: &str =
    "https://trusttasks.org/spec/persona/world/delete/1.0";

/// `spec/persona/binding/set/1.0`
pub const TASK_PERSONA_BINDING_SET_1_0: &str =
    "https://trusttasks.org/spec/persona/binding/set/1.0";

/// `spec/persona/binding/set/1.1` — extends its predecessor: a DID member admits
/// 4,096 characters, so an ML-DSA-65 or -87 `did:key` fits
/// (trust-tasks-tf #1552).
pub const TASK_PERSONA_BINDING_SET_1_1: &str =
    "https://trusttasks.org/spec/persona/binding/set/1.1";

/// `spec/persona/binding/get/1.0`
pub const TASK_PERSONA_BINDING_GET_1_0: &str =
    "https://trusttasks.org/spec/persona/binding/get/1.0";

/// `spec/persona/binding/get/1.1` — extends its predecessor: a DID member admits
/// 4,096 characters, so an ML-DSA-65 or -87 `did:key` fits
/// (trust-tasks-tf #1552).
pub const TASK_PERSONA_BINDING_GET_1_1: &str =
    "https://trusttasks.org/spec/persona/binding/get/1.1";

/// `spec/persona/binding/list/1.0`
pub const TASK_PERSONA_BINDING_LIST_1_0: &str =
    "https://trusttasks.org/spec/persona/binding/list/1.0";

/// `spec/persona/contact/delete/1.0`
pub const TASK_PERSONA_CONTACT_DELETE_1_0: &str =
    "https://trusttasks.org/spec/persona/contact/delete/1.0";

/// `spec/persona/contact/put/1.2`
pub const TASK_PERSONA_CONTACT_PUT_1_2: &str =
    "https://trusttasks.org/spec/persona/contact/put/1.2";

/// `spec/persona/contact/put/1.3` — extends its predecessor: a DID member admits
/// 4,096 characters, so an ML-DSA-65 or -87 `did:key` fits
/// (trust-tasks-tf #1552).
pub const TASK_PERSONA_CONTACT_PUT_1_3: &str =
    "https://trusttasks.org/spec/persona/contact/put/1.3";

/// `spec/persona/contact/get/1.1`
pub const TASK_PERSONA_CONTACT_GET_1_1: &str =
    "https://trusttasks.org/spec/persona/contact/get/1.1";

/// `spec/persona/contact/list/1.1`
pub const TASK_PERSONA_CONTACT_LIST_1_1: &str =
    "https://trusttasks.org/spec/persona/contact/list/1.1";

/// `spec/persona/contact/lists/put/1.1`
pub const TASK_PERSONA_CONTACT_LISTS_PUT_1_1: &str =
    "https://trusttasks.org/spec/persona/contact/lists/put/1.1";

/// `spec/persona/contact/lists/list/1.0`
pub const TASK_PERSONA_CONTACT_LISTS_LIST_1_0: &str =
    "https://trusttasks.org/spec/persona/contact/lists/list/1.0";

/// `spec/persona/contact/lists/show/1.0`
pub const TASK_PERSONA_CONTACT_LISTS_SHOW_1_0: &str =
    "https://trusttasks.org/spec/persona/contact/lists/show/1.0";

/// `spec/persona/contact/lists/delete/1.0`
pub const TASK_PERSONA_CONTACT_LISTS_DELETE_1_0: &str =
    "https://trusttasks.org/spec/persona/contact/lists/delete/1.0";

/// `spec/persona/disclosure/preview/1.0`
pub const TASK_PERSONA_DISCLOSURE_PREVIEW_1_0: &str =
    "https://trusttasks.org/spec/persona/disclosure/preview/1.0";

/// `spec/persona/disclosure/preview/1.1` — extends its predecessor: a DID member admits
/// 4,096 characters, so an ML-DSA-65 or -87 `did:key` fits
/// (trust-tasks-tf #1552).
pub const TASK_PERSONA_DISCLOSURE_PREVIEW_1_1: &str =
    "https://trusttasks.org/spec/persona/disclosure/preview/1.1";

/// `spec/persona/disclosure/present/1.0`
pub const TASK_PERSONA_DISCLOSURE_PRESENT_1_0: &str =
    "https://trusttasks.org/spec/persona/disclosure/present/1.0";

/// `spec/persona/disclosure/history/1.0`
pub const TASK_PERSONA_DISCLOSURE_HISTORY_1_0: &str =
    "https://trusttasks.org/spec/persona/disclosure/history/1.0";

/// `spec/persona/disclosure/history/1.1` — extends its predecessor: a DID member admits
/// 4,096 characters, so an ML-DSA-65 or -87 `did:key` fits
/// (trust-tasks-tf #1552).
pub const TASK_PERSONA_DISCLOSURE_HISTORY_1_1: &str =
    "https://trusttasks.org/spec/persona/disclosure/history/1.1";

/// `spec/persona/correlation/analyze/1.2` — where the holder's identities
/// link. Each finding names its plain-language cause `reason` (1.1's `why`).
pub const TASK_PERSONA_CORRELATION_ANALYZE_1_2: &str =
    "https://trusttasks.org/spec/persona/correlation/analyze/1.2";

/// `spec/persona/claim-types/list/1.0`
pub const TASK_PERSONA_CLAIM_TYPES_LIST_1_0: &str =
    "https://trusttasks.org/spec/persona/claim-types/list/1.0";

/// `spec/persona/renderers/list/1.0`
pub const TASK_PERSONA_RENDERERS_LIST_1_0: &str =
    "https://trusttasks.org/spec/persona/renderers/list/1.0";

/// `spec/persona/local/profile/put/1.1`
pub const TASK_PERSONA_LOCAL_PROFILE_PUT_1_1: &str =
    "https://trusttasks.org/spec/persona/local/profile/put/1.1";

/// `spec/persona/local/profile/get/1.0`
pub const TASK_PERSONA_LOCAL_PROFILE_GET_1_0: &str =
    "https://trusttasks.org/spec/persona/local/profile/get/1.0";

/// `spec/persona/local/profile/list/1.0`
pub const TASK_PERSONA_LOCAL_PROFILE_LIST_1_0: &str =
    "https://trusttasks.org/spec/persona/local/profile/list/1.0";

/// `spec/persona/local/profile/delete/1.0`
pub const TASK_PERSONA_LOCAL_PROFILE_DELETE_1_0: &str =
    "https://trusttasks.org/spec/persona/local/profile/delete/1.0";

/// `spec/persona/local/binding/set/1.0`
pub const TASK_PERSONA_LOCAL_BINDING_SET_1_0: &str =
    "https://trusttasks.org/spec/persona/local/binding/set/1.0";

/// `spec/persona/local/binding/set/1.1` — extends its predecessor: a DID member admits
/// 4,096 characters, so an ML-DSA-65 or -87 `did:key` fits
/// (trust-tasks-tf #1552).
pub const TASK_PERSONA_LOCAL_BINDING_SET_1_1: &str =
    "https://trusttasks.org/spec/persona/local/binding/set/1.1";

// ─── Application-state slice (spec/vta/app-state/*) ──────────────────────
//
// The third store, beside the vault (secrets + credentials) and agent memory:
// versioned, namespaced, per-context JSON an application owns and the VTA does
// not interpret. Records are addressed `(contextId, namespace, key)`; auth is
// context access, the same `require_context` gate the memory slice uses.
//
// Deliberately not built on `vta/memory/*`: `MemoryItem` is `{key, value}` with
// nothing to hang a precondition on, its `list` returns the whole context, and
// — the argument that settles it — "forget everything" has to stay a safe thing
// to ask an agent, which it cannot be if account state lives there.

/// `spec/vta/app-state/get/1.0` — read one record by
/// `(contextId, namespace, key)`. Auth: context access. Payload:
/// [`crate::protocols::app_state::AppStateGetBody`].
pub const TASK_VTA_APP_STATE_GET_1_0: &str = "https://trusttasks.org/spec/vta/app-state/get/1.0";

/// `spec/vta/app-state/put/1.1` — write one record, optionally conditional on
/// `expectedVersion` (`0` = create only). A failed precondition returns the
/// VTA's current version *and value*, so the caller resolves without a re-read.
/// Auth: context access. Payload:
/// [`crate::protocols::app_state::AppStatePutBody`].
pub const TASK_VTA_APP_STATE_PUT_1_1: &str = "https://trusttasks.org/spec/vta/app-state/put/1.1";

/// `spec/vta/app-state/list/1.1` — key-ordered snapshot, or (with
/// `sinceVersion`) a version-ordered change feed that always includes
/// tombstones. Auth: context access. Payload:
/// [`crate::protocols::app_state::AppStateListBody`].
pub const TASK_VTA_APP_STATE_LIST_1_1: &str = "https://trusttasks.org/spec/vta/app-state/list/1.1";

/// `spec/vta/app-state/delete/1.0` — remove one record, leaving a versioned
/// tombstone so an incremental consumer learns of the deletion. Deleting an
/// absent address is a success. Auth: context access. Payload:
/// [`crate::protocols::app_state::AppStateDeleteBody`].
pub const TASK_VTA_APP_STATE_DELETE_1_0: &str =
    "https://trusttasks.org/spec/vta/app-state/delete/1.0";

/// `spec/vta/app-state/get-many/1.0` — read up to 256 records in one round
/// trip; every requested key comes back in exactly one of `records`, `missing`
/// or `deferred`. Auth: context access. Payload:
/// [`crate::protocols::app_state::AppStateGetManyBody`].
pub const TASK_VTA_APP_STATE_GET_MANY_1_0: &str =
    "https://trusttasks.org/spec/vta/app-state/get-many/1.0";

/// `spec/vta/app-state/put-many/1.1` — up to 64 writes in one round trip, each
/// with its own precondition, applied `independent` (default) or `atomic`.
/// Auth: context access. Payload:
/// [`crate::protocols::app_state::AppStatePutManyBody`].
pub const TASK_VTA_APP_STATE_PUT_MANY_1_1: &str =
    "https://trusttasks.org/spec/vta/app-state/put-many/1.1";

// ─── DID-management slice (spec/did-management/*) ────────────────────────
//
// Canonical Trust Tasks for DID + domain + server + registry management
// from `dtgwg-trust-tasks-tf/specs/did-management/`. The VTA used to
// expose its own `vta/webvh/dids/*/1.0` namespace and the did-hosting
// service used its own `did-hosting/did/*` namespace — neither
// consumed the canonical spec. These URIs are the shared vocabulary
// both sides should speak going forward; the old namespaces stay
// dispatchable during the migration window and are deprecated once
// every consumer (plugin, pnm-cli) has cut over.

// ─── DID-management — did/* (11 tasks) ───────────────────────────────────

/// `spec/did-management/did/register/0.1` — claim a path on a hosting
/// server and publish the first DID document atomically. The producer
/// (DID owner via VTA) ships the DID document + initial keys; the
/// consumer (did-hosting service) verifies the path is free, writes the
/// `did.jsonl` log, and registers the DID in its persistent store.
pub const TASK_DID_MANAGEMENT_DID_REGISTER_0_1: &str =
    "https://trusttasks.org/spec/did-management/did/register/0.1";

/// `spec/did-management/did/delete/0.1` — soft-delete a DID. The
/// `did.jsonl` log is preserved (the chain is append-only); the
/// resolved endpoint returns a tombstone. Hard-delete requires
/// `did-management/domain/purge/0.1` once the domain is disabled.
pub const TASK_DID_MANAGEMENT_DID_DELETE_0_1: &str =
    "https://trusttasks.org/spec/did-management/did/delete/0.1";

/// `spec/did-management/did/set-state/0.1` — disable or re-enable a DID
/// (successor to the retired `did/disable` and `did/enable`, and to the
/// retired `did/publish` for a state change). Resolution of a disabled DID
/// returns a `disabled` marker; disabling is reversible, unlike delete.
pub const TASK_DID_MANAGEMENT_DID_SET_STATE_0_1: &str =
    "https://trusttasks.org/spec/did-management/did/set-state/0.1";

/// `spec/did-management/did/list/0.2` — list DIDs owned by the caller
/// at the hosting service, paged by `cursor` + `limit` → `nextCursor`;
/// supports filtering by domain.
pub const TASK_DID_MANAGEMENT_DID_LIST_0_2: &str =
    "https://trusttasks.org/spec/did-management/did/list/0.2";

/// `spec/did-management/did/info/0.1` — fetch metadata for a specific
/// owned DID (current did-document, log digest, status, owner DID,
/// domain). Read-only.
pub const TASK_DID_MANAGEMENT_DID_INFO_0_1: &str =
    "https://trusttasks.org/spec/did-management/did/info/0.1";

/// `spec/did-management/did/check-name/0.1` — test whether a path is
/// available for `did/register/0.1`. Returns `available | taken | reserved`.
/// Idempotent + side-effect-free.
pub const TASK_DID_MANAGEMENT_DID_CHECK_NAME_0_1: &str =
    "https://trusttasks.org/spec/did-management/did/check-name/0.1";

/// `spec/did-management/did/change-owner/0.1` — atomic owner-transfer
/// between two consenting DIDs. Both parties countersign; the hosting
/// service rebinds the DID's owner record on commit.
pub const TASK_DID_MANAGEMENT_DID_CHANGE_OWNER_0_1: &str =
    "https://trusttasks.org/spec/did-management/did/change-owner/0.1";

/// `spec/did-management/did/rollback/0.1` — append a new log entry that
/// reverts the document to a prior state. The chain stays append-only;
/// the new entry just re-asserts an earlier verification-method /
/// service-endpoint set.
pub const TASK_DID_MANAGEMENT_DID_ROLLBACK_0_1: &str =
    "https://trusttasks.org/spec/did-management/did/rollback/0.1";

/// `spec/did-management/did/problem-report/0.1` — async error envelope
/// the hosting service emits when a deferred operation (a published log
/// entry that fails witness verification, a registry sync that
/// regresses, etc.) needs to surface to the owner.
pub const TASK_DID_MANAGEMENT_DID_PROBLEM_REPORT_0_1: &str =
    "https://trusttasks.org/spec/did-management/did/problem-report/0.1";

// ─── DID-management — domain/* (7 tasks) ─────────────────────────────────

/// `spec/did-management/domain/create/0.1` — register a new domain on
/// the hosting service. Multi-tenant ops; the operator chooses the
/// FQDN. The hosting service writes the domain entry and provisions
/// any per-domain key material it needs.
pub const TASK_DID_MANAGEMENT_DOMAIN_CREATE_0_1: &str =
    "https://trusttasks.org/spec/did-management/domain/create/0.1";

/// `spec/did-management/domain/update/0.1` — mutate domain metadata
/// (display name, contact info, registry pointer). Does NOT rename the
/// domain — that would invalidate every DID's identifier under it.
pub const TASK_DID_MANAGEMENT_DOMAIN_UPDATE_0_1: &str =
    "https://trusttasks.org/spec/did-management/domain/update/0.1";

/// `spec/did-management/domain/set-state/0.1` — freeze or unfreeze a domain
/// (successor to the retired `domain/disable`). A frozen domain's DIDs
/// resolve as `disabled` and no new DIDs register under it; freezing is the
/// precondition for `domain/purge/0.1`.
pub const TASK_DID_MANAGEMENT_DOMAIN_SET_STATE_0_1: &str =
    "https://trusttasks.org/spec/did-management/domain/set-state/0.1";

/// `spec/did-management/domain/purge/0.1` — hard-delete a disabled
/// domain + every DID under it. Irreversible. Grace window enforced
/// server-side.
pub const TASK_DID_MANAGEMENT_DOMAIN_PURGE_0_1: &str =
    "https://trusttasks.org/spec/did-management/domain/purge/0.1";

/// `spec/did-management/domain/set-default/0.1` — choose the default
/// domain for DID-create operations that omit a domain parameter.
pub const TASK_DID_MANAGEMENT_DOMAIN_SET_DEFAULT_0_1: &str =
    "https://trusttasks.org/spec/did-management/domain/set-default/0.1";

/// `spec/did-management/domain/assign/0.1` — grant a caller the right
/// to register DIDs under a domain. Per-owner ACL on top of the domain
/// entry.
pub const TASK_DID_MANAGEMENT_DOMAIN_ASSIGN_0_1: &str =
    "https://trusttasks.org/spec/did-management/domain/assign/0.1";

/// `spec/did-management/domain/unassign/0.1` — revoke a previously
/// assigned domain grant.
pub const TASK_DID_MANAGEMENT_DOMAIN_UNASSIGN_0_1: &str =
    "https://trusttasks.org/spec/did-management/domain/unassign/0.1";

// ─── DID-management — server/* (3 tasks) ─────────────────────────────────

/// `spec/did-management/server/register/0.2` — register a new hosting
/// server with a control plane. Control-plane → server bootstrap path
/// for distributed deployments.
pub const TASK_DID_MANAGEMENT_SERVER_REGISTER_0_2: &str =
    "https://trusttasks.org/spec/did-management/server/register/0.2";

/// `spec/did-management/server/health/0.1` — control-plane → server
/// health probe. Returns aliveness + outstanding-sync metrics so the
/// control plane can flag stale instances.
pub const TASK_DID_MANAGEMENT_SERVER_HEALTH_0_1: &str =
    "https://trusttasks.org/spec/did-management/server/health/0.1";

/// `spec/did-management/server/stats-sync/0.1` — periodic stats push
/// from a server to its control plane (DID counts, resolution
/// throughput, error rates). Replaces the ad-hoc HTTP stats sync the
/// standalone server used pre-trust-task.
pub const TASK_DID_MANAGEMENT_SERVER_STATS_SYNC_0_1: &str =
    "https://trusttasks.org/spec/did-management/server/stats-sync/0.1";

// ─── DID-management — registry/* (2 tasks) ───────────────────────────────

/// `spec/did-management/registry/admin-register/0.2` — admin-side
/// registration of a server into the trust registry. Used by operators
/// to seed a deployment.
pub const TASK_DID_MANAGEMENT_REGISTRY_ADMIN_REGISTER_0_2: &str =
    "https://trusttasks.org/spec/did-management/registry/admin-register/0.2";

/// `spec/did-management/registry/deregister/0.1` — remove a server
/// from the registry. The server's DIDs continue to resolve from cache
/// but no new ones are accepted.
pub const TASK_DID_MANAGEMENT_REGISTRY_DEREGISTER_0_1: &str =
    "https://trusttasks.org/spec/did-management/registry/deregister/0.1";

// ─── Config slice (spec/vta/config/*) ────────────────────────────────────

/// `spec/vta/config/get/1.0` — read the current VTA configuration
/// (VTA DID, name, public URL).
/// Payload: [`crate::protocols::vta_management::get_config::GetConfigBody`]
/// (empty). Auth: any authenticated user.
pub const TASK_CONFIG_SHOW_0_1: &str = "https://trusttasks.org/spec/config/show/0.1";

/// `spec/vta/config/update/1.0` — patch VTA DID, name, or public URL.
/// Payload: [`crate::protocols::vta_management::update_config::UpdateConfigBody`].
/// Auth: Super Admin only.
pub const TASK_CONFIG_PATCH_0_1: &str = "https://trusttasks.org/spec/config/patch/0.1";

// ─── Management slice (spec/vta/management/*) ────────────────────────────

/// `spec/vta/management/reload-services/1.0` — tear down and
/// re-initialise REST + DIDComm + storage threads with the current
/// config. Does NOT restart the process. Use after a
/// `config/update/1.0` to pick up the new values.
/// Payload: [`crate::protocols::vta_management::restart::ReloadServicesBody`]
/// (empty). Auth: Super Admin only.
pub const TASK_MANAGEMENT_RELOAD_SERVICES_1_0: &str =
    "https://trusttasks.org/spec/vta/management/reload-services/1.0";

// ─── Metrics slice (spec/vta/metrics/*) ──────────────────────────────────

/// `spec/vta/metrics/show/0.1` — this agent's current metrics snapshot,
/// reusing `did-management`'s shared `MetricsSnapshot` shape. Admin only:
/// operational counters, not a public read. Was `GET /metrics`, a documented
/// `REST_EXCEPTIONS` keep (a Prometheus scrape target) until this spec
/// landed.
pub const TASK_METRICS_SHOW_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::metrics::show::v0_1::Payload,
    "https://trusttasks.org/spec/vta/metrics/show/0.1"
);

// ─── Passkey-VMs slice (spec/vta/passkey-vms/*) ──────────────────────────
//
// Feature-gated: handlers require BOTH `webvh` (DID-doc mutation +
// log entries) AND `didcomm` (mediator push for the updated DID).
// URIs are declared unconditionally here so client SDKs can probe;
// the dispatcher's `KNOWN_FEATURE_GATED_URIS` allowlist tracks them
// for builds where the features are off.
//
// Versioning: `enroll-challenge` is served at 0.2 (its response states the
// VTA's attestation conveyance) and at the 0.1 it supersedes, `enroll-submit`
// at 0.2, `list` and `revoke` at 0.1. The VTA replies under whichever version
// the request used (`success_response` echoes the request type). The pre-spec
// `…/1.0` URIs are gone.

/// `spec/vta/passkey-vms/enroll-challenge/0.1` — request a fresh
/// WebAuthn registration challenge for a DID. Superseded by
/// [`TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_2`], whose response also carries
/// the VTA's attestation conveyance preference; still served, with no
/// `attestation` in its response (the 0.1 response schema has no member for
/// it). Payload:
/// [`crate::protocols::did_management::passkey_vms::EnrollPasskeyChallengeBody`].
/// Auth: Admin role on the DID's context.
#[allow(deprecated)] // superseded by 0.2, and still served for wallets not yet moved
pub const TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::passkey_vms::enroll_challenge::v0_1::Payload,
    "https://trusttasks.org/spec/vta/passkey-vms/enroll-challenge/0.1"
);

/// `spec/vta/passkey-vms/enroll-challenge/0.2` — request a fresh
/// WebAuthn registration challenge for a DID (canonical version). The
/// request is 0.1's; the response adds `attestation`, the conveyance the
/// wallet passes to `navigator.credentials.create` (`extends: "0.1"`).
/// Payload:
/// [`crate::protocols::did_management::passkey_vms::EnrollPasskeyChallengeBody`].
/// Auth: Admin role on the DID's context.
pub const TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::passkey_vms::enroll_challenge::v0_2::Payload,
    "https://trusttasks.org/spec/vta/passkey-vms/enroll-challenge/0.2"
);

/// `spec/vta/passkey-vms/enroll-submit/0.2` — finalise enrolment with
/// the browser-supplied attestation bundle (canonical version).
/// Payload:
/// [`crate::protocols::did_management::passkey_vms::EnrollPasskeySubmitBody`].
pub const TASK_PASSKEY_VMS_ENROLL_SUBMIT_0_2: &str =
    "https://trusttasks.org/spec/vta/passkey-vms/enroll-submit/0.2";

/// `spec/vta/passkey-vms/list/0.1` — list every passkey VM currently
/// published on a DID (canonical version). Payload:
/// [`crate::protocols::did_management::passkey_vms::ListPasskeyVmsBody`].
pub const TASK_PASSKEY_VMS_LIST_0_1: &str = "https://trusttasks.org/spec/vta/passkey-vms/list/0.1";

/// `spec/vta/passkey-vms/revoke/0.1` — remove a passkey VM by fragment
/// (canonical version). Payload:
/// [`crate::protocols::did_management::passkey_vms::RevokePasskeyVmBody`].
pub const TASK_PASSKEY_VMS_REVOKE_0_1: &str =
    "https://trusttasks.org/spec/vta/passkey-vms/revoke/0.1";

// ─── Provision-integration (spec/vta/provision-integration/*) ───────────
//
// Feature-gated: handler requires `webvh` (DID-doc mutation + log
// entries). The trust-task envelope carries the request/response shapes
// the SDK exports under `vta_sdk::provision_integration::http`; there is
// no REST route.

/// `provision/integration/0.3` — submit a VP-framed `BootstrapRequest` plus
/// provisioning options to the VTA; receive a sealed `TemplateBootstrap` bundle
/// back. Payload:
/// [`crate::provision_integration::http::ProvisionIntegrationRequest`].
/// Auth: Admin role on the target context (super-admin to use
/// `create_context: true`).
///
/// **0.2 is gone rather than deprecated.** It required a bare-hex `digest` and
/// forbade `digestMultibase`; 0.3 is the reverse, and both close their response
/// with `additionalProperties: false` — so no single response satisfies the
/// two. Dual-accepting them would have meant a version-aware response shape for
/// one renamed member.
///
/// The bundle digest is the whole change: the bare-hex `digest` (SHA-256 pinned
/// by an `^[0-9a-f]{64}$` pattern) becomes an OPTIONAL `digestMultibase`, a
/// multibase multihash that names its own algorithm. Taken over the armored
/// bytes exactly as carried in `bundle`, not over a canonicalization — the
/// armor is the artifact, and re-armoring the same ciphertext need not
/// reproduce the same bytes.
///
/// 0.3's response schema was unsatisfiable until
/// trustoverip/dtgwg-trust-tasks-tf#324: `required` still named the `digest`
/// the rename had removed, against `additionalProperties: false`. This VTA
/// could not have served it before that landed.
pub const TASK_PROVISION_INTEGRATION_0_3: &str =
    "https://trusttasks.org/spec/provision/integration/0.3";

/// `provision/integration/0.4` — 0.3 plus the holder's `kemKey` inside the
/// `BootstrapRequest` VP, covered by its proof. When it is present the VTA
/// seals the bundle to it under the post-quantum sealed transfer v2 and the
/// holder refuses a v1 bundle, so a relay cannot downgrade the seal. Served
/// beside 0.3, whose response is the same shape.
#[allow(deprecated)] // superseded, still served
pub const TASK_PROVISION_INTEGRATION_0_4: &str = spec_uri!(
    core,
    vti_specs::provision::integration::v0_4::Payload,
    "https://trusttasks.org/spec/provision/integration/0.4"
);

/// `provision/integration/0.5` — 0.4 plus the holder's `mlKem1024Key` inside
/// the `BootstrapRequest` VP, covered by its proof. When it is present the VTA
/// seals the bundle to it under the post-quantum sealed transfer v3
/// (ML-KEM-1024) and the holder refuses a v1 or v2 bundle. A VP carrying both
/// `kemKey` and `mlKem1024Key` is refused. Served beside 0.3 and 0.4, whose
/// response is the same shape.
pub const TASK_PROVISION_INTEGRATION_0_5: &str = spec_uri!(
    core,
    vti_specs::provision::integration::v0_5::Payload,
    "https://trusttasks.org/spec/provision/integration/0.5"
);

// ─── WebVH-DID-lifecycle slice (spec/vta/webvh/*) ────────────────────────
//
// Feature-gated: every handler requires `webvh` (the entire op layer
// for DID-doc creation, update, deletion, and host registration lives
// under `cfg(feature = "webvh")`). URIs are still declared here
// unconditionally so client SDKs can probe; the dispatcher's
// `KNOWN_FEATURE_GATED_URIS` allowlist tracks them for builds where
// `webvh` is off.
//
// The boundary between `spec/vta/webvh/*` (VTA-controlled WebVH ops)
// and `spec/did-hosting/*` (webvh-service hosting ops) is in
// `docs/05-design-notes/trust-task-uri-registry.md` §"Boundary".
//
// Note: `GET /did/{did}/log` (public, unauth) is intentionally NOT
// reified as a trust task — it stays plain REST so any DID resolver
// can fall back to the minting VTA when the hosting server drops a
// LogEntry. The authed admin equivalent is `dids/get` with
// `includeLog` (it had its own task until that pair was folded).

// Server CRUD on the VTA's known-webvh-hosts table.

/// `spec/vta/webvh/servers/list/1.0` — list registered webvh hosts.
/// Payload:
/// [`crate::protocols::did_management::servers::ListWebvhServersBody`]
/// (empty). Auth: any authenticated user.
pub const TASK_WEBVH_SERVERS_LIST_1_0: &str =
    "https://trusttasks.org/spec/vta/webvh/servers/list/1.0";

/// `spec/vta/webvh/servers/register/1.0` — register a webvh host, or
/// update the label of one already registered. Payload:
/// [`crate::protocols::did_management::servers::RegisterWebvhServerBody`].
/// Auth: Super Admin.
///
/// Absorbs the retired `servers/add/1.0` and `servers/update/1.0`:
/// update's body was add's minus `did`, and both returned the same
/// `WebvhServerRecord`. Which runs is decided by whether `id` is
/// already registered — see the payload docs, including why supplying
/// a *different* `did` for an existing `id` is refused rather than
/// treated as a re-point.
pub const TASK_WEBVH_SERVERS_REGISTER_1_0: &str =
    "https://trusttasks.org/spec/vta/webvh/servers/register/1.0";

/// `spec/vta/webvh/servers/remove/1.0` — deregister a webvh host.
/// Payload:
/// [`crate::protocols::did_management::servers::RemoveWebvhServerBody`].
/// Auth: Super Admin.
pub const TASK_WEBVH_SERVERS_REMOVE_1_0: &str =
    "https://trusttasks.org/spec/vta/webvh/servers/remove/1.0";

// DID lifecycle on the VTA's known-DIDs table. Every mutation appends
// a fresh WebVH LogEntry to the DID's `did.jsonl` and (when the DID is
// hosted) publishes the entry to the registered server.

/// `spec/vta/webvh/dids/create/1.2` — mint a new DID via a DID template and
/// (optionally) register it with a webvh host. The request may name
/// `didMethod` and `scidAlsoKnownAs`; the response states `serverless` (Keyring
/// VTI-20), the form applied, the log's `webvhDid` and its `scidDidUrl`
/// (VTI-KEY-165, VTI-KEY-166, VTI-VTA-036). Payload:
/// [`crate::protocols::did_management::create::CreateDidWebvhBody`].
/// Auth: the `key-mint` capability on the target context. What
/// [`crate::client::VtaClient::create_did_webvh`] sends.
pub const TASK_WEBVH_DIDS_CREATE_1_2: &str =
    "https://trusttasks.org/spec/vta/webvh/dids/create/1.2";

/// `spec/vta/webvh/dids/get/1.0` — fetch the local record (context,
/// server, key handles) for a DID this VTA knows, and optionally the
/// raw `did.jsonl` alongside it (`includeLog`). Payload:
/// [`crate::protocols::did_management::get::GetDidWebvhBody`].
/// Auth: any authenticated user with access to the DID's context.
///
/// Absorbs the retired `spec/vta/webvh/dids/get-log/1.0`, which took
/// the same `{did}`, ran the same lookup under the same context check,
/// and differed only in the representation returned. The response
/// flattens the record, so it is a superset of both shapes.
///
/// The unauthenticated public mirror (`GET /did/{did}/log`) is
/// deliberately NOT trust-task-wrapped — it is load-bearing as the
/// DID-resolver failover path and stays plain REST forever (see
/// §"Why REST stays" in the registry doc).
pub const TASK_WEBVH_DIDS_GET_1_0: &str = "https://trusttasks.org/spec/vta/webvh/dids/get/1.0";

/// `spec/vta/webvh/dids/delete/1.0` — delete a DID locally and, if
/// hosted, on the webvh server. Payload:
/// [`crate::protocols::did_management::delete::DeleteDidWebvhBody`].
/// Auth: Admin role on the DID's context.
pub const TASK_WEBVH_DIDS_DELETE_1_0: &str =
    "https://trusttasks.org/spec/vta/webvh/dids/delete/1.0";

/// `spec/vta/webvh/dids/update/1.0` — apply a generic DID-document
/// patch (rotate update_keys, swap pre-rotation commitments, change
/// witnesses / watchers / ttl). Payload:
/// [`crate::protocols::did_management::update::UpdateDidWebvhBody`].
/// The `payload` carries a wire-format witnesses field (opaque
/// JSON); the handler deserialises it into the typed
/// `didwebvh_rs::Witnesses` enum at intake. Auth: Admin role on the
/// DID's context.
pub const TASK_WEBVH_DIDS_UPDATE_1_0: &str =
    "https://trusttasks.org/spec/vta/webvh/dids/update/1.0";

/// `spec/vta/webvh/dids/update/1.1` — `update/1.0` plus `scidAlsoKnownAs`:
/// list (`true`) or remove (`false`) the log's
/// `did:scid:vh:1:<scid>?src=<source>` DID URL in `alsoKnownAs` (VTI-KEY-164),
/// the VTA deriving the DID URL. The response reports `scidAlsoKnownAs` and
/// `scidDidUrl`. 1.1 extends 1.0: every 1.0 request is a 1.1 request with the
/// same meaning, so the VTA serves both through one handler and gates them
/// alike. Payload:
/// [`crate::protocols::did_management::update::UpdateDidWebvhBody`]. Auth:
/// Admin role on the DID's context.
pub const TASK_WEBVH_DIDS_UPDATE_1_1: &str =
    "https://trusttasks.org/spec/vta/webvh/dids/update/1.1";

/// `spec/vta/webvh/dids/update/1.4` — `update/1.1` plus the post-quantum
/// members, every key minted by the VTA and none derived:
/// `mlKem1024KeyAgreement` (the DIDComm ML-KEM-1024 key, `keys/_shared/0.4`
/// CONVENTIONS §8) and
/// `pqHybridDidcomm` (advertise `didcomm/v2;env=pq-hybrid`), and
/// `xwingKeyAgreement`, whose `false` removes an X-Wing key 1.2 or 1.3 derived
/// from the DID's X25519 secret and whose `true` this VTA refuses
/// (`xwingKeyNotOffered`). Supersedes 1.2 and 1.3, which this VTA no longer
/// serves: their derived X-Wing key protects nothing against a quantum
/// adversary, who recovers the X25519 secret from its public key. 1.4 does not
/// extend 1.3, but every 1.1 request is a 1.4 request with the same meaning,
/// so one handler serves both. Payload:
/// [`crate::protocols::did_management::update::UpdateDidWebvhBody`]. Auth:
/// Admin role on the DID's context.
pub const TASK_WEBVH_DIDS_UPDATE_1_4: &str =
    "https://trusttasks.org/spec/vta/webvh/dids/update/1.4";

/// `spec/vta/webvh/dids/rotate-keys/1.0` — rotate every
/// verificationMethod's key bytes on a DID and apply the
/// resulting document change as a single update. Payload:
/// [`crate::protocols::did_management::update::RotateDidWebvhKeysBody`].
/// Auth: Admin role on the DID's context.
pub const TASK_WEBVH_DIDS_ROTATE_KEYS_1_0: &str =
    "https://trusttasks.org/spec/vta/webvh/dids/rotate-keys/1.0";

/// `spec/vta/webvh/dids/update/1.5` — `update/1.4` plus
/// `acknowledgeHolderBreak`, and the declared `vta/webvh:heldElsewhere` and
/// `vta/webvh:wouldStrandTransport` (`vta/dids/_shared/0.6` §22). Payload:
/// [`crate::protocols::did_management::update::UpdateDidWebvhBody`]. Auth:
/// Admin role on the DID's context.
pub const TASK_WEBVH_DIDS_UPDATE_1_5: &str = spec_uri!(
    vta,
    vti_specs::vta::webvh::dids::update::v1_5::Payload,
    "https://trusttasks.org/spec/vta/webvh/dids/update/1.5"
);

/// `spec/vta/webvh/dids/rotate-keys/1.1` — `rotate-keys/1.0` plus
/// `acknowledgeHolderBreak`, and the declared `vta/webvh:heldElsewhere` and
/// `vta/webvh:wouldStrandTransport`. Auth: Admin role on the DID's context.
pub const TASK_WEBVH_DIDS_ROTATE_KEYS_1_1: &str = spec_uri!(
    vta,
    vti_specs::vta::webvh::dids::rotate_keys::v1_1::Payload,
    "https://trusttasks.org/spec/vta/webvh/dids/rotate-keys/1.1"
);

// ─── did:webs DIDs (`vta/webs/dids/*/0.1`, trust-tasks-tf #1082) ──────────
// A did:webs relationship, persona or (0.2, when enabled) service DID the VTA
// creates, hosts, updates, rotates, deactivates and acts as (level 1). Docs:
// docs/02-vta/did-webs.md.

/// `vta/webs/dids/create/0.1` — derive the keys, incept a did:webs (KERI v2), designate its aliases, key agreement key and services, and publish it to a did-hosting server.
#[allow(deprecated)] // superseded by 0.2, still served
pub const TASK_VTA_WEBS_DIDS_CREATE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::webs::dids::create::v0_1::Payload,
    "https://trusttasks.org/spec/vta/webs/dids/create/0.1"
);

/// `vta/webs/dids/create/0.2` — create a did:webs relationship, persona or service DID in a stated class, from explicit members or a DID template, and publish it to a did-hosting server.
pub const TASK_VTA_WEBS_DIDS_CREATE_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::webs::dids::create::v0_2::Payload,
    "https://trusttasks.org/spec/vta/webs/dids/create/0.2"
);

/// `vta/webs/dids/get/0.1` — the VTA's record of one did:webs it holds, optionally with its `keri.cesr`.
pub const TASK_VTA_WEBS_DIDS_GET_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::webs::dids::get::v0_1::Payload,
    "https://trusttasks.org/spec/vta/webs/dids/get/0.1"
);

/// `vta/webs/dids/update/0.1` — replace a did:webs DID's designated services, key agreement key or aliases, without changing its keys.
pub const TASK_VTA_WEBS_DIDS_UPDATE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::webs::dids::update::v0_1::Payload,
    "https://trusttasks.org/spec/vta/webs/dids/update/0.1"
);

/// `vta/webs/dids/rotate-keys/0.1` — rotate a did:webs DID to its committed successor key and commit a fresh one.
pub const TASK_VTA_WEBS_DIDS_ROTATE_KEYS_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::webs::dids::rotate_keys::v0_1::Payload,
    "https://trusttasks.org/spec/vta/webs/dids/rotate-keys/0.1"
);

/// `vta/webs/dids/delete/0.1` — deactivate a did:webs DID (a rotation to no next keys) and remove its slot from the host.
pub const TASK_VTA_WEBS_DIDS_DELETE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::webs::dids::delete::v0_1::Payload,
    "https://trusttasks.org/spec/vta/webs/dids/delete/0.1"
);

/// `spec/vta/webvh/dids/realign-keys/1.0` — rename a DID's key
/// records onto the verification-method ids its published document
/// declares. The repair for records named without reading that
/// document. Payload:
/// [`crate::protocols::did_management::realign::RealignDidKeysBody`].
/// Auth: Admin role on the DID's context.
///
/// The payload carries no identifier but the DID: every target name is
/// derived by the agent from the DID's own log, which is what makes this
/// safe where `keys/rename` deliberately is not.
pub const TASK_WEBVH_DIDS_REALIGN_KEYS_1_0: &str =
    "https://trusttasks.org/spec/vta/webvh/dids/realign-keys/1.0";

/// `spec/vta/webvh/dids/register-with-server/1.0` — promote a
/// serverless DID to a server-managed one, atomically pushing the
/// existing local `did.jsonl` to the host and flipping the local
/// record's `server_id` from `"serverless"` to the registered host
/// id. One-way (re-pointing a hosted DID at a different host is
/// intentionally out of scope). Payload:
/// [`crate::protocols::did_management::servers::RegisterDidWithServerBody`].
/// Auth: Super Admin.
pub const TASK_WEBVH_DIDS_REGISTER_WITH_SERVER_1_0: &str =
    "https://trusttasks.org/spec/vta/webvh/dids/register-with-server/1.0";

/// `spec/vta/webvh/agent-name/list/1.1` — read a hosted DID's
/// agent-name registry as the control plane holds it, each entry's
/// `createdAt` in RFC 3339. Payload and response:
/// `vti_specs::vta::webvh::agent_name::list::v1_1`.
///
/// Needed because a **parked** name is deliberately absent from the DID
/// document — that absence is how parking stops it resolving — so a
/// client that only resolves the document cannot see parked names and
/// cannot offer "resume" without making the user retype the name from
/// memory. Read-only. Auth: any authenticated caller on the DID's
/// context.
pub const TASK_WEBVH_AGENT_NAME_LIST_1_1: &str = spec_uri!(
    vta,
    vti_specs::vta::webvh::agent_name::list::v1_1::Payload,
    "https://trusttasks.org/spec/vta/webvh/agent-name/list/1.1"
);

/// `spec/vta/webvh/agent-name/check/1.0` — ask whether a name is free
/// on the DID's host before signing anything. Payload:
/// [`crate::protocols::did_management::agent_name::AgentNameCheckBody`].
///
/// Without it the only way to discover a collision is to publish a new
/// signed DID version and have the bind rejected. Reports `reserved`
/// separately from `available` so a client can say *why*. Read-only.
pub const TASK_WEBVH_AGENT_NAME_CHECK_1_0: &str =
    "https://trusttasks.org/spec/vta/webvh/agent-name/check/1.0";

/// `spec/vta/webvh/agent-name/set/1.0` — bind an agent name
/// (`/@alice`) to a hosted DID: publish a new signed version whose
/// `alsoKnownAs` claims `https://<domain>/@<name>`, and register the
/// binding with the host. Payload:
/// [`crate::protocols::did_management::agent_name::AgentNameBody`].
///
/// Deliberately a distinct verb rather than a plain `dids/update` with
/// an edited `alsoKnownAs`. The host's `set` endpoint applies checks
/// the publish path does not express — the name must not be reserved,
/// and must not already belong to another DID — so binding this way is
/// what makes `name_taken` / `name_reserved` reportable instead of the
/// bind appearing to succeed and the name never resolving.
///
/// Destructive (publishes a new version, so it rotates the update key
/// like any update, and it creates a public binding). Auth: Admin role
/// on the DID's context.
pub const TASK_WEBVH_AGENT_NAME_SET_1_0: &str =
    "https://trusttasks.org/spec/vta/webvh/agent-name/set/1.0";

/// `spec/vta/webvh/agent-name/remove/1.0` — release an agent name:
/// publish a new signed version whose `alsoKnownAs` no longer claims
/// it, and tell the host to drop the reservation so anyone may reclaim
/// the name. Payload:
/// [`crate::protocols::did_management::agent_name::AgentNameBody`].
///
/// The irreversible counterpart to `disable`: parking keeps the name
/// reserved to this DID, removing gives it up. Once released, the only
/// way back is to re-`set` it — and someone else may have taken it
/// first. Destructive; carries the same classification as `disable`,
/// with more reason. Auth: Admin role on the DID's context.
pub const TASK_WEBVH_AGENT_NAME_REMOVE_1_0: &str =
    "https://trusttasks.org/spec/vta/webvh/agent-name/remove/1.0";

/// `spec/vta/webvh/agent-name/disable/1.0` — park an agent name
/// (`/@alice`) on a hosted DID: publish a new signed version whose
/// `alsoKnownAs` no longer claims it (so the host stops serving the
/// redirect) while keeping it reserved to this DID. Payload:
/// [`crate::protocols::did_management::agent_name::AgentNameBody`].
/// Destructive (drops a public binding + rotates the update key like
/// any update). Auth: Admin role on the DID's context.
pub const TASK_WEBVH_AGENT_NAME_DISABLE_1_0: &str =
    "https://trusttasks.org/spec/vta/webvh/agent-name/disable/1.0";

/// `spec/vta/webvh/agent-name/enable/1.0` — resume serving a parked
/// agent name: publish a new signed version whose `alsoKnownAs` claims
/// it again. Payload:
/// [`crate::protocols::did_management::agent_name::AgentNameBody`].
/// Auth: Admin role on the DID's context.
pub const TASK_WEBVH_AGENT_NAME_ENABLE_1_0: &str =
    "https://trusttasks.org/spec/vta/webvh/agent-name/enable/1.0";

// ─── DID-templates slice (spec/vta/did-templates/*) ──────────────────────
//
// Template CRUD + render across both scopes, one URI per operation.
// The 2.0 family (trust-tasks registry, issue #851) merges the former
// `spec/vta/did-templates/*/1.0` (global) and
// `spec/vta/contexts/did-templates/*/1.0` (context-scoped) pairs
// behind an optional `contextId` payload field: absent = global scope
// (super-admin gated for writes), present = that context
// (context-admin gated for writes, context access for reads). The
// retired 1.0 URIs are no longer accepted — clean cutover, both
// hierarchies dropped in the same change that introduced 2.0.

/// `spec/vta/did-templates/list/3.1` — list the templates in one
/// scope: global when `contextId` is absent, that context's when
/// present. Payload:
/// [`crate::protocols::did_template_management::list::ListDidTemplatesBody`].
/// Auth: any authenticated user; context access when scoped. A record may
/// carry a `keys` block (`vta/_shared/0.7`), and names its `createdAt` /
/// `updatedAt` as RFC 3339 instants.
pub const TASK_DID_TEMPLATES_LIST_3_1: &str =
    "https://trusttasks.org/spec/vta/did-templates/list/3.1";

/// `spec/vta/did-templates/create/3.1` — create a template in one
/// scope; the template may declare `schemaVersion` 2 and a `keys` block.
/// Payload:
/// [`crate::protocols::did_template_management::create::CreateDidTemplateBody`].
/// Auth: Super Admin (global) OR Admin-with-context (`contextId` set).
pub const TASK_DID_TEMPLATES_CREATE_3_1: &str =
    "https://trusttasks.org/spec/vta/did-templates/create/3.1";

/// `spec/vta/did-templates/get/3.1` — fetch one template by name from
/// one scope. Payload:
/// [`crate::protocols::did_template_management::get::GetDidTemplateBody`].
/// Auth: any authenticated user; context access when scoped.
pub const TASK_DID_TEMPLATES_GET_3_1: &str =
    "https://trusttasks.org/spec/vta/did-templates/get/3.1";

/// `spec/vta/did-templates/update/3.1` — replace a template in one
/// scope. Payload:
/// [`crate::protocols::did_template_management::update::UpdateDidTemplateBody`].
/// Auth: Super Admin (global) OR Admin-with-context (`contextId` set).
pub const TASK_DID_TEMPLATES_UPDATE_3_1: &str =
    "https://trusttasks.org/spec/vta/did-templates/update/3.1";

/// `spec/vta/did-templates/list/3.2` — as 3.1, and a record may be a key-role
/// template (`schemaVersion` 3, `keyRoles`; CONVENTIONS §4).
#[allow(deprecated)] // superseded, still served
pub const TASK_DID_TEMPLATES_LIST_3_2: &str = spec_uri!(
    vta,
    vti_specs::vta::did_templates::list::v3_2::Payload,
    "https://trusttasks.org/spec/vta/did-templates/list/3.2"
);

/// `spec/vta/did-templates/create/3.2` — as 3.1, and the template may be a
/// key-role template (`schemaVersion` 3, `keyRoles`, no key members).
#[allow(deprecated)] // superseded, still served
pub const TASK_DID_TEMPLATES_CREATE_3_2: &str = spec_uri!(
    vta,
    vti_specs::vta::did_templates::create::v3_2::Payload,
    "https://trusttasks.org/spec/vta/did-templates/create/3.2"
);

/// `spec/vta/did-templates/get/3.2` — as 3.1, and the record may be a key-role
/// template.
#[allow(deprecated)] // superseded, still served
pub const TASK_DID_TEMPLATES_GET_3_2: &str = spec_uri!(
    vta,
    vti_specs::vta::did_templates::get::v3_2::Payload,
    "https://trusttasks.org/spec/vta/did-templates/get/3.2"
);

/// `spec/vta/did-templates/update/3.2` — as 3.1, and the template may be a
/// key-role template.
#[allow(deprecated)] // superseded, still served
pub const TASK_DID_TEMPLATES_UPDATE_3_2: &str = spec_uri!(
    vta,
    vti_specs::vta::did_templates::update::v3_2::Payload,
    "https://trusttasks.org/spec/vta/did-templates/update/3.2"
);

/// `spec/vta/did-templates/list/3.3` — as 3.2 over `vta/_shared/0.11`: a
/// template's `algorithms` may list `mldsa87`, and its arrays are bounded.
#[allow(deprecated)] // superseded, still served
pub const TASK_DID_TEMPLATES_LIST_3_3: &str = spec_uri!(
    vta,
    vti_specs::vta::did_templates::list::v3_3::Payload,
    "https://trusttasks.org/spec/vta/did-templates/list/3.3"
);

/// `spec/vta/did-templates/create/3.3` — as 3.2 over `vta/_shared/0.11`
/// (`mldsa87` in `algorithms`; bounded arrays).
#[allow(deprecated)] // superseded, still served
pub const TASK_DID_TEMPLATES_CREATE_3_3: &str = spec_uri!(
    vta,
    vti_specs::vta::did_templates::create::v3_3::Payload,
    "https://trusttasks.org/spec/vta/did-templates/create/3.3"
);

/// `spec/vta/did-templates/get/3.3` — as 3.2 over `vta/_shared/0.11`.
#[allow(deprecated)] // superseded, still served
pub const TASK_DID_TEMPLATES_GET_3_3: &str = spec_uri!(
    vta,
    vti_specs::vta::did_templates::get::v3_3::Payload,
    "https://trusttasks.org/spec/vta/did-templates/get/3.3"
);

/// `spec/vta/did-templates/update/3.3` — as 3.2 over `vta/_shared/0.11`.
#[allow(deprecated)] // superseded, still served
pub const TASK_DID_TEMPLATES_UPDATE_3_3: &str = spec_uri!(
    vta,
    vti_specs::vta::did_templates::update::v3_3::Payload,
    "https://trusttasks.org/spec/vta/did-templates/update/3.3"
);

/// `spec/vta/did-templates/list/3.4` — as 3.3 over `vta/_shared/0.12`: a
/// template's `algorithms` may list `mlkem1024` for key agreement.
pub const TASK_DID_TEMPLATES_LIST_3_4: &str = spec_uri!(
    vta,
    vti_specs::vta::did_templates::list::v3_4::Payload,
    "https://trusttasks.org/spec/vta/did-templates/list/3.4"
);

/// `spec/vta/did-templates/create/3.4` — as 3.3 over `vta/_shared/0.12`.
pub const TASK_DID_TEMPLATES_CREATE_3_4: &str = spec_uri!(
    vta,
    vti_specs::vta::did_templates::create::v3_4::Payload,
    "https://trusttasks.org/spec/vta/did-templates/create/3.4"
);

/// `spec/vta/did-templates/get/3.4` — as 3.3 over `vta/_shared/0.12`.
pub const TASK_DID_TEMPLATES_GET_3_4: &str = spec_uri!(
    vta,
    vti_specs::vta::did_templates::get::v3_4::Payload,
    "https://trusttasks.org/spec/vta/did-templates/get/3.4"
);

/// `spec/vta/did-templates/update/3.4` — as 3.3 over `vta/_shared/0.12`.
pub const TASK_DID_TEMPLATES_UPDATE_3_4: &str = spec_uri!(
    vta,
    vti_specs::vta::did_templates::update::v3_4::Payload,
    "https://trusttasks.org/spec/vta/did-templates/update/3.4"
);

/// `spec/vta/did-templates/delete/2.0` — delete a template from one
/// scope. Payload:
/// [`crate::protocols::did_template_management::delete::DeleteDidTemplateBody`].
/// Auth: Super Admin (global) OR Admin-with-context (`contextId` set).
pub const TASK_DID_TEMPLATES_DELETE_2_0: &str =
    "https://trusttasks.org/spec/vta/did-templates/delete/2.0";

/// `spec/vta/did-templates/render/2.0` — render a template from one
/// scope with caller-supplied variables. Server injects ambient vars
/// (`VTA_DID`, `VTA_URL`, `NOW`; plus `CONTEXT_ID` / `CONTEXT_DID`
/// when `contextId` is present). Context renders may fall through to
/// a global template of the same name, per the op layer's
/// scope-fallback rule. Payload:
/// [`crate::protocols::did_template_management::render::RenderDidTemplateBody`].
/// Auth: any authenticated user; context access when scoped.
pub const TASK_DID_TEMPLATES_RENDER_2_0: &str =
    "https://trusttasks.org/spec/vta/did-templates/render/2.0";

// ─── Backup slice (spec/vta/backup/*) ────────────────────────────────────
//
// 3-phase descriptor pattern — see
// `docs/05-design-notes/backup-descriptor-pattern.md`. The
// trust-task envelope carries the control plane only; the bulk
// encrypted bytes flow over `GET / POST /backup/blob/{bundle_id}`
// (deliberately REST-only, like the public DID log mirror —
// bulk transport is wrong on top of a JSON envelope).
//
// All five URIs require super-admin authentication. Additionally
// every non-`initiate-*` URI checks caller-DID-owns-bundle so a
// second super-admin can't snoop on the first's in-flight backup.
//
// Slice handlers, op-layer functions, blob REST routes, and the
// background sweeper land in follow-on commits per the rollout
// plan in the design doc. URIs are declared here unconditionally
// so client SDKs can probe; the dispatcher's
// `KNOWN_FEATURE_GATED_URIS` allowlist will track them until the
// slice ships.

/// `spec/vta/backup/complete-export/1.0` — optional ack from the
/// client after a successful download. Payload:
/// [`crate::protocols::backup_management::descriptors::CompleteExportBody`].
/// Auth: super-admin (must match the initiator's DID).
pub const TASK_BACKUP_COMPLETE_EXPORT_1_0: &str =
    "https://trusttasks.org/spec/vta/backup/complete-export/1.0";

/// `spec/vta/backup/abort/1.0` — cancel an in-flight bundle in
/// any non-terminal state. Payload:
/// [`crate::protocols::backup_management::descriptors::AbortBundleBody`].
/// Auth: super-admin (must match the initiator's DID).
pub const TASK_BACKUP_ABORT_1_0: &str = "https://trusttasks.org/spec/vta/backup/abort/1.0";

/// `spec/vta/backup/initiate-export/1.1` — mint an export bundle: `stream`, a
/// [`BundleDescriptor`](crate::protocols::backup_management::descriptors::BundleDescriptor)
/// pointing at the blob endpoint
/// ([`crate::protocols::backup_management::descriptors::InitiateExportBody`]),
/// or `chunkedTrustTask`, a descriptor carrying a chunk manifest instead of a
/// blob URL and token, for a VTA reachable only over DIDComm or TSP. Payload:
/// [`crate::protocols::backup_management::chunked::initiate_export_1_1::Payload`].
/// Auth: super-admin.
pub const TASK_BACKUP_INITIATE_EXPORT_1_1: &str =
    "https://trusttasks.org/spec/vta/backup/initiate-export/1.1";

/// `spec/vta/backup/initiate-import/1.1` — mint an upload slot: `stream`, a
/// descriptor for the client to POST bytes to, or `chunkedTrustTask`, where the
/// request pre-commits a chunk manifest. Payload:
/// [`crate::protocols::backup_management::chunked::initiate_import_1_1::Payload`].
/// Auth: super-admin.
pub const TASK_BACKUP_INITIATE_IMPORT_1_1: &str =
    "https://trusttasks.org/spec/vta/backup/initiate-import/1.1";

/// `spec/vta/backup/finalize-import/1.1` — apply uploaded bytes (or run in
/// preview mode), refusing an incomplete chunked upload with the missing
/// indices before the password is used. Payload:
/// [`crate::protocols::backup_management::chunked::finalize_import_1_1::Payload`].
/// Auth: super-admin (must match the initiator's DID).
pub const TASK_BACKUP_FINALIZE_IMPORT_1_1: &str =
    "https://trusttasks.org/spec/vta/backup/finalize-import/1.1";

/// `spec/vta/backup/get-chunk/1.0` — one chunk of a `chunkedTrustTask` export,
/// by index. Non-consuming. Payload:
/// [`crate::protocols::backup_management::chunked::get_chunk::Payload`].
/// Auth: super-admin (must match the initiator's DID).
pub const TASK_BACKUP_GET_CHUNK_1_0: &str = "https://trusttasks.org/spec/vta/backup/get-chunk/1.0";

/// `spec/vta/backup/put-chunk/1.0` — write one chunk of a `chunkedTrustTask`
/// import, checked against the pre-committed manifest. Idempotent for identical
/// bytes. Payload:
/// [`crate::protocols::backup_management::chunked::put_chunk::Payload`].
/// Auth: super-admin (must match the initiator's DID).
pub const TASK_BACKUP_PUT_CHUNK_1_0: &str = "https://trusttasks.org/spec/vta/backup/put-chunk/1.0";

// ─── Attestation slice (spec/vta/attestation/*) ──────────────────────────
//
// TEE-feature-gated. The three reads are **public**: a verifier asks before it
// trusts the VTA, often holding no key the VTA knows, so they need no session,
// no ACL entry and no request proof — see [`PUBLIC_URIS`]. What makes a report
// the verifier's own is its nonce, bound into the evidence; the VTA signs every
// response with its `authentication` key. Dispatched on the spine like every
// other task, over TSP, DIDComm and HTTPS alike; they used to be REST-only
// routes (`/attestation/{status,report,config-report}`) and a DIDComm arm
// nothing sent to.

/// `spec/vta/attestation/status/0.1` — which TEE the VTA detected at boot.
/// Public. TEE-feature-gated.
pub const TASK_ATTESTATION_STATUS_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::attestation::status::v0_1::Payload,
    "https://trusttasks.org/spec/vta/attestation/status/0.1"
);

/// `spec/vta/attestation/report/0.1` — fresh evidence binding the verifier's
/// 32-byte nonce and the VTA's DID. Public. TEE-feature-gated.
pub const TASK_ATTESTATION_REPORT_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::attestation::report::v0_1::Payload,
    "https://trusttasks.org/spec/vta/attestation/report/0.1"
);

/// `spec/vta/attestation/config-report/0.1` — fresh evidence binding the
/// verifier's nonce and the SHA-384 of the secret-free view of the config the
/// enclave booted. Public. TEE-feature-gated.
pub const TASK_ATTESTATION_CONFIG_REPORT_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::attestation::config_report::v0_1::Payload,
    "https://trusttasks.org/spec/vta/attestation/config-report/0.1"
);

/// `spec/vta/attestation/mnemonic-status/0.2` — the export window's current
/// state: active?, already exported?, entropy still held?, seconds
/// remaining. Super-admin only, same as the export it watches over; carries
/// no secret. TEE-feature-gated. Was `GET /attestation/mnemonic`, a
/// documented `REST_EXCEPTIONS` keep until this spec landed.
pub const TASK_ATTESTATION_MNEMONIC_STATUS_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::attestation::mnemonic_status::v0_2::Payload,
    "https://trusttasks.org/spec/vta/attestation/mnemonic-status/0.2"
);

// ─── Health + restore slice (spec/vta/{health,restore}/*) ──────────────
//
// Two tasks with fixed disclosure policies rather than one whose answer varies
// with who asked: the public flags anyone may read, and the version + restore
// record only an administrator may. They replace `GET /health/details`, which
// answered all of it to any authenticated caller.

/// `spec/vta/health/details/0.1` — the VTA's public health flags: status,
/// mediator, TEE status, seal and storage-encryption state, TSP advertisement.
/// **Public** ([`PUBLIC_URIS`]): the same answer for every asker, never the
/// software version or the restore record. The response is the VTA's signed
/// document.
pub const TASK_VTA_HEALTH_DETAILS_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::health::details::v0_1::Payload,
    "https://trusttasks.org/spec/vta/health/details/0.1"
);

/// `spec/vta/restore/status/0.1` — the VTA's software version and whether its
/// state derives from a backup restore, with the VTI-VTA-051 restore record
/// when it does. Administrators of the VTA only; the request proof is
/// REQUIRED.
pub const TASK_VTA_RESTORE_STATUS_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::restore::status::v0_1::Payload,
    "https://trusttasks.org/spec/vta/restore/status/0.1"
);

/// `spec/vta/attestation/mnemonic-export/1.1` — release a TEE VTA's BIP-39 seed
/// mnemonic once, inside the first-boot export window, **sealed** to the
/// requester's ephemeral `did:key` (payload: a sealed-transfer
/// `BootstrapRequest`; response:
/// [`crate::protocols::attestation_management::MnemonicExportResultBody`]).
///
/// Unlike the public attestation reads this one is authenticated: super
/// admin holding `key-export`, and **only over an end-to-end channel** (DIDComm
/// authcrypt or TSP). Over Trust Tasks on HTTPS, and on the REST route it
/// replaces (`POST /attestation/mnemonic`), it is refused with
/// `permissionDenied`: the mnemonic is the VTA's root derivation material, and
/// the seal alone does not keep the request and its sealed answer off an
/// intermediary that terminates TLS. TEE-feature-gated.
pub const TASK_ATTESTATION_MNEMONIC_EXPORT_1_1: &str =
    "https://trusttasks.org/spec/vta/attestation/mnemonic-export/1.1";

/// `spec/vta/attestation/mnemonic-export/1.2` — 1.1 plus the requester's
/// `kemKey`: the mnemonic is sealed to it under the post-quantum sealed
/// transfer v2, and the requester refuses a v1 answer.
#[allow(deprecated)] // superseded, still served
pub const TASK_ATTESTATION_MNEMONIC_EXPORT_1_2: &str = spec_uri!(
    vta,
    vti_specs::vta::attestation::mnemonic_export::v1_2::Payload,
    "https://trusttasks.org/spec/vta/attestation/mnemonic-export/1.2"
);

/// `spec/vta/attestation/mnemonic-export/1.3` — 1.2 plus the requester's
/// `mlKem1024Key`: the mnemonic is sealed to it under the post-quantum sealed
/// transfer v3, and the requester refuses a v1 or v2 answer. A request carries
/// at most one of `kemKey` and `mlKem1024Key`.
pub const TASK_ATTESTATION_MNEMONIC_EXPORT_1_3: &str = spec_uri!(
    vta,
    vti_specs::vta::attestation::mnemonic_export::v1_3::Payload,
    "https://trusttasks.org/spec/vta/attestation/mnemonic-export/1.3"
);

// ─── Consent slice (spec/consent/*) ──────────────────────────────────────
//
// Generic, platform-agnostic consent gating for inbound messaging: a bridge
// asks the VTA whether an inbound conversation (DM / group / channel, on any
// platform) may reach an AI agent — default-deny, with operator consent on
// first contact. The decision is recorded as a grant the bridge enforces.
// Canonical specs: the `consent/*` family in the dtgwg-trust-tasks-tf registry.

/// `consent/request/1.0` — a bridge asks the VTA to gate an inbound
/// conversation; the message is held until an operator decision lands.
/// Auth: an enrolled bridge permitted to gate the named agent.
pub const TASK_CONSENT_REQUEST_1_0: &str = "https://trusttasks.org/spec/consent/request/1.0";

/// `consent/decision/1.0` — an approver allows/denies a conversation; the VTA
/// records a [`ConsentGrant`](https://trusttasks.org/spec/consent/_shared).
/// Auth: an approver for the subject's platform/context (operator-signed, or
/// bridge-attested).
pub const TASK_CONSENT_DECISION_1_0: &str = "https://trusttasks.org/spec/consent/decision/1.0";

/// `task-consent/decision/0.2` — an approver signs approval (or denial) of a
/// specific privileged **task execution**, bound to the task's payload digest.
/// Distinct from `consent/decision` (messaging-bridge conversation consent):
/// this feeds the Policy Decision Point's `requireConsent` disposition. The
/// proof's signer must belong to the policy-named approver set; at the required
/// threshold the VTA issues a single-use grant the requester's re-submit
/// consumes. Auth: a member of the approver set (Data-Integrity signed).
///
/// Supersedes 0.1, which this VTA no longer serves; every 0.1 payload is a
/// valid 0.2 payload. 0.2's optional `actionId` names a VTC action, which a
/// VTA request never belongs to (`actionMismatch`), and this VTA verifies no
/// `evidence` kind, so a decision carrying one is refused (`evidenceInvalid`).
pub const TASK_TASK_CONSENT_DECISION_0_2: &str = spec_uri!(
    core,
    vti_specs::task_consent::decision::v0_2::Payload,
    "https://trusttasks.org/spec/task-consent/decision/0.2"
);

/// `task-consent/decision/0.3` — the approver's decision signed for
/// `authentication` rather than `assertionMethod`: the version an approver at
/// key level 2 or 3 signs with its `operational` key (VTI-KEY-089). Served
/// beside 0.2 (VTI-KEY-234). Its new `pin` evidence kind is a user
/// verification the VTA checks for `vault/sign-trust-task/0.4`; as for every
/// other kind, this VTA verifies none on a decision it executes, so a
/// decision carrying one is refused (`evidenceInvalid`).
pub const TASK_TASK_CONSENT_DECISION_0_3: &str = spec_uri!(
    core,
    vti_specs::task_consent::decision::v0_3::Payload,
    "https://trusttasks.org/spec/task-consent/decision/0.3"
);

/// `consent/revoke/1.0` — an operator withdraws a standing grant, reverting the
/// conversation to default-deny.
pub const TASK_CONSENT_REVOKE_1_0: &str = "https://trusttasks.org/spec/consent/revoke/1.0";

/// `consent/list/1.1` — a bridge syncs / point-checks the grants it enforces,
/// so steady-state inbound is a local Allow/Deny lookup. Read-only.
pub const TASK_CONSENT_LIST_1_1: &str = "https://trusttasks.org/spec/consent/list/1.1";

/// `consent/approver-set/1.0` — an admin binds the operator who approves consent
/// for a platform within a context (and how the prompt routes). Admin-gated.
pub const TASK_CONSENT_APPROVER_SET_1_0: &str =
    "https://trusttasks.org/spec/consent/approver-set/1.0";

/// `consent/approver-list/1.0` — read the approver bindings (optionally filtered).
pub const TASK_CONSENT_APPROVER_LIST_1_0: &str =
    "https://trusttasks.org/spec/consent/approver-list/1.0";

// ─── Policy slice (spec/policy/*) ────────────────────────────────────────
//
// Runtime management of the Policy Decision Point. All canonical, all already
// published — the VTA served none of them before, which is why changing what
// the PDP enforced meant editing config.toml and restarting.
//
// `policy/activate/0.1` and `policy/active/0.1` are deliberately NOT served:
// they model an activation pointer (one active module per slot) that this
// maintainer does not have — the active set here is every enabled row in
// priority order. See `crate::protocols::policy_management`.

/// `policy/list/0.3` — enumerate stored policy modules, optionally filtered to
/// a context or to enabled rows. Auth: admin. Supersedes 0.2 (`pageSize` →
/// `limit`, `truncated`/`cursor` → `nextCursor`), which is no longer served.
pub const TASK_POLICY_LIST_0_3: &str = spec_uri!(
    core,
    vti_specs::policy::list::v0_3::Payload,
    "https://trusttasks.org/spec/policy/list/0.3"
);

/// `policy/get/0.1` — read one policy module by id. Auth: admin.
pub const TASK_POLICY_GET_0_1: &str = "https://trusttasks.org/spec/policy/get/0.1";

/// `policy/upsert/0.3` — create or revise a policy module. `module` (Rego) is
/// client-authored and authoritative; a declarative approvals row additionally
/// carries its rules in `ext` and is byte-compared against them.
/// Auth: **super-admin** — whoever can write policy can remove their own gate.
/// Supersedes 0.2 (response `created` → `wasCreated`), which is no longer served.
pub const TASK_POLICY_UPSERT_0_3: &str = spec_uri!(
    core,
    vti_specs::policy::upsert::v0_3::Payload,
    "https://trusttasks.org/spec/policy/upsert/0.3"
);

/// `policy/delete/0.1` — remove a policy module. Auth: super-admin.
pub const TASK_POLICY_DELETE_0_1: &str = "https://trusttasks.org/spec/policy/delete/0.1";

// `policy/evaluate/0.3` is NOT served. Its `input` is a `PolicyInput` whose
// schema still marks `site` — a vault-flow `SiteTarget` (a web origin, an app
// binding) — as **required**, inherited from the family's vault origins before
// 0.3 generalised it to any Trust Task. There is no honest `site` for
// "would `acl/grant` need approval here", and inventing one means fabricating a
// member of a security decision's input to satisfy a validator.
//
// `vta-policy`'s own mirror of the schema already carries this as a known
// upstream wart (`types::PolicyInput`: "a follow-up should relax `site` to
// optional in the schema itself"). Until that lands upstream, `pnm approvals
// explain` answers from the declarative rules rather than from a dry run.

// ─── Future slices ───────────────────────────────────────────────────────
//
// attestation, services, webvh, did-templates, passkey-vms, backup,
// config, management, join-requests, bootstrap. Keys import + wrapping-
// key defer to follow-on work (transport-unwrap complexity).
//
// Each slice ships in its own Phase 3 PR. The migration mapping table
// in docs/05-design-notes/trust-task-uri-registry.md enumerates the
// full target surface (~75 URIs).

/// `messaging/ping/0.2` — transport-agnostic liveness + capability probe
/// (ToIP Trust Tasks `messaging/ping`). Session-less by spec: any authenticated
/// caller gets back `respondedAt` / `status` / `protocols` (the transports the
/// VTA serves), echoing an optional `nonce`. Side-effect-free. This is the
/// canonical health ping the `pnm health` TSP/DIDComm probes use — see
/// <https://trusttasks.org/spec/messaging/ping/0.2>.
pub const TASK_MESSAGING_PING_0_2: &str = "https://trusttasks.org/spec/messaging/ping/0.2";

// ─── External accounts (`external/*`, trust-tasks-tf #740) ─────────────────
// The VTA as the key authority for cloud and third-party accounts:
// docs/05-design-notes/vta-external-accounts.md.

/// `external/accounts/list/0.2` — list a context's external accounts — settings, bindings and public material, never a secret.
pub const TASK_EXTERNAL_ACCOUNTS_LIST_0_2: &str = spec_uri!(
    core,
    vti_specs::external::accounts::list::v0_2::Payload,
    "https://trusttasks.org/spec/external/accounts/list/0.2"
);

/// `external/accounts/get/0.2` — one external account.
pub const TASK_EXTERNAL_ACCOUNTS_GET_0_2: &str = spec_uri!(
    core,
    vti_specs::external::accounts::get::v0_2::Payload,
    "https://trusttasks.org/spec/external/accounts/get/0.2"
);

/// `external/accounts/create/0.2` — create an external account and derive or generate its key. Consent-gated by default.
pub const TASK_EXTERNAL_ACCOUNTS_CREATE_0_2: &str = spec_uri!(
    core,
    vti_specs::external::accounts::create::v0_2::Payload,
    "https://trusttasks.org/spec/external/accounts/create/0.2"
);

/// `external/accounts/update/0.2` — change an account's label or settings. Consent-gated by default.
pub const TASK_EXTERNAL_ACCOUNTS_UPDATE_0_2: &str = spec_uri!(
    core,
    vti_specs::external::accounts::update::v0_2::Payload,
    "https://trusttasks.org/spec/external/accounts/update/0.2"
);

/// `external/accounts/secret/set/0.1` — set a static model's secret from a sealed-transfer bundle; write-only, the answer is a keyed fingerprint. Consent-gated by default.
pub const TASK_EXTERNAL_ACCOUNTS_SECRET_SET_0_1: &str = spec_uri!(
    core,
    vti_specs::external::accounts::secret::set::v0_1::Payload,
    "https://trusttasks.org/spec/external/accounts/secret/set/0.1"
);

/// `external/accounts/bindings/grant/0.2` — bind a consumer DID to an account, with a scope ceiling, a TTL ceiling and a rate. Consent-gated by default.
pub const TASK_EXTERNAL_ACCOUNTS_BINDINGS_GRANT_0_2: &str = spec_uri!(
    core,
    vti_specs::external::accounts::bindings::grant::v0_2::Payload,
    "https://trusttasks.org/spec/external/accounts/bindings/grant/0.2"
);

/// `external/accounts/bindings/revoke/0.2` — remove a consumer's binding. Never consent-gated: taking authority away must be fast.
pub const TASK_EXTERNAL_ACCOUNTS_BINDINGS_REVOKE_0_2: &str = spec_uri!(
    core,
    vti_specs::external::accounts::bindings::revoke::v0_2::Payload,
    "https://trusttasks.org/spec/external/accounts/bindings/revoke/0.2"
);

/// `external/accounts/setup/0.1` — the provider-side setup for an account, generated.
pub const TASK_EXTERNAL_ACCOUNTS_SETUP_0_1: &str = spec_uri!(
    core,
    vti_specs::external::accounts::setup::v0_1::Payload,
    "https://trusttasks.org/spec/external/accounts/setup/0.1"
);

/// `external/accounts/probe/0.2` — exercise an account end to end and report each step.
pub const TASK_EXTERNAL_ACCOUNTS_PROBE_0_2: &str = spec_uri!(
    core,
    vti_specs::external::accounts::probe::v0_2::Payload,
    "https://trusttasks.org/spec/external/accounts/probe/0.2"
);

/// `external/accounts/keys/rotate/0.2` — stage, confirm or abandon a replacement key. Consent-gated by default.
pub const TASK_EXTERNAL_ACCOUNTS_KEYS_ROTATE_0_2: &str = spec_uri!(
    core,
    vti_specs::external::accounts::keys::rotate::v0_2::Payload,
    "https://trusttasks.org/spec/external/accounts/keys/rotate/0.2"
);

/// `external/accounts/suspend/0.2` — the kill switch: refuse every issuance at once. Never consent-gated.
pub const TASK_EXTERNAL_ACCOUNTS_SUSPEND_0_2: &str = spec_uri!(
    core,
    vti_specs::external::accounts::suspend::v0_2::Payload,
    "https://trusttasks.org/spec/external/accounts/suspend/0.2"
);

/// `external/accounts/resume/0.2` — return a suspended account to service. Consent-gated by default.
pub const TASK_EXTERNAL_ACCOUNTS_RESUME_0_2: &str = spec_uri!(
    core,
    vti_specs::external::accounts::resume::v0_2::Payload,
    "https://trusttasks.org/spec/external/accounts/resume/0.2"
);

/// `external/accounts/archive/0.2` — retire an account from service, keeping its record.
pub const TASK_EXTERNAL_ACCOUNTS_ARCHIVE_0_2: &str = spec_uri!(
    core,
    vti_specs::external::accounts::archive::v0_2::Payload,
    "https://trusttasks.org/spec/external/accounts/archive/0.2"
);

/// `external/accounts/restore/0.2` — bring an archived account back, suspended.
pub const TASK_EXTERNAL_ACCOUNTS_RESTORE_0_2: &str = spec_uri!(
    core,
    vti_specs::external::accounts::restore::v0_2::Payload,
    "https://trusttasks.org/spec/external/accounts/restore/0.2"
);

/// `external/accounts/delete/0.1` — delete an archived account for good; its id is never reused. Consent-gated by default.
pub const TASK_EXTERNAL_ACCOUNTS_DELETE_0_1: &str = spec_uri!(
    core,
    vti_specs::external::accounts::delete::v0_1::Payload,
    "https://trusttasks.org/spec/external/accounts/delete/0.1"
);

/// `external/credentials/issue/0.3` — a session or token under `scope`, or up to 64 presigned requests on one object under `presign` (each write bound to its length and SHA-256, multipart included), sealed to the caller; `responseTooLarge` (counted against no rate) for a batch whose sealed answer would not fit.
#[allow(deprecated)] // superseded, still served
pub const TASK_EXTERNAL_CREDENTIALS_ISSUE_0_3: &str = spec_uri!(
    core,
    vti_specs::external::credentials::issue::v0_3::Payload,
    "https://trusttasks.org/spec/external/credentials/issue/0.3"
);

/// `external/credentials/issue/0.4` — 0.3's request and response, sealed with the post-quantum sealed transfer v2 to the caller's `XWingKeyAgreementKey2026` key-agreement method when its DID document publishes one (keys/_shared/0.2 CONVENTIONS §7), else v1 to its X25519 key; a caller that publishes one refuses a v1 answer.
#[allow(deprecated)] // superseded by 0.5, still served
pub const TASK_EXTERNAL_CREDENTIALS_ISSUE_0_4: &str = spec_uri!(
    core,
    vti_specs::external::credentials::issue::v0_4::Payload,
    "https://trusttasks.org/spec/external/credentials/issue/0.4"
);

/// `external/credentials/issue/0.5` — 0.4's request plus a required `sealingKey`, a fresh ML-KEM-1024 encapsulation key the caller makes for this request alone; the answer is sealed with the post-quantum sealed transfer v3 to that key and to nothing else, never to a key of the caller's DID document. The custodian refuses a key that is not a valid ML-KEM-1024 encapsulation key (`sealingKeyInvalid`) before anything else.
pub const TASK_EXTERNAL_CREDENTIALS_ISSUE_0_5: &str = spec_uri!(
    core,
    vti_specs::external::credentials::issue::v0_5::Payload,
    "https://trusttasks.org/spec/external/credentials/issue/0.5"
);

// ─── Hidden-vetting PCS engine (`vta/pcs/*`, trust-tasks-tf #756) ──────────
// The VTA holds its principal's PCS keys and runs every member-side
// hidden-vetting operation; the client carries messages and never holds a key.
// Design: openvtc `vetting-hidden-vetters-pcs.md` §13 C7; docs/02-vta/pcs-engine.md.

/// `vta/pcs/applications/create/0.1` — start a hidden-vetting application: a fresh PCS key in the VTA, and the identifier vetters attest to.
pub const TASK_VTA_PCS_APPLICATIONS_CREATE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::applications::create::v0_1::Payload,
    "https://trusttasks.org/spec/vta/pcs/applications/create/0.1"
);

/// `vta/pcs/applications/show/0.1` — read an application back, never its key.
pub const TASK_VTA_PCS_APPLICATIONS_SHOW_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::applications::show::v0_1::Payload,
    "https://trusttasks.org/spec/vta/pcs/applications/show/0.1"
);

/// `vta/pcs/applications/delete/0.1` — forget an application, its key and its attestations.
pub const TASK_VTA_PCS_APPLICATIONS_DELETE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::applications::delete::v0_1::Payload,
    "https://trusttasks.org/spec/vta/pcs/applications/delete/0.1"
);

/// `vta/pcs/verify-attestation/0.1` — check an attestation a vetter sent, and keep it for the proof.
pub const TASK_VTA_PCS_VERIFY_ATTESTATION_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::verify_attestation::v0_1::Payload,
    "https://trusttasks.org/spec/vta/pcs/verify-attestation/0.1"
);

/// `vta/pcs/prove/0.1` — the proof a hidden-vetting join submission carries.
pub const TASK_VTA_PCS_PROVE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::prove::v0_1::Payload,
    "https://trusttasks.org/spec/vta/pcs/prove/0.1"
);

/// `vta/pcs/root-request/0.1` — a vetter's blinded enrolment request; creates the vetter's engine on first use.
pub const TASK_VTA_PCS_ROOT_REQUEST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::root_request::v0_1::Payload,
    "https://trusttasks.org/spec/vta/pcs/root-request/0.1"
);

/// `vta/pcs/root-accept/0.1` — unblind the community's answer into the vetter's class credential.
pub const TASK_VTA_PCS_ROOT_ACCEPT_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::root_accept::v0_1::Payload,
    "https://trusttasks.org/spec/vta/pcs/root-accept/0.1"
);

/// `vta/pcs/tokens/request/0.1` — one draw of a vetter's attestation-token drip.
pub const TASK_VTA_PCS_TOKENS_REQUEST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::tokens::request::v0_1::Payload,
    "https://trusttasks.org/spec/vta/pcs/tokens/request/0.1"
);

/// `vta/pcs/tokens/accept/0.1` — take the community's answer to a draw into the wallet.
pub const TASK_VTA_PCS_TOKENS_ACCEPT_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::tokens::accept::v0_1::Payload,
    "https://trusttasks.org/spec/vta/pcs/tokens/accept/0.1"
);

/// `vta/pcs/tokens/abandon/0.1` — discard a draw the community refused.
pub const TASK_VTA_PCS_TOKENS_ABANDON_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::tokens::abandon::v0_1::Payload,
    "https://trusttasks.org/spec/vta/pcs/tokens/abandon/0.1"
);

/// `vta/pcs/attest/0.1` — spend a token and attest, after the human check, for an applicant.
pub const TASK_VTA_PCS_ATTEST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::attest::v0_1::Payload,
    "https://trusttasks.org/spec/vta/pcs/attest/0.1"
);

/// `vta/pcs/vetter/show/0.1` — read a vetter engine back: labels and counts, never its key or tokens.
pub const TASK_VTA_PCS_VETTER_SHOW_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::vetter::show::v0_1::Payload,
    "https://trusttasks.org/spec/vta/pcs/vetter/show/0.1"
);

/// `vta/pcs/vetter/recover/0.1` — restore the vetter key a community bound the member to, after
/// the engine record that named it was lost or replaced.
pub const TASK_VTA_PCS_VETTER_RECOVER_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::vetter::recover::v0_1::Payload,
    "https://trusttasks.org/spec/vta/pcs/vetter/recover/0.1"
);

// ─── Voter role of the PCS engine (trust-tasks-tf #834, VTI-VOT-020 – 053) ──
// The VTA holds a voter key per election, unblinds the community's ticket and
// builds the cast; the client sends the cast itself, from its own connection.

/// `vta/pcs/voter/register/0.2` — this election's voter key and the blinded ticket request.
#[allow(deprecated)] // superseded by vta/pcs/voter/register/0.3, and still served: clients that send it keep working
pub const TASK_VTA_PCS_VOTER_REGISTER_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::voter::register::v0_2::Payload,
    "https://trusttasks.org/spec/vta/pcs/voter/register/0.2"
);

/// `vta/pcs/voter/register/0.3` — [`TASK_VTA_PCS_VOTER_REGISTER_0_2`] over the voting/_shared/0.3 manifest, whose
/// `textReleaseThreshold` may be as low as 1 (VTI-VOT-065). Still served.
#[allow(deprecated)] // superseded by vta/pcs/voter/register/0.5, and still served: clients that send it keep working
pub const TASK_VTA_PCS_VOTER_REGISTER_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::voter::register::v0_3::Payload,
    "https://trusttasks.org/spec/vta/pcs/voter/register/0.3"
);

/// `vta/pcs/voter/register/0.5` — [`TASK_VTA_PCS_VOTER_REGISTER_0_3`] over the voting/_shared/0.4 manifest, whose roll may be `credential` (VTI-VOT-025): the `ticketDocument` is a `vtc/elections/tickets/issue/0.3` request carrying, under a credential roll, the member's presentation of `membershipCredential`. The version this SDK sends.
#[allow(deprecated)] // superseded by vta/pcs/voter/register/0.6, and still served: clients that send it keep working
pub const TASK_VTA_PCS_VOTER_REGISTER_0_5: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::voter::register::v0_5::Payload,
    "https://trusttasks.org/spec/vta/pcs/voter/register/0.5"
);

/// `vta/pcs/voter/register/0.6` — [`TASK_VTA_PCS_VOTER_REGISTER_0_5`] whose manifest may be the
/// voting/_shared/0.5 one or its projection without text (VTI-VOT-011, VTI-VOT-012), and which
/// refuses a small group vote unless `smallGroupConfirmed` is true (VTI-VOT-067).
#[allow(deprecated)] // superseded by vta/pcs/voter/register/0.7, and still served: clients that send it keep working
pub const TASK_VTA_PCS_VOTER_REGISTER_0_6: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::voter::register::v0_6::Payload,
    "https://trusttasks.org/spec/vta/pcs/voter/register/0.6"
);

/// `vta/pcs/voter/register/0.7` — [`TASK_VTA_PCS_VOTER_REGISTER_0_6`] with the whole manifest only,
/// so that one whose texts were left out is never taken for it (VTI-VOT-014). The task's own DIDs
/// may have 8,192 characters; those in the manifest still 2,048.
pub const TASK_VTA_PCS_VOTER_REGISTER_0_7: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::voter::register::v0_7::Payload,
    "https://trusttasks.org/spec/vta/pcs/voter/register/0.7"
);

/// `vta/pcs/voter/read/0.2` — `vtc/elections/list` or `show`, signed as the member.
#[allow(deprecated)] // superseded by vta/pcs/voter/read/0.3, and still served: clients that send it keep working
pub const TASK_VTA_PCS_VOTER_READ_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::voter::read::v0_2::Payload,
    "https://trusttasks.org/spec/vta/pcs/voter/read/0.2"
);

/// `vta/pcs/voter/read/0.3` — [`TASK_VTA_PCS_VOTER_READ_0_2`] over the voting/_shared/0.3 manifest, whose
/// `textReleaseThreshold` may be as low as 1 (VTI-VOT-065). Signs `vtc/elections/list/0.3`
/// or `vtc/elections/show/0.3`. Still served.
#[allow(deprecated)] // superseded by vta/pcs/voter/read/0.6, and still served: clients that send it keep working
pub const TASK_VTA_PCS_VOTER_READ_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::voter::read::v0_3::Payload,
    "https://trusttasks.org/spec/vta/pcs/voter/read/0.3"
);

/// `vta/pcs/voter/read/0.6` — [`TASK_VTA_PCS_VOTER_READ_0_3`] signing `vtc/elections/list/0.5` or `vtc/elections/show/0.6`, the show carrying the member's presentation of `membershipCredential`, issued by `memberOf` (VTI-VOT-015, VTI-VOT-016). Still served, and the version this SDK sends for a `list` or `show`.
#[allow(deprecated)] // superseded by vta/pcs/voter/read/0.7, and still served: clients that send it keep working
pub const TASK_VTA_PCS_VOTER_READ_0_6: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::voter::read::v0_6::Payload,
    "https://trusttasks.org/spec/vta/pcs/voter/read/0.6"
);

/// `vta/pcs/voter/read/0.7` — [`TASK_VTA_PCS_VOTER_READ_0_6`] that also signs
/// `vtc/elections/tombstones/show/0.1`, what a community keeps of an election once its board is
/// deleted (VTI-BRD-009). The version this SDK sends for a `tombstone` read.
#[allow(deprecated)] // superseded by vta/pcs/voter/read/0.8, and still served: clients that send it keep working
pub const TASK_VTA_PCS_VOTER_READ_0_7: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::voter::read::v0_7::Payload,
    "https://trusttasks.org/spec/vta/pcs/voter/read/0.7"
);

/// `vta/pcs/voter/read/0.8` — [`TASK_VTA_PCS_VOTER_READ_0_7`] whose `show` is
/// `vtc/elections/show/0.8`.
#[allow(deprecated)] // superseded by vta/pcs/voter/read/0.9, and still served
pub const TASK_VTA_PCS_VOTER_READ_0_8: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::voter::read::v0_8::Payload,
    "https://trusttasks.org/spec/vta/pcs/voter/read/0.8"
);

/// `vta/pcs/voter/read/0.9` — [`TASK_VTA_PCS_VOTER_READ_0_8`] whose `show` is
/// `vtc/elections/show/0.9`, the first that can answer a small group vote (VTI-VOT-067).
pub const TASK_VTA_PCS_VOTER_READ_0_9: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::voter::read::v0_9::Payload,
    "https://trusttasks.org/spec/vta/pcs/voter/read/0.9"
);

/// `vta/pcs/member/enrol-request/0.1` — blinded requests for the community's event classes,
/// as a `vtc/events/classes/enrol` request signed as the member (VTI-EVT-212). Superseded by
/// 0.2, still served.
#[allow(deprecated)]
pub const TASK_VTA_PCS_MEMBER_ENROL_REQUEST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::member::enrol_request::v0_1::Payload,
    "https://trusttasks.org/spec/vta/pcs/member/enrol-request/0.1"
);

/// `vta/pcs/member/enrol-request/0.2` — as 0.1, or given `form` the blinded request for an
/// anonymous feedback form's class, as a `vtc/events/feedback/enrol` request (VTI-EVT-295).
pub const TASK_VTA_PCS_MEMBER_ENROL_REQUEST_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::member::enrol_request::v0_2::Payload,
    "https://trusttasks.org/spec/vta/pcs/member/enrol-request/0.2"
);

/// `vta/pcs/member/enrol-accept/0.1` — unblind the community's answer into class credentials.
/// Superseded by 0.2, still served.
#[allow(deprecated)]
pub const TASK_VTA_PCS_MEMBER_ENROL_ACCEPT_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::member::enrol_accept::v0_1::Payload,
    "https://trusttasks.org/spec/vta/pcs/member/enrol-accept/0.1"
);

/// `vta/pcs/member/enrol-accept/0.2` — as 0.1, or the answer to `vtc/events/feedback/enrol`:
/// a feedback form's credential, kept until the form closes (VTI-EVT-295).
pub const TASK_VTA_PCS_MEMBER_ENROL_ACCEPT_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::member::enrol_accept::v0_2::Payload,
    "https://trusttasks.org/spec/vta/pcs/member/enrol-accept/0.2"
);

/// `vta/pcs/member/attest/0.1` — an anonymous or persona events document, with its attestation
/// to the event's identity (VTI-EVT-213 – 215, 230). Superseded by 0.2, still served.
#[allow(deprecated)]
pub const TASK_VTA_PCS_MEMBER_ATTEST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::member::attest::v0_1::Payload,
    "https://trusttasks.org/spec/vta/pcs/member/attest/0.1"
);

/// `vta/pcs/member/attest/0.2` — as 0.1, and the attestation for a post to an anonymous
/// event's board (VTI-EVT-253).
pub const TASK_VTA_PCS_MEMBER_ATTEST_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::member::attest::v0_2::Payload,
    "https://trusttasks.org/spec/vta/pcs/member/attest/0.2"
);

/// `vta/pcs/voter/accept/0.1` — unblind the community's answer into the ticket.
pub const TASK_VTA_PCS_VOTER_ACCEPT_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::voter::accept::v0_1::Payload,
    "https://trusttasks.org/spec/vta/pcs/voter/accept/0.1"
);

/// `vta/pcs/vote/0.2` — validate a ballot and build the signed cast document.
#[allow(deprecated)] // superseded by vta/pcs/vote/0.3, and still served: clients that send it keep working
pub const TASK_VTA_PCS_VOTE_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::vote::v0_2::Payload,
    "https://trusttasks.org/spec/vta/pcs/vote/0.2"
);

/// `vta/pcs/vote/0.3` — [`TASK_VTA_PCS_VOTE_0_2`] over the voting/_shared/0.3 manifest, whose
/// `textReleaseThreshold` may be as low as 1 (VTI-VOT-065). Still served.
#[allow(deprecated)] // superseded by vta/pcs/vote/0.4, and still served: clients that send it keep working
pub const TASK_VTA_PCS_VOTE_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::vote::v0_3::Payload,
    "https://trusttasks.org/spec/vta/pcs/vote/0.3"
);

/// `vta/pcs/vote/0.4` — [`TASK_VTA_PCS_VOTE_0_3`] over the voting/_shared/0.4 manifest, whose roll may be `credential` (VTI-VOT-025). The version this SDK sends.
#[allow(deprecated)] // superseded by vta/pcs/vote/0.6, and still served: clients that send it keep working
pub const TASK_VTA_PCS_VOTE_0_4: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::vote::v0_4::Payload,
    "https://trusttasks.org/spec/vta/pcs/vote/0.4"
);

/// `vta/pcs/vote/0.6` — [`TASK_VTA_PCS_VOTE_0_4`] over the voting/_shared/0.5 manifest or its
/// projection, building a `voting/ballot/cast/0.2` request, whose receipt carries the board entry
/// a committed cast is checked by (VTI-VOT-061).
#[allow(deprecated)] // superseded by vta/pcs/vote/0.7, and still served: clients that send it keep working
pub const TASK_VTA_PCS_VOTE_0_6: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::vote::v0_6::Payload,
    "https://trusttasks.org/spec/vta/pcs/vote/0.6"
);

/// `vta/pcs/vote/0.7` — [`TASK_VTA_PCS_VOTE_0_6`] with the whole manifest only (VTI-VOT-014). The
/// task's own DIDs may have 8,192 characters; those in the manifest still 2,048.
pub const TASK_VTA_PCS_VOTE_0_7: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::vote::v0_7::Payload,
    "https://trusttasks.org/spec/vta/pcs/vote/0.7"
);

/// `vta/pcs/voter/receipt/0.1` — keep a cast's receipt and check its inclusion.
#[allow(deprecated)] // superseded by vta/pcs/voter/receipt/0.2, and still served: clients that send it keep working
pub const TASK_VTA_PCS_VOTER_RECEIPT_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::voter::receipt::v0_1::Payload,
    "https://trusttasks.org/spec/vta/pcs/voter/receipt/0.1"
);

/// `vta/pcs/voter/receipt/0.2` — [`TASK_VTA_PCS_VOTER_RECEIPT_0_1`] that also recognises a
/// committed cast by its board `entry` and, after close, checks its `reveal` (VTI-VOT-053,
/// VTI-VOT-061).
pub const TASK_VTA_PCS_VOTER_RECEIPT_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::voter::receipt::v0_2::Payload,
    "https://trusttasks.org/spec/vta/pcs/voter/receipt/0.2"
);

/// `vta/pcs/voter/receipts/list/0.1` — the receipts kept for an election and its ballot box, to
/// check each against the head the community kept at close (VTI-VOT-053).
pub const TASK_VTA_PCS_VOTER_RECEIPTS_LIST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::voter::receipts::list::v0_1::Payload,
    "https://trusttasks.org/spec/vta/pcs/voter/receipts/list/0.1"
);

// ─── The encrypted levels (trust-tasks-tf #845, VTI-VOT-060 – 064) ──────────
// The voter's sealed or tallied-encrypted cast, and the trustee role: the VTA
// holds a trustee's transport key and key share and signs the trustee's
// documents to the ballot box; the client carries them.

/// `vta/pcs/vote-encrypted/0.3` — a sealed or tallied-encrypted cast document.
#[allow(deprecated)] // superseded by vta/pcs/vote-encrypted/0.4, and still served: clients that send it keep working
pub const TASK_VTA_PCS_VOTE_ENCRYPTED_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::vote_encrypted::v0_3::Payload,
    "https://trusttasks.org/spec/vta/pcs/vote-encrypted/0.3"
);

/// `vta/pcs/vote-encrypted/0.4` — [`TASK_VTA_PCS_VOTE_ENCRYPTED_0_3`] over the voting/_shared/0.3 manifest, whose
/// `textReleaseThreshold` may be as low as 1 (VTI-VOT-065). Still served.
#[allow(deprecated)] // superseded by vta/pcs/vote-encrypted/0.5, and still served: clients that send it keep working
pub const TASK_VTA_PCS_VOTE_ENCRYPTED_0_4: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::vote_encrypted::v0_4::Payload,
    "https://trusttasks.org/spec/vta/pcs/vote-encrypted/0.4"
);

/// `vta/pcs/vote-encrypted/0.5` — [`TASK_VTA_PCS_VOTE_ENCRYPTED_0_4`] over the voting/_shared/0.4 manifest, whose roll may be `credential` (VTI-VOT-025). The version this SDK sends.
#[allow(deprecated)] // superseded by vta/pcs/vote-encrypted/0.6, and still served: clients that send it keep working
pub const TASK_VTA_PCS_VOTE_ENCRYPTED_0_5: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::vote_encrypted::v0_5::Payload,
    "https://trusttasks.org/spec/vta/pcs/vote-encrypted/0.5"
);

/// `vta/pcs/vote-encrypted/0.6` — [`TASK_VTA_PCS_VOTE_ENCRYPTED_0_5`] over the voting/_shared/0.5
/// manifest or its projection.
#[allow(deprecated)] // superseded by vta/pcs/vote-encrypted/0.7, and still served: clients that send it keep working
pub const TASK_VTA_PCS_VOTE_ENCRYPTED_0_6: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::vote_encrypted::v0_6::Payload,
    "https://trusttasks.org/spec/vta/pcs/vote-encrypted/0.6"
);

/// `vta/pcs/vote-encrypted/0.7` — [`TASK_VTA_PCS_VOTE_ENCRYPTED_0_6`] with the whole manifest
/// only, so that one whose texts were left out is never taken for it (VTI-VOT-014). The task's own
/// DIDs may have 8,192 characters; those in the manifest still 2,048.
pub const TASK_VTA_PCS_VOTE_ENCRYPTED_0_7: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::vote_encrypted::v0_7::Payload,
    "https://trusttasks.org/spec/vta/pcs/vote-encrypted/0.7"
);

/// `vta/pcs/trustee/enrol/0.2` — the trustee's transport key and its enrolment, signed as it.
#[allow(deprecated)] // superseded by vta/pcs/trustee/enrol/0.3, and still served: clients that send it keep working
pub const TASK_VTA_PCS_TRUSTEE_ENROL_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::enrol::v0_2::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/enrol/0.2"
);

/// `vta/pcs/trustee/enrol/0.3` — [`TASK_VTA_PCS_TRUSTEE_ENROL_0_2`] over the voting/_shared/0.3 manifest, whose
/// `textReleaseThreshold` may be as low as 1 (VTI-VOT-065). Still served.
#[allow(deprecated)] // superseded by vta/pcs/trustee/enrol/0.4, and still served: clients that send it keep working
pub const TASK_VTA_PCS_TRUSTEE_ENROL_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::enrol::v0_3::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/enrol/0.3"
);

/// `vta/pcs/trustee/enrol/0.4` — [`TASK_VTA_PCS_TRUSTEE_ENROL_0_3`] over the voting/_shared/0.4 manifest, whose roll may be `credential` (VTI-VOT-025). The version this SDK sends.
#[allow(deprecated)] // superseded by vta/pcs/trustee/enrol/0.5, and still served: clients that send it keep working
pub const TASK_VTA_PCS_TRUSTEE_ENROL_0_4: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::enrol::v0_4::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/enrol/0.4"
);

/// `vta/pcs/trustee/enrol/0.5` — [`TASK_VTA_PCS_TRUSTEE_ENROL_0_4`] which records the rules the
/// election runs under, from `crowdFloor` and `manifestDigest` (VTI-VOT-066).
pub const TASK_VTA_PCS_TRUSTEE_ENROL_0_5: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::enrol::v0_5::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/enrol/0.5"
);

/// `vta/pcs/trustee/deal/0.3` — the trustee's dealing, signed as it.
#[allow(deprecated)] // superseded by vta/pcs/trustee/deal/0.4, and still served: clients that send it keep working
pub const TASK_VTA_PCS_TRUSTEE_DEAL_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::deal::v0_3::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/deal/0.3"
);

/// `vta/pcs/trustee/deal/0.4` — [`TASK_VTA_PCS_TRUSTEE_DEAL_0_3`] over the voting/_shared/0.3 manifest, whose
/// `textReleaseThreshold` may be as low as 1 (VTI-VOT-065). Still served.
#[allow(deprecated)] // superseded by vta/pcs/trustee/deal/0.5, and still served: clients that send it keep working
pub const TASK_VTA_PCS_TRUSTEE_DEAL_0_4: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::deal::v0_4::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/deal/0.4"
);

/// `vta/pcs/trustee/deal/0.5` — [`TASK_VTA_PCS_TRUSTEE_DEAL_0_4`] over the voting/_shared/0.4 manifest, whose roll may be `credential` (VTI-VOT-025). The version this SDK sends.
#[allow(deprecated)] // superseded by vta/pcs/trustee/deal/0.6, and still served: clients that send it keep working
pub const TASK_VTA_PCS_TRUSTEE_DEAL_0_5: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::deal::v0_5::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/deal/0.5"
);

/// `vta/pcs/trustee/deal/0.6` — [`TASK_VTA_PCS_TRUSTEE_DEAL_0_5`] over the voting/_shared/0.5
/// manifest or its projection.
pub const TASK_VTA_PCS_TRUSTEE_DEAL_0_6: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::deal::v0_6::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/deal/0.6"
);

/// `vta/pcs/trustee/keys/0.3` — check the shares dealt, confirm, and keep the key share.
#[allow(deprecated)] // superseded by vta/pcs/trustee/keys/0.4, and still served: clients that send it keep working
pub const TASK_VTA_PCS_TRUSTEE_KEYS_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::keys::v0_3::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/keys/0.3"
);

/// `vta/pcs/trustee/keys/0.4` — [`TASK_VTA_PCS_TRUSTEE_KEYS_0_3`] over the voting/_shared/0.3 manifest, whose
/// `textReleaseThreshold` may be as low as 1 (VTI-VOT-065). Still served.
#[allow(deprecated)] // superseded by vta/pcs/trustee/keys/0.5, and still served: clients that send it keep working
pub const TASK_VTA_PCS_TRUSTEE_KEYS_0_4: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::keys::v0_4::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/keys/0.4"
);

/// `vta/pcs/trustee/keys/0.5` — [`TASK_VTA_PCS_TRUSTEE_KEYS_0_4`] over the voting/_shared/0.4 manifest, whose roll may be `credential` (VTI-VOT-025). The version this SDK sends.
#[allow(deprecated)] // superseded by vta/pcs/trustee/keys/0.6, and still served: clients that send it keep working
pub const TASK_VTA_PCS_TRUSTEE_KEYS_0_5: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::keys::v0_5::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/keys/0.5"
);

/// `vta/pcs/trustee/keys/0.6` — [`TASK_VTA_PCS_TRUSTEE_KEYS_0_5`] over the voting/_shared/0.5
/// manifest or its projection.
pub const TASK_VTA_PCS_TRUSTEE_KEYS_0_6: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::keys::v0_6::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/keys/0.6"
);

/// `vta/pcs/trustee/justify/0.3` — answer a complaint with the share that was dealt.
#[allow(deprecated)] // superseded by vta/pcs/trustee/justify/0.4, and still served: clients that send it keep working
pub const TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::justify::v0_3::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/justify/0.3"
);

/// `vta/pcs/trustee/justify/0.4` — [`TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_3`] over the voting/_shared/0.3 manifest, whose
/// `textReleaseThreshold` may be as low as 1 (VTI-VOT-065). Still served.
#[allow(deprecated)] // superseded by vta/pcs/trustee/justify/0.5, and still served: clients that send it keep working
pub const TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_4: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::justify::v0_4::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/justify/0.4"
);

/// `vta/pcs/trustee/justify/0.5` — [`TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_4`] over the voting/_shared/0.4 manifest, whose roll may be `credential` (VTI-VOT-025). The version this SDK sends.
#[allow(deprecated)] // superseded by vta/pcs/trustee/justify/0.6, and still served: clients that send it keep working
pub const TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_5: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::justify::v0_5::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/justify/0.5"
);

/// `vta/pcs/trustee/justify/0.6` — [`TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_5`] over the
/// voting/_shared/0.5 manifest or its projection.
pub const TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_6: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::justify::v0_6::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/justify/0.6"
);

/// `vta/pcs/trustee/decrypt/0.1` — the trustee's partial decryptions, signed as it.
#[allow(deprecated)] // superseded by vta/pcs/trustee/decrypt/0.3, and still served: clients that send it keep working
pub const TASK_VTA_PCS_TRUSTEE_DECRYPT_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::decrypt::v0_2::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/decrypt/0.2"
);

/// `vta/pcs/trustee/decrypt/0.3` — [`TASK_VTA_PCS_TRUSTEE_DECRYPT_0_2`] which decrypts only with
/// the community's signed `ticketCount`, at or above the crowd floor, and at or above the text
/// threshold where it applies (VTI-VOT-065, VTI-VOT-066).
pub const TASK_VTA_PCS_TRUSTEE_DECRYPT_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::decrypt::v0_3::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/decrypt/0.3"
);

/// `vta/pcs/trustee/read/0.2` — `voting/trustees/status` or `voting/election/show`, signed as
/// the trustee.
#[allow(deprecated)] // superseded by vta/pcs/trustee/read/0.3, and still served: clients that send it keep working
pub const TASK_VTA_PCS_TRUSTEE_READ_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::read::v0_2::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/read/0.2"
);

/// `vta/pcs/trustee/read/0.3` — [`TASK_VTA_PCS_TRUSTEE_READ_0_2`] over the voting/_shared/0.3 manifest, whose
/// `textReleaseThreshold` may be as low as 1 (VTI-VOT-065). Signs
/// `voting/trustees/status/0.1` or `voting/election/show/0.3`. Still served.
#[allow(deprecated)] // superseded by vta/pcs/trustee/read/0.4, and still served: clients that send it keep working
pub const TASK_VTA_PCS_TRUSTEE_READ_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::read::v0_3::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/read/0.3"
);

/// `vta/pcs/trustee/read/0.4` — [`TASK_VTA_PCS_TRUSTEE_READ_0_3`] signing `voting/trustees/status/0.1` or `voting/election/show/0.4`, whose manifest may carry a `credential` roll (VTI-VOT-025). The version this SDK sends.
#[allow(deprecated)] // superseded by vta/pcs/trustee/read/0.5, and still served: clients that send it keep working
pub const TASK_VTA_PCS_TRUSTEE_READ_0_4: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::read::v0_4::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/read/0.4"
);

/// `vta/pcs/trustee/read/0.5` — [`TASK_VTA_PCS_TRUSTEE_READ_0_4`] signing
/// `voting/trustees/status/0.2` or `voting/election/show/0.5`.
pub const TASK_VTA_PCS_TRUSTEE_READ_0_5: &str = spec_uri!(
    vta,
    vti_specs::vta::pcs::trustee::read::v0_5::Payload,
    "https://trusttasks.org/spec/vta/pcs/trustee/read/0.5"
);

// ─── Witnessed party (`vta/witness/*/0.2`, trust-tasks-tf #779, #799) ──────
// The VTA is the participating party of a `witness/session` for its principal:
// it builds and signs every document as the relationship DID, and verifies and
// stores what the witness returns. The client carries the documents; the VTA
// never contacts the witness. The 0.1 versions are retired. Docs:
// docs/02-vta/witness-party.md.

/// `vta/witness/open/0.2` — check custody and the credentials, open a session record, and return the `witness/session/0.2` document signed as the relationship DID.
pub const TASK_VTA_WITNESS_OPEN_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::witness::open::v0_2::Payload,
    "https://trusttasks.org/spec/vta/witness/open/0.2"
);

/// `vta/witness/present/0.2` — verify the witness's session answer, build the presentations, and return the signed `witness/session/submit/0.2` document, the member presentation in its `memberPresentation`.
pub const TASK_VTA_WITNESS_PRESENT_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::witness::present::v0_2::Payload,
    "https://trusttasks.org/spec/vta/witness/present/0.2"
);

/// `vta/witness/accept/0.2` — verify the Verifiable Witness Credential the witness returned and store it with its evidence.
pub const TASK_VTA_WITNESS_ACCEPT_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::witness::accept::v0_2::Payload,
    "https://trusttasks.org/spec/vta/witness/accept/0.2"
);

/// `vta/witness/list/0.2` — read back the stored Verifiable Witness Credentials, each with its outcome evidence exactly as stored; paged by `limit` and `nextCursor`.
pub const TASK_VTA_WITNESS_LIST_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::witness::list::v0_2::Payload,
    "https://trusttasks.org/spec/vta/witness/list/0.2"
);

// ─── Notifications (`notifications/*`, `vta/notifications/*`, VTI-NTF-001 – 063) ──
// An originator tells a DID that a thing exists which it, or the parties it
// stands for, may take part in (`notify`); a party that stands for others passes
// the originator's signed document on unchanged (`relay`). A VTA holds what it
// accepts per trust context and serves its principal's clients `list` / `show` /
// `dismiss`, and takes what a client received for a persona DID by `deposit`.
// trust-tasks-tf #1012, #1017. Docs: docs/02-vta/notifications.md.

/// `notifications/notify/0.1` — an originator's signed notification, addressed to one DID: where a thing is held, how to open it, whom it concerns.
pub const TASK_NOTIFICATIONS_NOTIFY_0_1: &str = spec_uri!(
    core,
    vti_specs::notifications::notify::v0_1::Payload,
    "https://trusttasks.org/spec/notifications/notify/0.1"
);

/// `notifications/relay/0.1` — a relayer passes a notification it was addressed to on to one party it stands for, carrying the received document whole.
pub const TASK_NOTIFICATIONS_RELAY_0_1: &str = spec_uri!(
    core,
    vti_specs::notifications::relay::v0_1::Payload,
    "https://trusttasks.org/spec/notifications/relay/0.1"
);

// ─── The member's calendar (`vta/calendar/*`, VTI-CAL-001 – 071) ───

#[allow(deprecated)] // still served beside 0.3
/// `vta/calendar/list/0.1` — the principal's calendar across every trust context the caller has standing in: events they registered for (`mine`) and events they hold only a notification of (`notified`).
pub const TASK_VTA_CALENDAR_LIST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::list::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/list/0.1"
);

/// `vta/calendar/list/0.3` — the principal's calendar across the trust contexts the caller has standing in, with the events the principal hosts, events a person invited them to, and their action items.
#[allow(deprecated)] // 0.3 is still served beside 0.4
pub const TASK_VTA_CALENDAR_LIST_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::list::v0_3::Payload,
    "https://trusttasks.org/spec/vta/calendar/list/0.3"
);

/// `vta/calendar/sync/0.1` — read the principal's communities now, as the membership identifier held at each, where the context's setting allows.
pub const TASK_VTA_CALENDAR_SYNC_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::sync::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/sync/0.1"
);

/// `vta/calendar/settings/show/0.1` — one trust context's calendar settings.
pub const TASK_VTA_CALENDAR_SETTINGS_SHOW_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::settings::show::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/settings/show/0.1"
);

/// `vta/calendar/settings/update/0.1` — change one trust context's calendar settings: sync, default reminders, quiet hours.
pub const TASK_VTA_CALENDAR_SETTINGS_UPDATE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::settings::update::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/settings/update/0.1"
);

/// `vta/calendar/alerts/set/0.1` — the principal's own reminders for one event.
pub const TASK_VTA_CALENDAR_ALERTS_SET_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::alerts::set::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/alerts/set/0.1"
);

/// `vta/calendar/alerts/clear/0.1` — drop the principal's own reminders for one event.
pub const TASK_VTA_CALENDAR_ALERTS_CLEAR_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::alerts::clear::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/alerts/clear/0.1"
);

/// `vta/calendar/feeds/create/0.1` — a private iCalendar feed for a calendar application; its address is returned once.
pub const TASK_VTA_CALENDAR_FEEDS_CREATE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::feeds::create::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/feeds/create/0.1"
);

/// `vta/calendar/feeds/list/0.1` — the calendar feeds, never with an address.
pub const TASK_VTA_CALENDAR_FEEDS_LIST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::feeds::list::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/feeds/list/0.1"
);

/// `vta/calendar/feeds/revoke/0.1` — end a calendar feed at once.
pub const TASK_VTA_CALENDAR_FEEDS_REVOKE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::feeds::revoke::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/feeds/revoke/0.1"
);

/// `vta/calendar/export/0.1` — the principal's events as iCalendar, and the receipts kept.
pub const TASK_VTA_CALENDAR_EXPORT_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::export::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/export/0.1"
);

/// `vta/calendar/receipts/list/0.1` — the communities' signed replies kept for the principal, as received.
pub const TASK_VTA_CALENDAR_RECEIPTS_LIST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::receipts::list::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/receipts/list/0.1"
);

/// `vta/calendar/receipts/deposit/0.1` — a client hands over a community's signed reply about a registration, exactly as received.
pub const TASK_VTA_CALENDAR_RECEIPTS_DEPOSIT_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::receipts::deposit::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/receipts/deposit/0.1"
);

/// `vta/calendar/busy/share/0.1` — the principal's choice to share busy times with one booking page.
pub const TASK_VTA_CALENDAR_BUSY_SHARE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::busy::share::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/busy/share/0.1"
);

/// `vta/calendar/list/0.4` — the principal's calendar, with the sessions on their personal agenda (VTI-CAL-082).
pub const TASK_VTA_CALENDAR_LIST_0_4: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::list::v0_4::Payload,
    "https://trusttasks.org/spec/vta/calendar/list/0.4"
);

/// `vta/calendar/agenda/add/0.1` — put a session of an event the principal is going to on their personal agenda, held by the VTA alone (VTI-CAL-080, 081, 083).
pub const TASK_VTA_CALENDAR_AGENDA_ADD_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::agenda::add::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/agenda/add/0.1"
);

/// `vta/calendar/agenda/remove/0.1` — take a session off the principal's personal agenda, releasing a held seat unless asked to keep it (VTI-CAL-083).
pub const TASK_VTA_CALENDAR_AGENDA_REMOVE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::agenda::remove::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/agenda/remove/0.1"
);

/// `vta/calendar/agenda/list/0.1` — the sessions on the principal's personal agenda in one context; sends nothing to any community.
pub const TASK_VTA_CALENDAR_AGENDA_LIST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::agenda::list::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/agenda/list/0.1"
);

/// `vta/calendar/connectors/create/0.1` — connect the principal's calendar to a provider calendar (Google, Microsoft or CalDAV), choosing what is written per community and whether free/busy is read back (VTI-CAL-100 – 118).
#[allow(deprecated)] // superseded by 0.2, still served (the browser plugin sends 0.1)
pub const TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::connectors::create::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/connectors/create/0.1"
);

/// `vta/calendar/connectors/authorize/complete/0.1` — relay the authorization code a provider redirected the principal's browser back with; the VTA redeems it with the PKCE verifier only it holds (VTI-CAL-101, 102).
pub const TASK_VTA_CALENDAR_CONNECTORS_AUTHORIZE_COMPLETE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::connectors::authorize::complete::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/connectors/authorize/complete/0.1"
);

/// `vta/calendar/connectors/list/0.1` — the principal's calendar connectors the caller may see; never a credential.
#[allow(deprecated)] // superseded by 0.2, still served (the browser plugin sends 0.1)
pub const TASK_VTA_CALENDAR_CONNECTORS_LIST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::connectors::list::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/connectors/list/0.1"
);

/// `vta/calendar/connectors/show/0.1` — one calendar connector; never a credential.
#[allow(deprecated)] // superseded by 0.2, still served (the browser plugin sends 0.1)
pub const TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::connectors::show::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/connectors/show/0.1"
);

/// `vta/calendar/connectors/update/0.1` — change a connector's label, write modes or free/busy choice, ask for a new grant, or replace a CalDAV password.
#[allow(deprecated)] // superseded by 0.2, still served (the browser plugin sends 0.1)
pub const TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::connectors::update::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/connectors/update/0.1"
);

/// `vta/calendar/connectors/create/0.2` — connect the principal's calendar: Google, Microsoft (an authorization code or a device code), CalDAV, or busy read from a private iCalendar address (VTI-CAL-100 – 126).
#[allow(deprecated)] // superseded by 0.3, still served
pub const TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::connectors::create::v0_2::Payload,
    "https://trusttasks.org/spec/vta/calendar/connectors/create/0.2"
);

/// `vta/calendar/connectors/list/0.2` — the principal's calendar connectors the caller may see, with the way each was signed in; never a credential.
#[allow(deprecated)] // superseded by 0.3, still served
pub const TASK_VTA_CALENDAR_CONNECTORS_LIST_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::connectors::list::v0_2::Payload,
    "https://trusttasks.org/spec/vta/calendar/connectors/list/0.2"
);

/// `vta/calendar/connectors/show/0.2` — one calendar connector; never a credential.
#[allow(deprecated)] // superseded by 0.3, still served
pub const TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::connectors::show::v0_2::Payload,
    "https://trusttasks.org/spec/vta/calendar/connectors/show/0.2"
);

/// `vta/calendar/connectors/update/0.2` — change a connector, ask for a new grant by either flow, or replace a CalDAV password or an iCalendar address.
#[allow(deprecated)] // superseded by 0.3, still served
pub const TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::connectors::update::v0_2::Payload,
    "https://trusttasks.org/spec/vta/calendar/connectors/update/0.2"
);

/// `vta/calendar/connectors/providers/list/0.1` — the providers this VTA offers and the ways in to each, so a client offers only what can be completed (VTI-CAL-119, 125); never a client id or secret.
#[allow(deprecated)] // superseded by 0.2, still served
pub const TASK_VTA_CALENDAR_CONNECTORS_PROVIDERS_LIST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::connectors::providers::list::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/connectors/providers/list/0.1"
);

/// `vta/calendar/connectors/remove/0.1` — remove a connector: the VTA deletes the calendar it created at the provider, revokes the grant where it can and erases the credential (VTI-CAL-116).
#[allow(deprecated)] // superseded by 0.2, still served (the browser plugin sends 0.1)
pub const TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::connectors::remove::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/connectors/remove/0.1"
);

/// `vta/calendar/connectors/remove/0.2` — remove a connector of any kind, an `icsBusy` one included, answered in the 0.2 connector shape; also closes an open device authorization (VTI-CAL-116, 122).
#[allow(deprecated)] // superseded by 0.3, still served
pub const TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::connectors::remove::v0_2::Payload,
    "https://trusttasks.org/spec/vta/calendar/connectors/remove/0.2"
);

/// `vta/calendar/connectors/create/0.3` — connect the principal's calendar once for several trust contexts: a calendar of its own at the provider for each context written (VTI-CAL-127 – 131).
pub const TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::connectors::create::v0_3::Payload,
    "https://trusttasks.org/spec/vta/calendar/connectors/create/0.3"
);

/// `vta/calendar/connectors/list/0.3` — the principal's calendar connectors the caller may see, each once however many contexts it serves, with each context's calendar (VTI-CAL-130).
pub const TASK_VTA_CALENDAR_CONNECTORS_LIST_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::connectors::list::v0_3::Payload,
    "https://trusttasks.org/spec/vta/calendar/connectors/list/0.3"
);

/// `vta/calendar/connectors/show/0.3` — one calendar connector with each context's calendar; never a credential.
pub const TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::connectors::show::v0_3::Payload,
    "https://trusttasks.org/spec/vta/calendar/connectors/show/0.3"
);

/// `vta/calendar/connectors/update/0.3` — change a connector, a context added getting its own calendar and one dropped having its calendar deleted (VTI-CAL-127 – 129).
pub const TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::connectors::update::v0_3::Payload,
    "https://trusttasks.org/spec/vta/calendar/connectors/update/0.3"
);

/// `vta/calendar/connectors/remove/0.3` — remove a connector and every context's calendar it made, unless kept (VTI-CAL-116, 129).
pub const TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_3: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::connectors::remove::v0_3::Payload,
    "https://trusttasks.org/spec/vta/calendar/connectors/remove/0.3"
);

/// `vta/calendar/connectors/providers/list/0.2` — the providers this VTA offers, and for what it does not offer the precise reason (VTI-CAL-125, 132); never a client id or secret.
pub const TASK_VTA_CALENDAR_CONNECTORS_PROVIDERS_LIST_0_2: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::connectors::providers::list::v0_2::Payload,
    "https://trusttasks.org/spec/vta/calendar/connectors/providers/list/0.2"
);

/// `vta/calendar/polls/settings/set/0.1` — the principal's choice to let the VTA answer one community's scheduling polls from their calendar (VTI-CAL-062).
pub const TASK_VTA_CALENDAR_POLLS_SETTINGS_SET_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::polls::settings::set::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/polls/settings/set/0.1"
);

/// `vta/calendar/polls/settings/show/0.1` — the communities whose scheduling polls the VTA answers for the principal, in one context.
pub const TASK_VTA_CALENDAR_POLLS_SETTINGS_SHOW_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::calendar::polls::settings::show::v0_1::Payload,
    "https://trusttasks.org/spec/vta/calendar/polls/settings/show/0.1"
);

/// `vta/events/create/0.1` — a client creates a draft event the VTA holds for its principal under one of the principal's persona identifiers, outside any community.
pub const TASK_VTA_EVENTS_CREATE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::events::create::v0_1::Payload,
    "https://trusttasks.org/spec/vta/events/create/0.1"
);

/// `vta/events/update/0.1` — a client changes an event its VTA holds for the principal.
pub const TASK_VTA_EVENTS_UPDATE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::events::update::v0_1::Payload,
    "https://trusttasks.org/spec/vta/events/update/0.1"
);

/// `vta/events/publish/0.1` — a client publishes a draft event its VTA holds, fixing its roster setting.
pub const TASK_VTA_EVENTS_PUBLISH_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::events::publish::v0_1::Payload,
    "https://trusttasks.org/spec/vta/events/publish/0.1"
);

/// `vta/events/cancel/0.1` — a client cancels a published event its VTA holds, keeping it and its registrations.
pub const TASK_VTA_EVENTS_CANCEL_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::events::cancel::v0_1::Payload,
    "https://trusttasks.org/spec/vta/events/cancel/0.1"
);

/// `vta/events/delete/0.1` — a client deletes a draft event its VTA holds.
pub const TASK_VTA_EVENTS_DELETE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::events::delete::v0_1::Payload,
    "https://trusttasks.org/spec/vta/events/delete/0.1"
);

/// `vta/events/list/0.1` — the events a VTA holds for its principal in the contexts the caller has standing in, without access details.
pub const TASK_VTA_EVENTS_LIST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::events::list::v0_1::Payload,
    "https://trusttasks.org/spec/vta/events/list/0.1"
);

/// `vta/events/show/0.1` — one event a VTA holds, with its access details and invitations.
pub const TASK_VTA_EVENTS_SHOW_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::events::show::v0_1::Payload,
    "https://trusttasks.org/spec/vta/events/show/0.1"
);

/// `vta/events/invitations/send/0.1` — a client invites contacts of an event's host; the VTA records each invitation and sends an event notification as the host.
pub const TASK_VTA_EVENTS_INVITATIONS_SEND_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::events::invitations::send::v0_1::Payload,
    "https://trusttasks.org/spec/vta/events/invitations/send/0.1"
);

/// `vta/events/invitations/revoke/0.1` — a client revokes an invitation, withdrawing its notification.
pub const TASK_VTA_EVENTS_INVITATIONS_REVOKE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::events::invitations::revoke::v0_1::Payload,
    "https://trusttasks.org/spec/vta/events/invitations/revoke/0.1"
);

/// `vta/events/registrations/list/0.1` — the registrations of an event the VTA holds, with their answers.
pub const TASK_VTA_EVENTS_REGISTRATIONS_LIST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::events::registrations::list::v0_1::Payload,
    "https://trusttasks.org/spec/vta/events/registrations/list/0.1"
);

/// `vta/events/registrations/decide/0.1` — a client accepts, declines or removes a registration.
pub const TASK_VTA_EVENTS_REGISTRATIONS_DECIDE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::events::registrations::decide::v0_1::Payload,
    "https://trusttasks.org/spec/vta/events/registrations/decide/0.1"
);

/// `vta/events/invitee/show/0.1` — an invitee reads the event it was invited to, from its host.
pub const TASK_VTA_EVENTS_INVITEE_SHOW_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::events::invitee::show::v0_1::Payload,
    "https://trusttasks.org/spec/vta/events/invitee/show/0.1"
);

/// `vta/events/invitee/register/0.1` — an invitee registers for, or changes its registration for, the event it was invited to.
pub const TASK_VTA_EVENTS_INVITEE_REGISTER_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::events::invitee::register::v0_1::Payload,
    "https://trusttasks.org/spec/vta/events/invitee/register/0.1"
);

/// `vta/events/invitee/withdraw/0.1` — a registrant withdraws its registration.
pub const TASK_VTA_EVENTS_INVITEE_WITHDRAW_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::events::invitee::withdraw::v0_1::Payload,
    "https://trusttasks.org/spec/vta/events/invitee/withdraw/0.1"
);

/// `vta/events/invitee/access/show/0.1` — a registrant who is going reads the event's access details.
pub const TASK_VTA_EVENTS_INVITEE_ACCESS_SHOW_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::events::invitee::access::show::v0_1::Payload,
    "https://trusttasks.org/spec/vta/events/invitee/access/show/0.1"
);

/// `vta/events/invitee/mine/list/0.1` — an invitee's VTA reads the invited identifier's registrations at a host.
pub const TASK_VTA_EVENTS_INVITEE_MINE_LIST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::events::invitee::mine::list::v0_1::Payload,
    "https://trusttasks.org/spec/vta/events/invitee/mine/list/0.1"
);

/// `vta/events/invited/list/0.1` — the invitations the VTA holds for its principal from people hosting events (VTI-PEV-032); sends nothing to any host.
pub const TASK_VTA_EVENTS_INVITED_LIST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::events::invited::list::v0_1::Payload,
    "https://trusttasks.org/spec/vta/events/invited/list/0.1"
);

/// `vta/events/invited/show/0.1` — open an invitation: read the event from its host as the invited identifier (VTI-PEV-033, 034).
pub const TASK_VTA_EVENTS_INVITED_SHOW_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::events::invited::show::v0_1::Payload,
    "https://trusttasks.org/spec/vta/events/invited/show/0.1"
);

/// `vta/events/invited/respond/0.1` — answer an invitation (`going`, `maybe` or `withdraw`) as the invited identifier, keeping the host's reply (VTI-PEV-034, 035).
pub const TASK_VTA_EVENTS_INVITED_RESPOND_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::events::invited::respond::v0_1::Payload,
    "https://trusttasks.org/spec/vta/events/invited/respond/0.1"
);

/// `vta/findtime/create/0.1` — a request to find a time with the principal's contacts, held under a host persona (VTI-PEV-050, 051).
pub const TASK_VTA_FINDTIME_CREATE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::findtime::create::v0_1::Payload,
    "https://trusttasks.org/spec/vta/findtime/create/0.1"
);

/// `vta/findtime/show/0.1` — one request to find a time, with every invitee's answers as its voters setting allows the host (VTI-PEV-055).
pub const TASK_VTA_FINDTIME_SHOW_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::findtime::show::v0_1::Payload,
    "https://trusttasks.org/spec/vta/findtime/show/0.1"
);

/// `vta/findtime/list/0.1` — the requests to find a time held in one trust context (VTI-PEV-050).
pub const TASK_VTA_FINDTIME_LIST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::findtime::list::v0_1::Payload,
    "https://trusttasks.org/spec/vta/findtime/list/0.1"
);

/// `vta/findtime/close/0.1` — close a request to find a time, optionally making a draft event of the time chosen (VTI-PEV-056).
pub const TASK_VTA_FINDTIME_CLOSE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::findtime::close::v0_1::Payload,
    "https://trusttasks.org/spec/vta/findtime/close/0.1"
);

/// `vta/findtime/delete/0.1` — delete a request to find a time and its answers (VTI-PEV-050).
pub const TASK_VTA_FINDTIME_DELETE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::findtime::delete::v0_1::Payload,
    "https://trusttasks.org/spec/vta/findtime/delete/0.1"
);

/// `vta/findtime/invitee/show/0.1` — an invitee reads a request to find a time from its host (VTI-PEV-052, 053).
pub const TASK_VTA_FINDTIME_INVITEE_SHOW_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::findtime::invitee::show::v0_1::Payload,
    "https://trusttasks.org/spec/vta/findtime/invitee/show/0.1"
);

/// `vta/findtime/invitee/answer/0.1` — an invitee, or an invitee's agent, answers a request to find a time (VTI-PEV-052 – 054).
pub const TASK_VTA_FINDTIME_INVITEE_ANSWER_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::findtime::invitee::answer::v0_1::Payload,
    "https://trusttasks.org/spec/vta/findtime/invitee/answer/0.1"
);

/// `vta/findtime/invited/list/0.1` — the requests to find a time held for the principal, from their notifications alone; sends nothing to any host (VTI-PEV-063).
pub const TASK_VTA_FINDTIME_INVITED_LIST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::findtime::invited::list::v0_1::Payload,
    "https://trusttasks.org/spec/vta/findtime/invited/list/0.1"
);

/// `vta/findtime/invited/show/0.1` — read a held request to find a time from its host as the invited identifier (VTI-PEV-061, 063).
pub const TASK_VTA_FINDTIME_INVITED_SHOW_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::findtime::invited::show::v0_1::Payload,
    "https://trusttasks.org/spec/vta/findtime/invited/show/0.1"
);

/// `vta/findtime/invited/answer/0.1` — answer a held request to find a time as the invited identifier, stated as the principal's (VTI-PEV-063).
pub const TASK_VTA_FINDTIME_INVITED_ANSWER_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::findtime::invited::answer::v0_1::Payload,
    "https://trusttasks.org/spec/vta/findtime/invited/answer/0.1"
);

/// `vta/findtime/settings/set/0.1` — let, or stop, the VTA answering one host's requests to find a time from the calendar (VTI-PEV-060).
pub const TASK_VTA_FINDTIME_SETTINGS_SET_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::findtime::settings::set::v0_1::Payload,
    "https://trusttasks.org/spec/vta/findtime/settings/set/0.1"
);

/// `vta/findtime/settings/show/0.1` — the hosts whose requests to find a time the VTA answers in one trust context (VTI-PEV-060).
pub const TASK_VTA_FINDTIME_SETTINGS_SHOW_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::findtime::settings::show::v0_1::Payload,
    "https://trusttasks.org/spec/vta/findtime/settings/show/0.1"
);

/// `vta/notifications/list/0.1` — the notifications the VTA holds for the principal in one trust context, filtered by kind or holder; paged by `limit` and `nextCursor`.
pub const TASK_VTA_NOTIFICATIONS_LIST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::notifications::list::v0_1::Payload,
    "https://trusttasks.org/spec/vta/notifications/list/0.1"
);

/// `vta/notifications/show/0.1` — one held notification, with the document that delivered it exactly as received.
pub const TASK_VTA_NOTIFICATIONS_SHOW_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::notifications::show::v0_1::Payload,
    "https://trusttasks.org/spec/vta/notifications/show/0.1"
);

/// `vta/notifications/dismiss/0.1` — take one held notification out of the principal's default list, telling nobody.
pub const TASK_VTA_NOTIFICATIONS_DISMISS_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::notifications::dismiss::v0_1::Payload,
    "https://trusttasks.org/spec/vta/notifications/dismiss/0.1"
);

/// `vta/notifications/deposit/0.1` — a client hands its VTA a notify or relay it received for a DID the VTA holds keys of (a persona DID whose mediator socket the client holds), exactly as received; the VTA verifies and holds it as a direct delivery (VTI-NTF-054 – 056).
pub const TASK_VTA_NOTIFICATIONS_DEPOSIT_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::notifications::deposit::v0_1::Payload,
    "https://trusttasks.org/spec/vta/notifications/deposit/0.1"
);

// ── Collection for the principal's identifiers (`vta/collection/*`) ────────
// VTI-NTF-080 – 098: which party — the VTA or one client under a lease — holds
// the one mediator connection of each persona DID the VTA holds keys of, and
// each context's setting of whether the VTA collects by default.
// trust-tasks-tf #1023, #1024, #1049. Docs: docs/02-vta/collection.md.

/// `vta/collection/claim/0.1` — a client asks its VTA to make it, until a stated end, the one collector of a persona DID's messages at the mediator, or renews the claim it holds (VTI-NTF-082).
pub const TASK_VTA_COLLECTION_CLAIM_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::collection::claim::v0_1::Payload,
    "https://trusttasks.org/spec/vta/collection/claim/0.1"
);

/// `vta/collection/release/0.1` — a client releases the collection claim for a persona DID: its own ends at once, another client's becomes unrenewable and ends at its stated end (VTI-NTF-084).
pub const TASK_VTA_COLLECTION_RELEASE_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::collection::release::v0_1::Payload,
    "https://trusttasks.org/spec/vta/collection/release/0.1"
);

/// `vta/collection/list/0.1` — who collects for each of a context's persona DIDs: the VTA, a claimant and until when, or nobody and why (VTI-NTF-091).
pub const TASK_VTA_COLLECTION_LIST_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::collection::list::v0_1::Payload,
    "https://trusttasks.org/spec/vta/collection/list/0.1"
);

/// `vta/collection/settings/show/0.1` — a context's collection-by-default setting, who last changed it and when, and whether the operator has suspended collection (VTI-NTF-096).
pub const TASK_VTA_COLLECTION_SETTINGS_SHOW_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::collection::settings::show::v0_1::Payload,
    "https://trusttasks.org/spec/vta/collection/settings/show/0.1"
);

/// `vta/collection/settings/set/0.1` — a context administrator enables or disables collection by default for one context, applied before the answer and audited (VTI-NTF-095).
pub const TASK_VTA_COLLECTION_SETTINGS_SET_0_1: &str = spec_uri!(
    vta,
    vti_specs::vta::collection::settings::set::v0_1::Payload,
    "https://trusttasks.org/spec/vta/collection/settings/set/0.1"
);

// ── The Human Context Protocol (`hcp/*`, the VTA's `hcp` feature) ─────────
//
// Served by `vta-service` only with its `hcp` cargo feature
// (docs/05-design-notes/hcp.md), and **never through the generic `vta_call`
// bridge**: a request carries an `accessToken` that must never enter a
// model's context (HCP 10.5, hcp.md §9.4), so `vta-mcp` refuses every one.

/// `hcp/grants/request/0.1` — a Context Client asks the person for a grant;
/// answered with the grant and an access token once the person approves
/// (HCP 6.1). Sent by the agent client, which holds no ACL entry.
/// Superseded by [`TASK_HCP_GRANTS_REQUEST_0_3`] and still served.
#[allow(deprecated)] // 0.1 is superseded and still served.
pub const TASK_HCP_GRANTS_REQUEST_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::grants::request::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/grants/request/0.1"
);

/// `hcp/grants/request/0.2` — 0.1's request, whose response also says how
/// the person's election of persistence ended (`election`, HCP 6.1.4). Sent
/// by the agent client, which holds no ACL entry. Superseded by
/// [`TASK_HCP_GRANTS_REQUEST_0_3`] and still served.
#[allow(deprecated)] // 0.2 is superseded by 0.3 and still served.
pub const TASK_HCP_GRANTS_REQUEST_0_2: &str = spec_uri!(
    hcp,
    vti_specs::hcp::grants::request::v0_2::Payload,
    "https://trusttasks.org/spec/hcp/grants/request/0.2"
);

/// `hcp/grants/request/0.3` — 0.2's request, refused at once with
/// `managementClientNotConfigured` when the provider cannot choose a
/// Management Client to ask, and whose next step names `electBy` while the
/// person's persistence election is pending (the suite's question 74, 75).
pub const TASK_HCP_GRANTS_REQUEST_0_3: &str = spec_uri!(
    hcp,
    vti_specs::hcp::grants::request::v0_3::Payload,
    "https://trusttasks.org/spec/hcp/grants/request/0.3"
);

/// `hcp/management-client/get/0.1` — an administrator reads which Management
/// Client grant requests are put to, where that choice comes from, when it was
/// last seen on each transport, and whether a request could reach it now.
#[allow(deprecated)] // superseded by 0.2, still served
pub const TASK_HCP_MANAGEMENT_CLIENT_GET_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::management_client::get::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/management-client/get/0.1"
);

/// `hcp/management-client/get/0.2` — 0.1 with every DID it answers bounded at 4,096
/// characters rather than 2,048, so an ML-DSA-65 or -87 `did:key` fits
/// (trust-tasks-tf #1543, under #1541).
#[allow(deprecated)] // superseded by 0.3, still served
pub const TASK_HCP_MANAGEMENT_CLIENT_GET_0_2: &str = spec_uri!(
    hcp,
    vti_specs::hcp::management_client::get::v0_2::Payload,
    "https://trusttasks.org/spec/hcp/management-client/get/0.2"
);

/// `hcp/management-client/get/0.3` — 0.2 with every DID it answers bounded at 8,192
/// characters rather than 4,096, so a post-quantum client's `did:peer:2` fits
/// (trust-tasks-tf #1648).
pub const TASK_HCP_MANAGEMENT_CLIENT_GET_0_3: &str = spec_uri!(
    hcp,
    vti_specs::hcp::management_client::get::v0_3::Payload,
    "https://trusttasks.org/spec/hcp/management-client/get/0.3"
);

/// `hcp/management-client/set/0.1` — an administrator unrestricted in scope
/// names the Management Client grant requests are put to; replacing a
/// different one needs that Management Client's own act.
#[allow(deprecated)] // superseded by 0.2, still served
pub const TASK_HCP_MANAGEMENT_CLIENT_SET_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::management_client::set::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/management-client/set/0.1"
);

/// `hcp/management-client/set/0.2` — 0.1 with `did` and every DID it answers bounded at 4,096
/// characters rather than 2,048, so an ML-DSA-65 or -87 `did:key` fits
/// (trust-tasks-tf #1543, under #1541).
#[allow(deprecated)] // superseded by 0.3, still served
pub const TASK_HCP_MANAGEMENT_CLIENT_SET_0_2: &str = spec_uri!(
    hcp,
    vti_specs::hcp::management_client::set::v0_2::Payload,
    "https://trusttasks.org/spec/hcp/management-client/set/0.2"
);

/// `hcp/management-client/set/0.3` — 0.2 with `did` and every DID it answers bounded at 8,192
/// characters rather than 4,096, so a post-quantum client's `did:peer:2` fits
/// (trust-tasks-tf #1648).
pub const TASK_HCP_MANAGEMENT_CLIENT_SET_0_3: &str = spec_uri!(
    hcp,
    vti_specs::hcp::management_client::set::v0_3::Payload,
    "https://trusttasks.org/spec/hcp/management-client/set/0.3"
);

/// `hcp/grants/elect/0.1` — the person's Management Client sends their
/// election of persistence for a request they approved (HCP 6.1.4).
pub const TASK_HCP_GRANTS_ELECT_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::grants::elect::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/grants/elect/0.1"
);

/// `hcp/grants/renew/0.1` — a Context Client asks for a new access token
/// under a grant it holds, signed by its own key, in place of a refresh token
/// (HCP 13.4). Sent by the agent client, which holds no ACL entry.
pub const TASK_HCP_GRANTS_RENEW_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::grants::renew::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/grants/renew/0.1"
);

/// `hcp/grants/revoke/0.1` — the person's Management Client revokes a grant
/// (HCP 6.2). Never rate-limited or conditioned (HCP 6.2.1, 6.2.3).
pub const TASK_HCP_GRANTS_REVOKE_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::grants::revoke::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/grants/revoke/0.1"
);

/// `hcp/grants/revoked/0.1` — the provider's revocation notice to a Context
/// Client (HCP 6.2.3). **Sent** by the VTA, never served by it; the client's
/// acknowledgement (`#response`) is what the VTA receives.
pub const TASK_HCP_GRANTS_REVOKED_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::grants::revoked::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/grants/revoked/0.1"
);

/// `hcp/management-client/removal-notice/0.1` — the provider tells each of the
/// person's Management Client keys, and the target, of a removal from the list:
/// requested, held, resumed, cancelled, applied or lapsed (trust-tasks-tf
/// #1512). **Sent** by the VTA, never served by it; the key's acknowledgement
/// (`#response`) is what the VTA receives.
#[allow(deprecated)] // superseded by 0.2, still served
pub const TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::management_client::removal_notice::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/management-client/removal-notice/0.1"
);

/// `hcp/management-client/removal-notice/0.2` — 0.1 with every DID it names bounded at 4,096
/// characters rather than 2,048, so an ML-DSA-65 or -87 `did:key` fits
/// (trust-tasks-tf #1543, under #1541).
#[allow(deprecated)] // superseded by 0.3, still served
pub const TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_2: &str = spec_uri!(
    hcp,
    vti_specs::hcp::management_client::removal_notice::v0_2::Payload,
    "https://trusttasks.org/spec/hcp/management-client/removal-notice/0.2"
);

/// `hcp/management-client/removal-notice/0.3` — 0.2 with every DID it names bounded at 8,192
/// characters rather than 4,096, so a post-quantum client's `did:peer:2` fits
/// (trust-tasks-tf #1648).
pub const TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_3: &str = spec_uri!(
    hcp,
    vti_specs::hcp::management_client::removal_notice::v0_3::Payload,
    "https://trusttasks.org/spec/hcp/management-client/removal-notice/0.3"
);

/// `hcp/grants/fetch-request/0.1` — the person's Management Client asks the
/// provider to fetch a site's signed `hcp/grants/request` from the site, after
/// the person scanned the site's code (the suite's question 77). The provider
/// fetches it (leg B, the same Type URI, sent by the VTA), holds it for the
/// person's consent as a request whose issuer is the site, and answers with
/// its `threadId`.
#[allow(deprecated)] // superseded by 0.2, still served
pub const TASK_HCP_GRANTS_FETCH_REQUEST_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::grants::fetch_request::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/grants/fetch-request/0.1"
);

/// `hcp/grants/fetch-request/0.2` — 0.1 with `sitePeerDid` bounded at 4,096
/// characters rather than 2,048, so an ML-DSA-65 or -87 `did:key` fits
/// (trust-tasks-tf #1543, under #1541).
pub const TASK_HCP_GRANTS_FETCH_REQUEST_0_2: &str = spec_uri!(
    hcp,
    vti_specs::hcp::grants::fetch_request::v0_2::Payload,
    "https://trusttasks.org/spec/hcp/grants/fetch-request/0.2"
);

/// `hcp/grants/issued/0.1` — the provider pushes a grant the person approved,
/// with its access token, to the Context Client whose request it was, at its
/// notice VID (the suite's question 78). **Sent** by the VTA for a request it
/// fetched, never served by it; the client's acknowledgement (`#response`) is
/// what the VTA receives.
pub const TASK_HCP_GRANTS_ISSUED_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::grants::issued::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/grants/issued/0.1"
);

/// `hcp/entries/query/0.1` — a Context Client reads the person's context under
/// its grant (HCP 5.2.1).
pub const TASK_HCP_ENTRIES_QUERY_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::entries::query::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/entries/query/0.1"
);

/// `hcp/entries/create/0.1` — an entry written into the person's context: the
/// person's own write through the Management Client, or a client's under its
/// grant (HCP 5.2.2).
#[allow(deprecated)] // superseded by 0.2, still served
pub const TASK_HCP_ENTRIES_CREATE_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::entries::create::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/entries/create/0.1"
);

/// `hcp/entries/create/0.2` — as 0.1, with a required `purpose`: checked
/// against a client's grant, recorded for the Management Client (the suite's
/// question 70); the response may be the completion-only result (HCP 5.6).
pub const TASK_HCP_ENTRIES_CREATE_0_2: &str = spec_uri!(
    hcp,
    vti_specs::hcp::entries::create::v0_2::Payload,
    "https://trusttasks.org/spec/hcp/entries/create/0.2"
);

/// `hcp/audit/read/0.1` — the person reads the provider's HCP audit log
/// (HCP 8.1).
pub const TASK_HCP_AUDIT_READ_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::audit::read::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/audit/read/0.1"
);

/// `hcp/disclosures/summary/0.1` — the person reads what each client received,
/// with the notice state of the most recent revocation (HCP 6.2.4).
/// Superseded by [`TASK_HCP_DISCLOSURES_SUMMARY_0_2`] and still served.
#[allow(deprecated)] // 0.1 is superseded by 0.2 and still served.
pub const TASK_HCP_DISCLOSURES_SUMMARY_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::disclosures::summary::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/disclosures/summary/0.1"
);

/// `hcp/disclosures/summary/0.2` — 0.1's summary, each revoked grant with how
/// its revocation notice is being delivered (`notice`, the suite's question
/// 76).
pub const TASK_HCP_DISCLOSURES_SUMMARY_0_2: &str = spec_uri!(
    hcp,
    vti_specs::hcp::disclosures::summary::v0_2::Payload,
    "https://trusttasks.org/spec/hcp/disclosures/summary/0.2"
);

/// `hcp/directives/set/0.1` — the person sets a directive, delivered with every
/// query result it applies to (HCP 6.4).
pub const TASK_HCP_DIRECTIVES_SET_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::directives::set::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/directives/set/0.1"
);

/// `hcp/rules/set/0.1` — the Management Client sets a standing rule (HCP 6.3).
pub const TASK_HCP_RULES_SET_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::rules::set::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/rules/set/0.1"
);

/// `hcp/rules/list/0.1` — the Management Client reads the standing rules (HCP 6.3).
pub const TASK_HCP_RULES_LIST_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::rules::list::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/rules/list/0.1"
);

/// `hcp/rules/remove/0.1` — the Management Client removes a standing rule (HCP 6.3).
pub const TASK_HCP_RULES_REMOVE_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::rules::remove::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/rules/remove/0.1"
);

/// `hcp/entries/get/0.1` — a Context Client reads one entry it was disclosed,
/// by its `ref`, for a purpose (HCP 5.2.2).
#[allow(deprecated)] // superseded by 0.2, still served
pub const TASK_HCP_ENTRIES_GET_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::entries::get::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/entries/get/0.1"
);

/// `hcp/entries/get/0.2` — as 0.1, and the Management Client reads an
/// entry by `entryId` with no `accessToken`, proven by its DID (the suite's
/// question 56).
#[allow(deprecated)] // superseded by 0.3, still served
pub const TASK_HCP_ENTRIES_GET_0_2: &str = spec_uri!(
    hcp,
    vti_specs::hcp::entries::get::v0_2::Payload,
    "https://trusttasks.org/spec/hcp/entries/get/0.2"
);

/// `hcp/entries/get/0.3` — as 0.2, and the Management Client's tokenless
/// read may omit `purpose`; a request with a token still states it (the
/// suite's question 60).
pub const TASK_HCP_ENTRIES_GET_0_3: &str = spec_uri!(
    hcp,
    vti_specs::hcp::entries::get::v0_3::Payload,
    "https://trusttasks.org/spec/hcp/entries/get/0.3"
);

/// `hcp/entries/revise/0.1` — a Context Client writes the next version of an
/// entry, if the version it read is still current (HCP 5.2.4).
#[allow(deprecated)] // superseded by 0.2, still served
pub const TASK_HCP_ENTRIES_REVISE_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::entries::revise::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/entries/revise/0.1"
);

/// `hcp/entries/revise/0.2` — as 0.1, and the Management Client revises an
/// entry by `entryId` with no `accessToken`, proven by its DID (the suite's
/// question 56).
#[allow(deprecated)] // superseded by 0.3, still served
pub const TASK_HCP_ENTRIES_REVISE_0_2: &str = spec_uri!(
    hcp,
    vti_specs::hcp::entries::revise::v0_2::Payload,
    "https://trusttasks.org/spec/hcp/entries/revise/0.2"
);

/// `hcp/entries/revise/0.3` — as 0.2, with a required `purpose`; the response
/// may be the completion-only result (HCP 5.6).
pub const TASK_HCP_ENTRIES_REVISE_0_3: &str = spec_uri!(
    hcp,
    vti_specs::hcp::entries::revise::v0_3::Payload,
    "https://trusttasks.org/spec/hcp/entries/revise/0.3"
);

/// `hcp/entries/withdraw/0.1` — a Context Client withdraws an entry; never a
/// hard delete (HCP 5.2.5).
#[allow(deprecated)] // superseded by 0.2, still served
pub const TASK_HCP_ENTRIES_WITHDRAW_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::entries::withdraw::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/entries/withdraw/0.1"
);

/// `hcp/entries/withdraw/0.2` — as 0.1, and the Management Client withdraws an
/// entry by `entryId` with no `accessToken`, proven by its DID (the suite's
/// question 56).
#[allow(deprecated)] // superseded by 0.3, still served
pub const TASK_HCP_ENTRIES_WITHDRAW_0_2: &str = spec_uri!(
    hcp,
    vti_specs::hcp::entries::withdraw::v0_2::Payload,
    "https://trusttasks.org/spec/hcp/entries/withdraw/0.2"
);

/// `hcp/entries/withdraw/0.3` — as 0.2, with a required `purpose`; the
/// response may be the completion-only result (HCP 5.6).
pub const TASK_HCP_ENTRIES_WITHDRAW_0_3: &str = spec_uri!(
    hcp,
    vti_specs::hcp::entries::withdraw::v0_3::Payload,
    "https://trusttasks.org/spec/hcp/entries/withdraw/0.3"
);

/// `hcp/grants/read-own/0.1` — a Context Client reads the grant it acts under,
/// with its directives (HCP 5.2.6).
pub const TASK_HCP_GRANTS_READ_OWN_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::grants::read_own::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/grants/read-own/0.1"
);

/// `hcp/grants/relinquish/0.1` — a Context Client gives up its own grant: a
/// revocation, never rate-limited or conditioned (HCP 5.2.7, 6.2.1).
pub const TASK_HCP_GRANTS_RELINQUISH_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::grants::relinquish::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/grants/relinquish/0.1"
);

/// `hcp/shares/report/0.1` — a Context Client reports that it shared disclosed
/// entries onward (HCP 5.2.8).
pub const TASK_HCP_SHARES_REPORT_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::shares::report::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/shares/report/0.1"
);

/// `hcp/export/0.1` — the Management Client's export of the person's context:
/// every entry in every state, with its `id` (HCP 5.4.1).
pub const TASK_HCP_EXPORT_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::export::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/export/0.1"
);

/// `hcp/import/0.1` — the Management Client loads an HCP export into the
/// person's instance, one outcome per entry (HCP 5.4.3).
#[allow(deprecated)] // superseded by 0.2, still served
pub const TASK_HCP_IMPORT_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::import::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/import/0.1"
);

/// `hcp/import/0.2` — as 0.1; a non-dry-run import's result may be the
/// completion-only result (HCP 5.6).
pub const TASK_HCP_IMPORT_0_2: &str = spec_uri!(
    hcp,
    vti_specs::hcp::import::v0_2::Payload,
    "https://trusttasks.org/spec/hcp/import/0.2"
);

/// `hcp/entries/hard-delete/0.1` — the Management Client erases an entry and
/// every version (HCP 5.4.2).
pub const TASK_HCP_ENTRIES_HARD_DELETE_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::entries::hard_delete::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/entries/hard-delete/0.1"
);

/// `hcp/entries/confirm/0.1` — the person confirms or rejects the current
/// version of an entry (HCP 3.8).
pub const TASK_HCP_ENTRIES_CONFIRM_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::entries::confirm::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/entries/confirm/0.1"
);

/// `hcp/entries/set-categories/0.1` — the person replaces an entry's
/// categories (HCP 4.2.1, 4.5).
pub const TASK_HCP_ENTRIES_SET_CATEGORIES_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::entries::set_categories::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/entries/set-categories/0.1"
);

/// `hcp/entries/restrict-purposes/0.1` — the person narrows an entry's
/// purposes, or removes the narrowing (HCP 4.2.6).
pub const TASK_HCP_ENTRIES_RESTRICT_PURPOSES_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::entries::restrict_purposes::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/entries/restrict-purposes/0.1"
);

/// `hcp/directives/list/0.1` — the Management Client reads every directive
/// the person set (HCP 6.4, 9.4.15).
pub const TASK_HCP_DIRECTIVES_LIST_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::directives::list::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/directives/list/0.1"
);

/// `hcp/directives/remove/0.1` — the Management Client removes a directive,
/// which no result carries from then on (HCP 6.4, 9.4.15).
pub const TASK_HCP_DIRECTIVES_REMOVE_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::directives::remove::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/directives/remove/0.1"
);

/// `hcp/grants/list/0.1` — the Management Client lists the person's grants by
/// status; a Context Client presenting its own token is listed its own grant
/// (HCP 9.4.6, the suite's question 19).
pub const TASK_HCP_GRANTS_LIST_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::grants::list::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/grants/list/0.1"
);

/// `hcp/export/initiate/0.1` — the Management Client asks for its export staged
/// for retrieval in chunks: the bytes `hcp/export/0.1` answers, too large for
/// one document (trust-tasks-tf #1486).
pub const TASK_HCP_EXPORT_INITIATE_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::export::initiate::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/export/initiate/0.1"
);

/// `hcp/import/initiate/0.1` — the Management Client opens a chunked import,
/// committing the upload's digest, size and per-chunk digests, `dryRun` and
/// `categoryMap` before any chunk moves.
pub const TASK_HCP_IMPORT_INITIATE_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::import::initiate::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/import/initiate/0.1"
);

/// `hcp/transfer/put-chunk/0.1` — one chunk of a chunked import, checked
/// against the committed manifest.
pub const TASK_HCP_TRANSFER_PUT_CHUNK_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::transfer::put_chunk::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/transfer/put-chunk/0.1"
);

/// `hcp/transfer/get-chunk/0.1` — one chunk of a staged export or import
/// result, non-consuming.
pub const TASK_HCP_TRANSFER_GET_CHUNK_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::transfer::get_chunk::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/transfer/get-chunk/0.1"
);

/// `hcp/import/finalize/0.1` — assemble and verify a chunked import, run
/// `hcp/import/0.1`'s import on it, and stage its result for retrieval.
pub const TASK_HCP_IMPORT_FINALIZE_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::import::finalize::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/import/finalize/0.1"
);

/// `hcp/context-sources/set/0.1` — the Management Client names which VTA
/// context is the person's HCP context, and how its keys map to categories.
pub const TASK_HCP_CONTEXT_SOURCES_SET_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::context_sources::set::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/context-sources/set/0.1"
);

/// `hcp/context-sources/get/0.1` — the Management Client, or an
/// administrator, reads the person's HCP context sources.
pub const TASK_HCP_CONTEXT_SOURCES_GET_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::context_sources::get::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/context-sources/get/0.1"
);

/// `hcp/transfer/end/0.1` — discard a chunked transfer now.
pub const TASK_HCP_TRANSFER_END_0_1: &str = spec_uri!(
    hcp,
    vti_specs::hcp::transfer::end::v0_1::Payload,
    "https://trusttasks.org/spec/hcp/transfer/end/0.1"
);

/// Every `hcp/*` URI in this module: the tasks a VTA with the `hcp` feature
/// serves, and the revocation notice and grant push it sends.
pub const HCP_URIS: &[&str] = &[
    TASK_HCP_GRANTS_REQUEST_0_1,
    TASK_HCP_GRANTS_REQUEST_0_2,
    TASK_HCP_GRANTS_REQUEST_0_3,
    TASK_HCP_MANAGEMENT_CLIENT_GET_0_1,
    TASK_HCP_MANAGEMENT_CLIENT_GET_0_2,
    TASK_HCP_MANAGEMENT_CLIENT_GET_0_3,
    TASK_HCP_MANAGEMENT_CLIENT_SET_0_1,
    TASK_HCP_MANAGEMENT_CLIENT_SET_0_2,
    TASK_HCP_MANAGEMENT_CLIENT_SET_0_3,
    TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_1,
    TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_2,
    TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_3,
    TASK_HCP_GRANTS_ELECT_0_1,
    TASK_HCP_GRANTS_RENEW_0_1,
    TASK_HCP_GRANTS_REVOKE_0_1,
    TASK_HCP_GRANTS_REVOKED_0_1,
    TASK_HCP_GRANTS_FETCH_REQUEST_0_1,
    TASK_HCP_GRANTS_FETCH_REQUEST_0_2,
    TASK_HCP_GRANTS_ISSUED_0_1,
    TASK_HCP_ENTRIES_QUERY_0_1,
    TASK_HCP_ENTRIES_CREATE_0_1,
    TASK_HCP_ENTRIES_CREATE_0_2,
    TASK_HCP_AUDIT_READ_0_1,
    TASK_HCP_DISCLOSURES_SUMMARY_0_1,
    TASK_HCP_DISCLOSURES_SUMMARY_0_2,
    TASK_HCP_DIRECTIVES_SET_0_1,
    TASK_HCP_RULES_SET_0_1,
    TASK_HCP_RULES_LIST_0_1,
    TASK_HCP_RULES_REMOVE_0_1,
    TASK_HCP_ENTRIES_GET_0_1,
    TASK_HCP_ENTRIES_GET_0_2,
    TASK_HCP_ENTRIES_GET_0_3,
    TASK_HCP_ENTRIES_REVISE_0_1,
    TASK_HCP_ENTRIES_REVISE_0_2,
    TASK_HCP_ENTRIES_REVISE_0_3,
    TASK_HCP_ENTRIES_WITHDRAW_0_1,
    TASK_HCP_ENTRIES_WITHDRAW_0_2,
    TASK_HCP_ENTRIES_WITHDRAW_0_3,
    TASK_HCP_GRANTS_READ_OWN_0_1,
    TASK_HCP_GRANTS_RELINQUISH_0_1,
    TASK_HCP_SHARES_REPORT_0_1,
    TASK_HCP_EXPORT_0_1,
    TASK_HCP_IMPORT_0_1,
    TASK_HCP_IMPORT_0_2,
    TASK_HCP_ENTRIES_HARD_DELETE_0_1,
    TASK_HCP_ENTRIES_CONFIRM_0_1,
    TASK_HCP_ENTRIES_SET_CATEGORIES_0_1,
    TASK_HCP_ENTRIES_RESTRICT_PURPOSES_0_1,
    TASK_HCP_GRANTS_LIST_0_1,
    TASK_HCP_DIRECTIVES_LIST_0_1,
    TASK_HCP_DIRECTIVES_REMOVE_0_1,
    TASK_HCP_EXPORT_INITIATE_0_1,
    TASK_HCP_IMPORT_INITIATE_0_1,
    TASK_HCP_TRANSFER_PUT_CHUNK_0_1,
    TASK_HCP_TRANSFER_GET_CHUNK_0_1,
    TASK_HCP_IMPORT_FINALIZE_0_1,
    TASK_HCP_TRANSFER_END_0_1,
    TASK_HCP_CONTEXT_SOURCES_SET_0_1,
    TASK_HCP_CONTEXT_SOURCES_GET_0_1,
];

/// Whether `type_uri` is an `hcp/*` **request** (no fragment, or `#request`).
///
/// The client starts a thread for each one ([`crate::client::VtaClient`] sets
/// `threadId`): the family keys a held request by (`threadId`, `issuer`). A
/// `#response` — the acknowledgement of a revocation notice — is not a request
/// and continues the notice's thread, never one of its own.
pub fn is_hcp_type(type_uri: &str) -> bool {
    let (bare, fragment) = match type_uri.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (type_uri, None),
    };
    bare.starts_with("https://trusttasks.org/spec/hcp/")
        && matches!(fragment, None | Some("request"))
}

/// Every URI registered in this module — handy for the dispatcher's
/// parity harness and for operator tooling that wants to enumerate
/// the VTA's wire surface programmatically.
///
/// Lists both the deprecated `*_0_1` URIs (still dual-accepted) and their
/// `*_0_2` successors — the VTA's live wire surface is the union during the
/// migration window. `#[allow(deprecated)]` because naming the 0.1 constants
/// here is intentional, not a migration miss.
pub const ALL_URIS: &[&str] = &[
    // Auth slice
    TASK_AUTH_CHALLENGE_0_1,
    TASK_AUTH_AUTHENTICATE_0_3,
    TASK_AUTH_AUTHENTICATE_0_4,
    TASK_AUTH_AUTHENTICATE_0_5,
    TASK_AUTH_REFRESH_0_2,
    TASK_AUTH_REVOKE_SESSION_0_2,
    TASK_AUTH_REVOKE_SESSION_0_3,
    TASK_AUTH_REVOKE_SESSION_0_4,
    TASK_AUTH_WHOAMI_0_1,
    TASK_AUTH_SESSIONS_LIST_0_1,
    TASK_AUTH_PASSKEY_LOGIN_START_0_2,
    TASK_AUTH_PASSKEY_LOGIN_FINISH_0_2,
    TASK_AUTH_STEP_UP_APPROVE_RESPONSE_0_7,
    TASK_AUTH_STEP_UP_APPROVE_RESPONSE_0_8,
    // Device slice
    TASK_DEVICE_REGISTER_0_2,
    TASK_DEVICE_HEARTBEAT_0_3,
    TASK_DEVICE_LIST_0_3,
    TASK_DEVICE_DISABLE_0_1,
    TASK_DEVICE_WIPE_0_2,
    TASK_DEVICE_SET_WAKE_0_2,
    // Messaging slice
    TASK_MESSAGING_PING_0_2,
    // ACL slice
    TASK_ACL_LIST_0_4,
    TASK_ACL_GRANT_0_3,
    TASK_ACL_SHOW_0_3,
    TASK_ACL_UPDATE_0_3,
    TASK_ACL_CHANGE_ROLE_0_3,
    TASK_ACL_REVOKE_0_3,
    TASK_ACL_REVOKE_0_4,
    TASK_ACL_SHOW_0_5,
    TASK_ACL_SUSPENDED_LIST_0_1,
    TASK_ACL_SUSPENDED_REESTABLISH_0_1,
    TASK_ACL_SWAP_KEY_0_1,
    TASK_ACL_REVOKE_0_5,
    TASK_ACL_SHOW_0_6,
    TASK_ACL_LIST_0_7,
    TASK_ACL_SUSPENDED_LIST_0_2,
    // Contexts slice
    TASK_CONTEXTS_LIST_1_0,
    TASK_CONTEXTS_CREATE_1_0,
    TASK_CONTEXTS_GET_1_0,
    TASK_CONTEXTS_UPDATE_1_0,
    TASK_CONTEXTS_UPDATE_DID_1_2,
    TASK_CONTEXTS_SECRETS_1_0,
    TASK_CONTEXTS_SECRETS_2_0,
    TASK_CONTEXTS_SECRETS_ADOPTED_0_2,
    TASK_CONTEXTS_SECRETS_ADOPTED_0_3,
    TASK_CONTEXTS_PREVIEW_DELETE_2_0,
    TASK_CONTEXTS_DELETE_1_2,
    // Method-neutral DIDs (spec/vta/dids/*)
    TASK_VTA_DIDS_LIST_0_1,
    TASK_VTA_DIDS_GET_0_1,
    TASK_VTA_DIDS_GET_0_2,
    TASK_VTA_DIDS_GET_0_3,
    TASK_VTA_DIDS_CREATE_1_2,
    TASK_VTA_DIDS_CREATE_1_3,
    TASK_VTA_DIDS_KEYS_LIST_1_1,
    TASK_VTA_DIDS_UPDATE_1_1,
    TASK_VTA_DIDS_UPDATE_1_2,
    TASK_VTA_DIDS_KEYS_ADD_1_1,
    TASK_VTA_DIDS_KEYS_ADD_1_2,
    TASK_VTA_DIDS_KEYS_ADD_1_3,
    TASK_VTA_DIDS_KEYS_ROTATE_1_1,
    TASK_VTA_DIDS_KEYS_ROTATE_1_2,
    TASK_VTA_DIDS_KEYS_RETIRE_1_1,
    TASK_VTA_DIDS_KEYS_RETIRE_1_2,
    TASK_VTA_DIDS_KEYS_REVOKE_1_1,
    TASK_VTA_DIDS_KEYS_REVOKE_1_2,
    TASK_VTA_DIDS_UPGRADE_1_1,
    TASK_VTA_DIDS_UPGRADE_1_2,
    TASK_VTA_DIDS_CREATE_1_4,
    TASK_VTA_DIDS_KEYS_LIST_1_2,
    TASK_VTA_DIDS_ATTEST_0_1,
    TASK_VTA_DIDS_ATTEST_0_2,
    TASK_VTA_DIDS_UPDATE_1_3,
    TASK_VTA_DIDS_KEYS_ADD_1_4,
    TASK_VTA_DIDS_KEYS_ROTATE_1_3,
    TASK_VTA_DIDS_KEYS_ROTATE_1_6,
    TASK_VTA_DIDS_CHANGES_LIST_0_1,
    TASK_VTA_DIDS_CHANGES_LIST_0_3,
    TASK_VTA_DIDS_CHANGES_ADVANCE_0_1,
    TASK_VTA_DIDS_CHANGES_ADVANCE_0_3,
    TASK_VTA_DIDS_CHANGES_ABORT_0_1,
    TASK_VTA_DIDS_KEYS_RETIRE_1_3,
    TASK_VTA_DIDS_KEYS_REVOKE_1_3,
    TASK_VTA_DIDS_UPGRADE_1_3,
    TASK_VTA_DIDS_CREATE_1_5,
    TASK_VTA_DIDS_POSTURE_SET_1_0,
    TASK_VTA_DIDS_UPGRADE_1_5,
    TASK_VTA_DIDS_KEYS_RETIRE_1_5,
    TASK_VTA_DIDS_KEYS_REVOKE_1_5,
    TASK_VTA_DIDS_POSTURE_SET_1_1,
    TASK_VTA_DIDS_METHODS_LIST_0_1,
    TASK_VTA_DIDS_RESOLVE_0_1,
    TASK_VTA_DIDS_RESOLVE_0_2,
    TASK_VTA_DIDS_RESOLVE_0_3,
    // Keys slice
    TASK_KEYS_LIST_0_2,
    TASK_KEYS_CREATE_0_1,
    TASK_KEYS_IMPORT_0_1,
    TASK_KEYS_IMPORT_WRAPPING_KEY_0_1,
    TASK_KEYS_IMPORT_WRAPPING_KEY_0_2,
    TASK_KEYS_IMPORT_WRAPPING_KEY_0_3,
    TASK_KEYS_SHOW_0_1,
    TASK_KEYS_RENAME_0_1,
    TASK_KEYS_REVOKE_0_1,
    TASK_KEYS_SET_EXPORTABILITY_0_1,
    TASK_KEYS_EXPORT_SECRET_0_1,
    TASK_KEYS_SIGN_0_1,
    TASK_KEYS_SIGN_SSHSIG_0_1,
    TASK_KEYS_SIGN_JWS_0_1,
    TASK_KEYS_SIGN_CSR_0_1,
    TASK_KEYS_SIGN_DOCUMENT_0_1,
    TASK_KEYS_DERIVE_AND_SIGN_0_1,
    TASK_KEYS_DERIVE_AND_SIGN_DOCUMENT_0_1,
    TASK_KEYS_LIST_0_3,
    TASK_KEYS_CREATE_0_2,
    TASK_KEYS_SHOW_0_2,
    TASK_KEYS_IMPORT_0_2,
    TASK_KEYS_IMPORT_0_3,
    TASK_KEYS_RENAME_0_2,
    TASK_KEYS_REVOKE_0_2,
    TASK_KEYS_SET_EXPORTABILITY_0_2,
    TASK_KEYS_EXPORT_SECRET_0_2,
    TASK_KEYS_SIGN_0_2,
    TASK_KEYS_SIGN_SSHSIG_0_2,
    TASK_KEYS_SIGN_JWS_0_2,
    TASK_KEYS_SIGN_CSR_0_2,
    TASK_KEYS_SIGN_DOCUMENT_0_2,
    TASK_KEYS_LIST_0_4,
    TASK_KEYS_CREATE_0_3,
    TASK_KEYS_SHOW_0_3,
    TASK_KEYS_IMPORT_0_4,
    TASK_KEYS_SET_EXPORTABILITY_0_3,
    TASK_KEYS_EXPORT_SECRET_0_3,
    TASK_KEYS_SIGN_0_3,
    TASK_KEYS_SIGN_JWS_0_3,
    TASK_KEYS_SIGN_DOCUMENT_0_3,
    TASK_KEYS_SIGN_DOCUMENT_0_4,
    TASK_KEYS_SIGN_DOCUMENT_0_5,
    TASK_KEYS_SIGN_DOCUMENT_0_6,
    TASK_KEYS_LIST_0_5,
    TASK_KEYS_CREATE_0_4,
    TASK_KEYS_SHOW_0_4,
    TASK_KEYS_IMPORT_0_5,
    TASK_KEYS_SET_EXPORTABILITY_0_4,
    TASK_KEYS_EXPORT_SECRET_0_4,
    TASK_KEYS_SIGN_HTTP_MESSAGE_0_1,
    // Seeds slice
    TASK_SEEDS_LIST_1_0,
    TASK_SEEDS_ROTATE_1_0,
    // Services slice
    TASK_SERVICES_LIST_1_1,
    TASK_SERVICES_GET_1_1,
    TASK_SERVICES_ENABLE_1_1,
    TASK_SERVICES_UPDATE_1_2,
    TASK_SERVICES_DISABLE_1_1,
    TASK_SERVICES_ROLLBACK_1_2,
    TASK_SERVICES_DRAIN_LIST_1_1,
    TASK_SERVICES_DRAIN_CANCEL_1_0,
    TASK_SERVICES_REPORT_0_2,
    // Audit slice
    TASK_AUDIT_LIST_0_2,
    TASK_AUDIT_VERIFY_0_1,
    TASK_AUDIT_GET_RETENTION_1_0,
    TASK_AUDIT_UPDATE_RETENTION_1_0,
    // Discovery (0.4 current, 0.3 superseded and still served)
    TASK_TRUST_TASK_DISCOVERY_0_4,
    TASK_TRUST_TASK_DISCOVERY_0_3,
    // Vault slice (0.1 + 0.2 + 0.3 dual-accept; delete is 0.1-only upstream)
    TASK_VAULT_LIST_0_4,
    TASK_VAULT_GET_0_3,
    TASK_VAULT_UPSERT_0_4,
    TASK_VAULT_DELETE_0_1,
    // Vault archival lifecycle (openvtc 0.1 extension).
    TASK_VAULT_ARCHIVE_0_1,
    TASK_VAULT_UNARCHIVE_0_1,
    TASK_VAULT_RESTORE_0_1,
    TASK_VAULT_PURGE_0_1,
    TASK_VAULT_RELEASE_0_2,
    TASK_VAULT_PROXY_LOGIN_0_2,
    TASK_VAULT_SIGN_TRUST_TASK_0_2,
    TASK_VAULT_SIGN_TRUST_TASK_0_4,
    // DID-management slice (canonical spec/did-management/*)
    TASK_DID_MANAGEMENT_DID_REGISTER_0_1,
    TASK_DID_MANAGEMENT_DID_DELETE_0_1,
    TASK_DID_MANAGEMENT_DID_SET_STATE_0_1,
    TASK_DID_MANAGEMENT_DID_LIST_0_2,
    TASK_DID_MANAGEMENT_DID_INFO_0_1,
    TASK_DID_MANAGEMENT_DID_CHECK_NAME_0_1,
    TASK_DID_MANAGEMENT_DID_CHANGE_OWNER_0_1,
    TASK_DID_MANAGEMENT_DID_ROLLBACK_0_1,
    TASK_DID_MANAGEMENT_DID_PROBLEM_REPORT_0_1,
    TASK_DID_MANAGEMENT_DOMAIN_CREATE_0_1,
    TASK_DID_MANAGEMENT_DOMAIN_UPDATE_0_1,
    TASK_DID_MANAGEMENT_DOMAIN_SET_STATE_0_1,
    TASK_DID_MANAGEMENT_DOMAIN_PURGE_0_1,
    TASK_DID_MANAGEMENT_DOMAIN_SET_DEFAULT_0_1,
    TASK_DID_MANAGEMENT_DOMAIN_ASSIGN_0_1,
    TASK_DID_MANAGEMENT_DOMAIN_UNASSIGN_0_1,
    TASK_DID_MANAGEMENT_SERVER_REGISTER_0_2,
    TASK_DID_MANAGEMENT_SERVER_HEALTH_0_1,
    TASK_DID_MANAGEMENT_SERVER_STATS_SYNC_0_1,
    TASK_DID_MANAGEMENT_REGISTRY_ADMIN_REGISTER_0_2,
    TASK_DID_MANAGEMENT_REGISTRY_DEREGISTER_0_1,
    // Config slice
    TASK_CONFIG_SHOW_0_1,
    TASK_CONFIG_PATCH_0_1,
    // Management slice
    TASK_MANAGEMENT_RELOAD_SERVICES_1_0,
    // Metrics slice
    TASK_METRICS_SHOW_0_1,
    // Passkey-VMs slice (feature-gated: webvh + didcomm). Dual-accept
    // canonical 0.1 + retained pre-spec 1.0.
    TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_1,
    TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_2,
    TASK_PASSKEY_VMS_ENROLL_SUBMIT_0_2,
    TASK_PASSKEY_VMS_LIST_0_1,
    TASK_PASSKEY_VMS_REVOKE_0_1,
    // Provision-integration (feature-gated: webvh)
    TASK_PROVISION_INTEGRATION_0_3,
    TASK_PROVISION_INTEGRATION_0_4,
    TASK_PROVISION_INTEGRATION_0_5,
    // WebVH-DID-lifecycle slice (feature-gated: webvh)
    TASK_WEBVH_SERVERS_LIST_1_0,
    TASK_WEBVH_SERVERS_REGISTER_1_0,
    TASK_WEBVH_SERVERS_REMOVE_1_0,
    TASK_WEBVH_SERVERS_DOMAINS_0_1,
    TASK_WEBVH_SERVERS_RECONCILE_0_1,
    TASK_WEBVH_SERVERS_RETIRE_ORPHAN_0_1,
    TASK_WEBVH_DIDS_CREATE_1_2,
    TASK_WEBVH_DIDS_GET_1_0,
    TASK_WEBVH_DIDS_DELETE_1_0,
    TASK_WEBVH_DIDS_UPDATE_1_0,
    TASK_WEBVH_DIDS_UPDATE_1_1,
    TASK_WEBVH_DIDS_UPDATE_1_4,
    TASK_WEBVH_DIDS_ROTATE_KEYS_1_0,
    TASK_WEBVH_DIDS_UPDATE_1_5,
    TASK_WEBVH_DIDS_ROTATE_KEYS_1_1,
    TASK_VTA_WEBS_DIDS_CREATE_0_1,
    TASK_VTA_WEBS_DIDS_CREATE_0_2,
    TASK_VTA_WEBS_DIDS_GET_0_1,
    TASK_VTA_WEBS_DIDS_UPDATE_0_1,
    TASK_VTA_WEBS_DIDS_ROTATE_KEYS_0_1,
    TASK_VTA_WEBS_DIDS_DELETE_0_1,
    TASK_WEBVH_DIDS_REALIGN_KEYS_1_0,
    TASK_WEBVH_DIDS_REGISTER_WITH_SERVER_1_0,
    TASK_WEBVH_AGENT_NAME_LIST_1_1,
    TASK_WEBVH_AGENT_NAME_CHECK_1_0,
    TASK_WEBVH_AGENT_NAME_SET_1_0,
    TASK_WEBVH_AGENT_NAME_REMOVE_1_0,
    TASK_WEBVH_AGENT_NAME_DISABLE_1_0,
    TASK_WEBVH_AGENT_NAME_ENABLE_1_0,
    // DID-templates slice (2.0 — one URI per op, optional contextId
    // selects global vs context scope; the twelve 1.0 URIs are retired)
    TASK_DID_TEMPLATES_LIST_3_1,
    TASK_DID_TEMPLATES_CREATE_3_1,
    TASK_DID_TEMPLATES_GET_3_1,
    TASK_DID_TEMPLATES_UPDATE_3_1,
    TASK_DID_TEMPLATES_LIST_3_2,
    TASK_DID_TEMPLATES_CREATE_3_2,
    TASK_DID_TEMPLATES_GET_3_2,
    TASK_DID_TEMPLATES_UPDATE_3_2,
    TASK_DID_TEMPLATES_LIST_3_3,
    TASK_DID_TEMPLATES_CREATE_3_3,
    TASK_DID_TEMPLATES_GET_3_3,
    TASK_DID_TEMPLATES_UPDATE_3_3,
    TASK_DID_TEMPLATES_LIST_3_4,
    TASK_DID_TEMPLATES_CREATE_3_4,
    TASK_DID_TEMPLATES_GET_3_4,
    TASK_DID_TEMPLATES_UPDATE_3_4,
    TASK_DID_TEMPLATES_DELETE_2_0,
    TASK_DID_TEMPLATES_RENDER_2_0,
    // 3.0: the four that carry a template shape, widened for the `keys`
    // block. `delete` and `render` carry none, so neither gained one.
    // Backup slice (descriptor pattern). URIs land in ALL_URIS now
    // that the trust-task slice is wired in vta-service.
    TASK_BACKUP_INITIATE_EXPORT_1_1,
    TASK_BACKUP_COMPLETE_EXPORT_1_0,
    TASK_BACKUP_INITIATE_IMPORT_1_1,
    TASK_BACKUP_FINALIZE_IMPORT_1_1,
    TASK_BACKUP_ABORT_1_0,
    // The two chunk tasks of the `chunkedTrustTask` algorithm
    TASK_BACKUP_GET_CHUNK_1_0,
    TASK_BACKUP_PUT_CHUNK_1_0,
    // Health + restore slice
    TASK_VTA_HEALTH_DETAILS_0_1,
    TASK_VTA_RESTORE_STATUS_0_1,
    // Attestation slice: three public reads …
    TASK_ATTESTATION_STATUS_0_1,
    TASK_ATTESTATION_REPORT_0_1,
    TASK_ATTESTATION_CONFIG_REPORT_0_1,
    // … and the authenticated, end-to-end-only mnemonic export
    TASK_ATTESTATION_MNEMONIC_EXPORT_1_1,
    TASK_ATTESTATION_MNEMONIC_EXPORT_1_2,
    TASK_ATTESTATION_MNEMONIC_EXPORT_1_3,
    // … and its super-admin-only status read
    TASK_ATTESTATION_MNEMONIC_STATUS_0_2,
    // Consent slice
    TASK_CONSENT_REQUEST_1_0,
    TASK_CONSENT_DECISION_1_0,
    TASK_TASK_CONSENT_DECISION_0_2,
    TASK_TASK_CONSENT_DECISION_0_3,
    TASK_CONSENT_REVOKE_1_0,
    TASK_CONSENT_LIST_1_1,
    TASK_CONSENT_APPROVER_SET_1_0,
    TASK_CONSENT_APPROVER_LIST_1_0,
    // Issued-credential lifecycle (spec/vta/credentials/*)
    TASK_VTA_CREDENTIALS_ISSUE_0_2,
    TASK_VTA_CREDENTIALS_REVOKE_0_1,
    TASK_VTA_CREDENTIALS_LIST_0_2,
    TASK_VAULT_CREDENTIALS_GET_0_2,
    TASK_VAULT_CREDENTIALS_PRESENT_0_1,
    // Agent-memory slice (spec/vta/memory/*)
    TASK_VTA_MEMORY_PUT_0_1,
    TASK_VTA_MEMORY_LIST_0_1,
    TASK_VTA_MEMORY_PUT_0_2,
    TASK_VTA_MEMORY_DELETE_0_2,
    TASK_VTA_MEMORY_LIST_0_2,
    TASK_VTA_MEMORY_GET_0_1,
    TASK_VTA_MEMORY_PUT_0_3,
    TASK_VTA_MEMORY_DELETE_0_3,
    TASK_VTA_MEMORY_LIST_0_3,
    TASK_VTA_MEMORY_GET_0_2,
    TASK_VTA_MEMORY_LIST_0_4,
    TASK_VTA_MEMORY_GET_0_3,
    TASK_ROOMS_KEYS_PRESENT_0_2,
    TASK_ROOMS_KEYS_PRESENT_0_3,
    TASK_ROOMS_KEYS_OPEN_0_2,
    TASK_ROOMS_KEYS_OPEN_0_3,
    TASK_ROOMS_KEYS_KEY_PACKAGE_0_2,
    TASK_ROOMS_KEYS_WELCOME_0_1,
    TASK_ROOMS_KEYS_COMMIT_0_1,
    TASK_ROOMS_KEYS_CHAIN_0_2,
    TASK_ROOMS_KEYS_BACKFILL_0_2,
    TASK_ROOMS_KEYS_CHAIN_0_3,
    TASK_ROOMS_KEYS_BACKFILL_0_3,
    TASK_ROOMS_KEYS_READ_0_1,
    TASK_ROOMS_KEYS_READ_0_2,
    TASK_ROOMS_KEYS_READ_0_3,
    TASK_ROOMS_KEYS_READ_0_4,
    TASK_ROOMS_KEYS_BROWSE_0_3,
    TASK_ROOMS_KEYS_BROWSE_0_4,
    TASK_ROOMS_KEYS_BROWSE_0_5,
    TASK_ROOMS_KEYS_BROWSE_0_6,
    TASK_ROOMS_KEYS_BROWSE_0_7,
    TASK_ROOMS_KEYS_SEAL_0_2,
    TASK_ROOMS_KEYS_SEAL_0_3,
    TASK_ROOMS_KEYS_ACT_0_8,
    TASK_ROOMS_KEYS_ACT_0_9,
    TASK_ROOMS_KEYS_ACT_0_10,
    TASK_ROOMS_KEYS_ACT_0_11,
    TASK_ROOMS_KEYS_ACT_0_12,
    TASK_ROOMS_KEYS_ACT_0_13,
    TASK_ROOMS_KEYS_WATCH_0_1,
    TASK_ROOMS_KEYS_WATCH_0_2,
    TASK_ROOMS_KEYS_WATCH_0_3,
    TASK_ROOMS_CHANGED_0_1,
    TASK_ROOMS_KEYS_FILE_KEY_0_2,
    TASK_ROOMS_KEYS_FILE_KEY_0_3,
    TASK_ROOMS_KEYS_LIST_0_2,
    TASK_ROOMS_KEYS_LIST_0_3,
    TASK_ROOMS_KEYS_LIST_0_4,
    TASK_ROOMS_KEYS_LABEL_0_1,
    TASK_ROOMS_KEYS_LABEL_0_2,
    TASK_ROOMS_KEYS_READ_MARKER_SET_0_1,
    TASK_ROOMS_KEYS_READ_MARKER_SET_0_2,
    TASK_ROOMS_KEYS_PROFILE_READ_0_1,
    TASK_ROOMS_KEYS_PROFILE_READ_0_2,
    TASK_ROOMS_KEYS_PROFILE_WRITE_0_1,
    TASK_ROOMS_KEYS_PROFILE_WRITE_0_2,
    TASK_ROOMS_OWNER_INVITE_0_1,
    TASK_ROOMS_OWNER_REGISTER_0_2,
    TASK_ROOMS_OWNER_REGISTER_0_3,
    TASK_ROOMS_OWNER_ANCHOR_0_1,
    TASK_ROOMS_OWNER_ISSUE_MEMBERSHIP_0_1,
    TASK_ROOMS_OWNER_ISSUE_AUTHORITY_0_2,
    TASK_ROOMS_OWNER_ISSUE_AUTHORITY_0_3,
    TASK_ROOMS_OWNER_GROUP_CREATE_0_1,
    TASK_ROOMS_OWNER_GROUP_CREATE_0_2,
    TASK_ROOMS_OWNER_GROUP_ADD_0_3,
    TASK_ROOMS_OWNER_GROUP_ADD_0_4,
    TASK_ROOMS_OWNER_GROUP_REMOVE_0_4,
    TASK_ROOMS_OWNER_GROUP_REMOVE_0_5,
    TASK_ROOMS_OWNER_REVOKE_0_1,
    TASK_ROOMS_OWNER_REVOKE_0_2,
    TASK_ROOMS_OWNER_RETIRE_0_1,
    TASK_ROOMS_OWNER_GROUP_RENEW_0_2,
    TASK_ROOMS_OWNER_GROUP_RENEW_0_3,
    TASK_VTA_MEMORY_DELETE_0_1,
    // External accounts (`external/*`)
    TASK_EXTERNAL_ACCOUNTS_LIST_0_2,
    TASK_EXTERNAL_ACCOUNTS_GET_0_2,
    TASK_EXTERNAL_ACCOUNTS_CREATE_0_2,
    TASK_EXTERNAL_ACCOUNTS_UPDATE_0_2,
    TASK_EXTERNAL_ACCOUNTS_SECRET_SET_0_1,
    TASK_EXTERNAL_ACCOUNTS_BINDINGS_GRANT_0_2,
    TASK_EXTERNAL_ACCOUNTS_BINDINGS_REVOKE_0_2,
    TASK_EXTERNAL_ACCOUNTS_SETUP_0_1,
    TASK_EXTERNAL_ACCOUNTS_PROBE_0_2,
    TASK_EXTERNAL_ACCOUNTS_KEYS_ROTATE_0_2,
    TASK_EXTERNAL_ACCOUNTS_SUSPEND_0_2,
    TASK_EXTERNAL_ACCOUNTS_RESUME_0_2,
    TASK_EXTERNAL_ACCOUNTS_ARCHIVE_0_2,
    TASK_EXTERNAL_ACCOUNTS_RESTORE_0_2,
    TASK_EXTERNAL_ACCOUNTS_DELETE_0_1,
    TASK_EXTERNAL_CREDENTIALS_ISSUE_0_3,
    TASK_EXTERNAL_CREDENTIALS_ISSUE_0_4,
    TASK_EXTERNAL_CREDENTIALS_ISSUE_0_5,
    // Hidden-vetting PCS engine (`vta/pcs/*`)
    TASK_VTA_PCS_APPLICATIONS_CREATE_0_1,
    TASK_VTA_PCS_APPLICATIONS_SHOW_0_1,
    TASK_VTA_PCS_APPLICATIONS_DELETE_0_1,
    TASK_VTA_PCS_VERIFY_ATTESTATION_0_1,
    TASK_VTA_PCS_PROVE_0_1,
    TASK_VTA_PCS_ROOT_REQUEST_0_1,
    TASK_VTA_PCS_ROOT_ACCEPT_0_1,
    TASK_VTA_PCS_TOKENS_REQUEST_0_1,
    TASK_VTA_PCS_TOKENS_ACCEPT_0_1,
    TASK_VTA_PCS_TOKENS_ABANDON_0_1,
    TASK_VTA_PCS_ATTEST_0_1,
    TASK_VTA_PCS_VETTER_SHOW_0_1,
    TASK_VTA_PCS_VETTER_RECOVER_0_1,
    TASK_VTA_PCS_VOTER_REGISTER_0_2,
    TASK_VTA_PCS_VOTER_REGISTER_0_3,
    TASK_VTA_PCS_VOTER_REGISTER_0_5,
    TASK_VTA_PCS_VOTER_REGISTER_0_6,
    TASK_VTA_PCS_VOTER_REGISTER_0_7,
    TASK_VTA_PCS_VOTER_READ_0_2,
    TASK_VTA_PCS_VOTER_READ_0_3,
    TASK_VTA_PCS_VOTER_READ_0_6,
    TASK_VTA_PCS_VOTER_READ_0_7,
    TASK_VTA_PCS_VOTER_READ_0_8,
    TASK_VTA_PCS_VOTER_READ_0_9,
    TASK_VTA_PCS_MEMBER_ENROL_REQUEST_0_1,
    TASK_VTA_PCS_MEMBER_ENROL_REQUEST_0_2,
    TASK_VTA_PCS_MEMBER_ENROL_ACCEPT_0_1,
    TASK_VTA_PCS_MEMBER_ENROL_ACCEPT_0_2,
    TASK_VTA_PCS_MEMBER_ATTEST_0_1,
    TASK_VTA_PCS_MEMBER_ATTEST_0_2,
    TASK_VTA_PCS_VOTER_ACCEPT_0_1,
    TASK_VTA_PCS_VOTE_0_2,
    TASK_VTA_PCS_VOTE_0_3,
    TASK_VTA_PCS_VOTE_0_4,
    TASK_VTA_PCS_VOTE_0_6,
    TASK_VTA_PCS_VOTE_0_7,
    TASK_VTA_PCS_VOTER_RECEIPT_0_1,
    TASK_VTA_PCS_VOTER_RECEIPT_0_2,
    TASK_VTA_PCS_VOTER_RECEIPTS_LIST_0_1,
    TASK_VTA_PCS_VOTE_ENCRYPTED_0_3,
    TASK_VTA_PCS_VOTE_ENCRYPTED_0_4,
    TASK_VTA_PCS_VOTE_ENCRYPTED_0_5,
    TASK_VTA_PCS_VOTE_ENCRYPTED_0_6,
    TASK_VTA_PCS_VOTE_ENCRYPTED_0_7,
    TASK_VTA_PCS_TRUSTEE_ENROL_0_2,
    TASK_VTA_PCS_TRUSTEE_ENROL_0_3,
    TASK_VTA_PCS_TRUSTEE_ENROL_0_4,
    TASK_VTA_PCS_TRUSTEE_ENROL_0_5,
    TASK_VTA_PCS_TRUSTEE_DEAL_0_3,
    TASK_VTA_PCS_TRUSTEE_DEAL_0_4,
    TASK_VTA_PCS_TRUSTEE_DEAL_0_5,
    TASK_VTA_PCS_TRUSTEE_DEAL_0_6,
    TASK_VTA_PCS_TRUSTEE_KEYS_0_3,
    TASK_VTA_PCS_TRUSTEE_KEYS_0_4,
    TASK_VTA_PCS_TRUSTEE_KEYS_0_5,
    TASK_VTA_PCS_TRUSTEE_KEYS_0_6,
    TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_3,
    TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_4,
    TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_5,
    TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_6,
    TASK_VTA_PCS_TRUSTEE_DECRYPT_0_2,
    TASK_VTA_PCS_TRUSTEE_DECRYPT_0_3,
    TASK_VTA_PCS_TRUSTEE_READ_0_2,
    TASK_VTA_PCS_TRUSTEE_READ_0_3,
    TASK_VTA_PCS_TRUSTEE_READ_0_4,
    TASK_VTA_PCS_TRUSTEE_READ_0_5,
    TASK_VTA_WITNESS_OPEN_0_2,
    TASK_VTA_WITNESS_PRESENT_0_2,
    TASK_VTA_WITNESS_ACCEPT_0_2,
    TASK_VTA_WITNESS_LIST_0_2,
    // Notifications slice
    TASK_NOTIFICATIONS_NOTIFY_0_1,
    TASK_NOTIFICATIONS_RELAY_0_1,
    TASK_VTA_NOTIFICATIONS_LIST_0_1,
    TASK_VTA_NOTIFICATIONS_SHOW_0_1,
    TASK_VTA_NOTIFICATIONS_DISMISS_0_1,
    TASK_VTA_NOTIFICATIONS_DEPOSIT_0_1,
    // Calendar slice
    TASK_VTA_CALENDAR_LIST_0_1,
    TASK_VTA_CALENDAR_LIST_0_3,
    TASK_VTA_CALENDAR_SYNC_0_1,
    TASK_VTA_CALENDAR_SETTINGS_SHOW_0_1,
    TASK_VTA_CALENDAR_SETTINGS_UPDATE_0_1,
    TASK_VTA_CALENDAR_ALERTS_SET_0_1,
    TASK_VTA_CALENDAR_ALERTS_CLEAR_0_1,
    TASK_VTA_CALENDAR_FEEDS_CREATE_0_1,
    TASK_VTA_CALENDAR_FEEDS_LIST_0_1,
    TASK_VTA_CALENDAR_FEEDS_REVOKE_0_1,
    TASK_VTA_CALENDAR_EXPORT_0_1,
    TASK_VTA_CALENDAR_RECEIPTS_LIST_0_1,
    TASK_VTA_CALENDAR_RECEIPTS_DEPOSIT_0_1,
    TASK_VTA_CALENDAR_BUSY_SHARE_0_1,
    TASK_VTA_CALENDAR_POLLS_SETTINGS_SET_0_1,
    TASK_VTA_CALENDAR_POLLS_SETTINGS_SHOW_0_1,
    TASK_VTA_CALENDAR_LIST_0_4,
    TASK_VTA_CALENDAR_AGENDA_ADD_0_1,
    TASK_VTA_CALENDAR_AGENDA_REMOVE_0_1,
    TASK_VTA_CALENDAR_AGENDA_LIST_0_1,
    TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_1,
    TASK_VTA_CALENDAR_CONNECTORS_AUTHORIZE_COMPLETE_0_1,
    TASK_VTA_CALENDAR_CONNECTORS_LIST_0_1,
    TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_1,
    TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_1,
    TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_1,
    TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_2,
    TASK_VTA_CALENDAR_CONNECTORS_LIST_0_2,
    TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_2,
    TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_2,
    TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_2,
    TASK_VTA_CALENDAR_CONNECTORS_PROVIDERS_LIST_0_1,
    TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_3,
    TASK_VTA_CALENDAR_CONNECTORS_LIST_0_3,
    TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_3,
    TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_3,
    TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_3,
    TASK_VTA_CALENDAR_CONNECTORS_PROVIDERS_LIST_0_2,
    // Events hosted by a person (vta/events/*)
    TASK_VTA_EVENTS_CREATE_0_1,
    TASK_VTA_EVENTS_UPDATE_0_1,
    TASK_VTA_EVENTS_PUBLISH_0_1,
    TASK_VTA_EVENTS_CANCEL_0_1,
    TASK_VTA_EVENTS_DELETE_0_1,
    TASK_VTA_EVENTS_LIST_0_1,
    TASK_VTA_EVENTS_SHOW_0_1,
    TASK_VTA_EVENTS_INVITATIONS_SEND_0_1,
    TASK_VTA_EVENTS_INVITATIONS_REVOKE_0_1,
    TASK_VTA_EVENTS_REGISTRATIONS_LIST_0_1,
    TASK_VTA_EVENTS_REGISTRATIONS_DECIDE_0_1,
    // Answering a person's invitation (vta/events/invited/*)
    TASK_VTA_EVENTS_INVITED_LIST_0_1,
    TASK_VTA_EVENTS_INVITED_SHOW_0_1,
    TASK_VTA_EVENTS_INVITED_RESPOND_0_1,
    // Finding a time with contacts (vta/findtime/*). The invitees' own operations
    // (`invitee/*`) reach the host's VTA only through its collection for the host persona.
    TASK_VTA_FINDTIME_CREATE_0_1,
    TASK_VTA_FINDTIME_SHOW_0_1,
    TASK_VTA_FINDTIME_LIST_0_1,
    TASK_VTA_FINDTIME_CLOSE_0_1,
    TASK_VTA_FINDTIME_DELETE_0_1,
    TASK_VTA_FINDTIME_INVITED_LIST_0_1,
    TASK_VTA_FINDTIME_INVITED_SHOW_0_1,
    TASK_VTA_FINDTIME_INVITED_ANSWER_0_1,
    TASK_VTA_FINDTIME_SETTINGS_SET_0_1,
    TASK_VTA_FINDTIME_SETTINGS_SHOW_0_1,
    // Collection slice
    TASK_VTA_COLLECTION_CLAIM_0_1,
    TASK_VTA_COLLECTION_RELEASE_0_1,
    TASK_VTA_COLLECTION_LIST_0_1,
    TASK_VTA_COLLECTION_SETTINGS_SHOW_0_1,
    TASK_VTA_COLLECTION_SETTINGS_SET_0_1,
    // Application-state slice (spec/vta/app-state/*)
    TASK_VTA_APP_STATE_GET_1_0,
    TASK_VTA_APP_STATE_PUT_1_1,
    TASK_VTA_APP_STATE_LIST_1_1,
    TASK_VTA_APP_STATE_DELETE_1_0,
    TASK_VTA_APP_STATE_GET_MANY_1_0,
    TASK_VTA_APP_STATE_PUT_MANY_1_1,
    // Persona slice — the holder's own identity.
    TASK_PERSONA_ATTRIBUTE_PUT_1_1,
    TASK_PERSONA_ATTRIBUTE_GET_1_0,
    TASK_PERSONA_ATTRIBUTE_LIST_1_0,
    TASK_PERSONA_ATTRIBUTE_DELETE_1_0,
    TASK_PERSONA_ATTRIBUTE_PURGE_VERSION_1_0,
    TASK_PERSONA_ATTRIBUTE_PROMOTE_1_1,
    TASK_PERSONA_PROFILE_COMPOSE_1_1,
    TASK_PERSONA_PROFILE_COMPOSE_1_2,
    TASK_PERSONA_PROFILE_RETIRE_1_0,
    TASK_PERSONA_PROFILE_REINSTATE_1_0,
    TASK_PERSONA_PROFILE_USAGE_1_0,
    TASK_PERSONA_PROFILE_TIMELINE_1_1,
    TASK_PERSONA_PROFILE_PUT_1_1,
    TASK_PERSONA_PROFILE_GET_1_0,
    TASK_PERSONA_PROFILE_LIST_1_0,
    TASK_PERSONA_PROFILE_DELETE_1_0,
    TASK_PERSONA_WORLD_PUT_1_1,
    TASK_PERSONA_WORLD_LIST_1_0,
    TASK_PERSONA_WORLD_DELETE_1_0,
    TASK_PERSONA_BINDING_SET_1_0,
    TASK_PERSONA_BINDING_SET_1_1,
    TASK_PERSONA_BINDING_GET_1_0,
    TASK_PERSONA_BINDING_GET_1_1,
    TASK_PERSONA_BINDING_LIST_1_0,
    TASK_PERSONA_CONTACT_DELETE_1_0,
    TASK_PERSONA_CONTACT_PUT_1_2,
    TASK_PERSONA_CONTACT_PUT_1_3,
    TASK_PERSONA_CONTACT_GET_1_1,
    TASK_PERSONA_CONTACT_LIST_1_1,
    TASK_PERSONA_CONTACT_LISTS_PUT_1_1,
    TASK_PERSONA_CONTACT_LISTS_LIST_1_0,
    TASK_PERSONA_CONTACT_LISTS_SHOW_1_0,
    TASK_PERSONA_CONTACT_LISTS_DELETE_1_0,
    TASK_PERSONA_DISCLOSURE_PREVIEW_1_0,
    TASK_PERSONA_DISCLOSURE_PREVIEW_1_1,
    TASK_PERSONA_DISCLOSURE_PRESENT_1_0,
    TASK_PERSONA_DISCLOSURE_HISTORY_1_0,
    TASK_PERSONA_DISCLOSURE_HISTORY_1_1,
    TASK_PERSONA_CORRELATION_ANALYZE_1_2,
    TASK_PERSONA_RENDERERS_LIST_1_0,
    TASK_PERSONA_CLAIM_TYPES_LIST_1_0,
    TASK_PERSONA_LOCAL_PROFILE_PUT_1_1,
    TASK_PERSONA_LOCAL_PROFILE_GET_1_0,
    TASK_PERSONA_LOCAL_PROFILE_LIST_1_0,
    TASK_PERSONA_LOCAL_PROFILE_DELETE_1_0,
    TASK_PERSONA_LOCAL_BINDING_SET_1_0,
    TASK_PERSONA_LOCAL_BINDING_SET_1_1,
    // Policy slice (spec/policy/*)
    TASK_POLICY_LIST_0_3,
    TASK_POLICY_GET_0_1,
    TASK_POLICY_UPSERT_0_3,
    TASK_POLICY_DELETE_0_1,
    // The Human Context Protocol (spec/hcp/*), served only with the VTA's
    // `hcp` feature; `hcp/grants/revoked` is sent, not served.
    TASK_HCP_GRANTS_REQUEST_0_1,
    TASK_HCP_GRANTS_REQUEST_0_2,
    TASK_HCP_GRANTS_REQUEST_0_3,
    TASK_HCP_MANAGEMENT_CLIENT_GET_0_1,
    TASK_HCP_MANAGEMENT_CLIENT_GET_0_2,
    TASK_HCP_MANAGEMENT_CLIENT_GET_0_3,
    TASK_HCP_MANAGEMENT_CLIENT_SET_0_1,
    TASK_HCP_MANAGEMENT_CLIENT_SET_0_2,
    TASK_HCP_MANAGEMENT_CLIENT_SET_0_3,
    TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_1,
    TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_2,
    TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_3,
    TASK_HCP_GRANTS_ELECT_0_1,
    TASK_HCP_GRANTS_RENEW_0_1,
    TASK_HCP_GRANTS_REVOKE_0_1,
    TASK_HCP_GRANTS_REVOKED_0_1,
    TASK_HCP_GRANTS_FETCH_REQUEST_0_1,
    TASK_HCP_GRANTS_FETCH_REQUEST_0_2,
    TASK_HCP_GRANTS_ISSUED_0_1,
    TASK_HCP_ENTRIES_QUERY_0_1,
    TASK_HCP_ENTRIES_CREATE_0_1,
    TASK_HCP_ENTRIES_CREATE_0_2,
    TASK_HCP_AUDIT_READ_0_1,
    TASK_HCP_DISCLOSURES_SUMMARY_0_1,
    TASK_HCP_DISCLOSURES_SUMMARY_0_2,
    TASK_HCP_DIRECTIVES_SET_0_1,
    TASK_HCP_RULES_SET_0_1,
    TASK_HCP_RULES_LIST_0_1,
    TASK_HCP_RULES_REMOVE_0_1,
    TASK_HCP_ENTRIES_GET_0_1,
    TASK_HCP_ENTRIES_GET_0_2,
    TASK_HCP_ENTRIES_GET_0_3,
    TASK_HCP_ENTRIES_REVISE_0_1,
    TASK_HCP_ENTRIES_REVISE_0_2,
    TASK_HCP_ENTRIES_REVISE_0_3,
    TASK_HCP_ENTRIES_WITHDRAW_0_1,
    TASK_HCP_ENTRIES_WITHDRAW_0_2,
    TASK_HCP_ENTRIES_WITHDRAW_0_3,
    TASK_HCP_GRANTS_READ_OWN_0_1,
    TASK_HCP_GRANTS_RELINQUISH_0_1,
    TASK_HCP_SHARES_REPORT_0_1,
    TASK_HCP_EXPORT_0_1,
    TASK_HCP_IMPORT_0_1,
    TASK_HCP_IMPORT_0_2,
    TASK_HCP_ENTRIES_HARD_DELETE_0_1,
    TASK_HCP_ENTRIES_CONFIRM_0_1,
    TASK_HCP_ENTRIES_SET_CATEGORIES_0_1,
    TASK_HCP_ENTRIES_RESTRICT_PURPOSES_0_1,
    TASK_HCP_GRANTS_LIST_0_1,
    TASK_HCP_DIRECTIVES_LIST_0_1,
    TASK_HCP_DIRECTIVES_REMOVE_0_1,
    TASK_HCP_EXPORT_INITIATE_0_1,
    TASK_HCP_IMPORT_INITIATE_0_1,
    TASK_HCP_TRANSFER_PUT_CHUNK_0_1,
    TASK_HCP_TRANSFER_GET_CHUNK_0_1,
    TASK_HCP_IMPORT_FINALIZE_0_1,
    TASK_HCP_TRANSFER_END_0_1,
    TASK_HCP_CONTEXT_SOURCES_SET_0_1,
    TASK_HCP_CONTEXT_SOURCES_GET_0_1,
];

/// The subset of [`ALL_URIS`] **not reachable through the session-gated
/// `/trust-tasks` dispatch pipeline**: pre-login auth (challenge /
/// authenticate / refresh) and passkey-login.
///
/// Two different reasons land a URI here, and both predate any session:
///
/// - **passkey-login** is served by dedicated unauth REST routes
///   (`/auth/passkey-login/{start,finish}`) with their own flat JSON wire
///   shape — a WebAuthn ceremony, not a Trust-Task envelope.
/// - **pre-login auth** (challenge / authenticate / refresh) IS a Trust-Task
///   envelope, POSTed to `/trust-tasks` like everything else, but dispatched
///   by a family-owned bypass (`vta-service::trust_tasks::auth::owns` /
///   `dispatch_pre_session`) that runs *before* the ACL-gated pipeline —
///   there is no session yet to carry `AuthClaims` through the generic
///   dispatcher, and the document's own proof (present on authenticate,
///   absent on challenge and refresh) is the whole of the authority it
///   carries.
///
/// Neither is reachable through the generic dispatcher
/// ([`crate::client::VtaClient::dispatch_trust_task`]), which assumes an
/// established session. A generic "invoke any operation" surface (e.g. an MCP
/// `vta_call` gateway) should exclude them; use [`dispatch_routed_uris`].
///
/// Canonical list: `vta-service`'s dispatcher consumes this as its `REST_ROUTED`
/// allowlist, so the two can't drift.
pub const REST_ROUTED_URIS: &[&str] = &[
    TASK_AUTH_CHALLENGE_0_1,
    TASK_AUTH_AUTHENTICATE_0_3,
    TASK_AUTH_AUTHENTICATE_0_4,
    TASK_AUTH_AUTHENTICATE_0_5,
    TASK_AUTH_REFRESH_0_2,
    TASK_AUTH_PASSKEY_LOGIN_START_0_2,
    TASK_AUTH_PASSKEY_LOGIN_FINISH_0_2,
];

/// Tasks a caller may send with **no identity at all**: no session, no ACL
/// entry, no request proof. The VTA dispatches them on a zero-authority claim
/// over every transport — anonymously over HTTPS (behind the unauthenticated
/// rate limiter), and from a sender its ACL does not know over DIDComm and TSP.
/// Their specifications declare the request proof OPTIONAL and answer a public
/// fact; a proof, when one is attached, must still verify and bind.
pub const PUBLIC_URIS: &[&str] = &[
    TASK_VTA_HEALTH_DETAILS_0_1,
    TASK_ATTESTATION_STATUS_0_1,
    TASK_ATTESTATION_REPORT_0_1,
    TASK_ATTESTATION_CONFIG_REPORT_0_1,
];

/// The operations reachable through the generic `/trust-tasks` dispatcher —
/// [`ALL_URIS`] minus [`REST_ROUTED_URIS`]. Use this to drive a generic
/// "invoke any operation" surface so the advertised catalog matches what the
/// dispatcher can actually route.
pub fn dispatch_routed_uris() -> Vec<&'static str> {
    ALL_URIS
        .iter()
        .copied()
        .filter(|u| !REST_ROUTED_URIS.contains(u))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `hcp/*` tasks are in the catalog, under their own family, and are
    /// all pinned versions.
    #[test]
    fn hcp_uris_are_catalogued_pinned_hcp_tasks() {
        assert_eq!(HCP_URIS.len(), 59);
        for uri in HCP_URIS {
            assert!(ALL_URIS.contains(uri), "{uri} is not in ALL_URIS");
            assert!(
                uri.starts_with("https://trusttasks.org/spec/hcp/"),
                "{uri} is not an hcp task"
            );
            assert!(
                vti_specs::schema_index::is_pinned(uri),
                "{uri} is not pinned"
            );
        }
        let in_family = ALL_URIS
            .iter()
            .filter(|u| u.starts_with("https://trusttasks.org/spec/hcp/"))
            .count();
        assert_eq!(
            in_family,
            HCP_URIS.len(),
            "an hcp task is missing from HCP_URIS"
        );
    }

    #[test]
    fn rest_routed_uris_partition_all_uris() {
        // Every REST-routed URI must be a real catalog entry, else the filter is
        // a silent no-op against ALL_URIS.
        for u in REST_ROUTED_URIS {
            assert!(ALL_URIS.contains(u), "REST_ROUTED uri not in ALL_URIS: {u}");
        }
        let dispatch = dispatch_routed_uris();
        // Pre-login auth is excluded …
        assert!(!dispatch.contains(&TASK_AUTH_CHALLENGE_0_1));
        // … the public attestation reads are dispatched, not REST-routed …
        assert!(dispatch.contains(&TASK_ATTESTATION_STATUS_0_1));
        // … but dispatched auth + management ops remain reachable.
        assert!(dispatch.contains(&TASK_AUTH_WHOAMI_0_1));
        assert!(dispatch.contains(&TASK_AUTH_SESSIONS_LIST_0_1));
        assert!(dispatch.contains(&TASK_CONTEXTS_LIST_1_0));
        assert_eq!(dispatch.len(), ALL_URIS.len() - REST_ROUTED_URIS.len());
    }

    #[test]
    fn every_uri_in_canonical_namespace() {
        // VTA's wire surface canonically lives under
        // `https://trusttasks.org/spec/<family>/`. This list IS the census:
        // a new family is a wire-visible, spec-registry-visible decision, so
        // adding a URI under an undeclared family fails here until someone
        // declares the family (and says why) below.
        //
        // - `spec/vta/`            — VTA-specific operations (this
        //                            module is the source of truth).
        // - `spec/auth/`           — cross-cutting auth primitives
        //                            shared with did-hosting / VTC.
        // - `spec/device/`         — device enrolment / lifecycle.
        // - `spec/did-management/` — canonical DID-hosting protocol
        //                            (PR #139 added the constants;
        //                            Phase 3 migration consumed them).
        // - `spec/vault/`          — the secret-bearing vault family
        //                            (PR #138 + follow-ups).
        // - `spec/webvh/`          — did:webvh protocol mechanics
        //                            (witness / sync).
        const ALLOWED_PREFIXES: &[&str] = &[
            "https://trusttasks.org/spec/vta/",
            "https://trusttasks.org/spec/auth/",
            "https://trusttasks.org/spec/device/",
            "https://trusttasks.org/spec/did-management/",
            "https://trusttasks.org/spec/vault/",
            "https://trusttasks.org/spec/webvh/",
            // Messaging-bridge consent — gating an inbound *conversation*
            // (DM / group / channel) before it reaches an agent.
            "https://trusttasks.org/spec/consent/",
            // Task-execution consent (PR #645) — approvers sign off on a
            // specific privileged *task*, bound to its payload digest, feeding
            // the PDP's `requireConsent` disposition. Deliberately its own
            // family, not a member of `consent/`: different subject (a task,
            // not a conversation), different authority (the Data-Integrity
            // proof's signer against a policy-named approver set, not a bridge
            // enrolment), different lifetime (single-use grant, not standing).
            "https://trusttasks.org/spec/task-consent/",
            // Canonical runtime configuration — `config/{show,patch}`. The VTA
            // folded its `vta/config/*` pair onto these in #840 phase A; its
            // configuration is a key registry, which is the shape the
            // canonical family already speaks.
            "https://trusttasks.org/spec/config/",
            // Canonical integration provisioning — `provision/integration`.
            // The VTA's `vta/provision-integration/request` carried the same
            // payload and already dual-accepted the 0.2 wire form, so the fold
            // was a constant change.
            "https://trusttasks.org/spec/provision/",
            // Framework ACL protocol — the `acl/swap-key` self-service key
            // rotation task (`TASK_ACL_SWAP_KEY_0_1`), now dispatcher-routed.
            "https://trusttasks.org/spec/acl/",
            // ToIP messaging protocol — the transport-agnostic `messaging/ping`
            // liveness/capability probe (`TASK_MESSAGING_PING_0_2`).
            "https://trusttasks.org/spec/messaging/",
            // Delegated task-execution consent. A separate family from
            // `consent/*`, which gates an inbound messaging conversation for an
            // AI agent and whose subject is a platform/conversation pair — it
            // cannot express "approve this task payload".
            "https://trusttasks.org/spec/task-consent/",
            // Canonical audit read — `audit/list`. The VTA's
            // `vta/audit/list-logs` folded onto it in #840 phase A, trading
            // offset pages for the canonical opaque cursor.
            "https://trusttasks.org/spec/audit/",
            // Canonical key custody + signing oracle — the nine-task `keys/*`
            // family authored upstream in dtgwg-trust-tasks-tf#167. The VTA's
            // `vta/keys/*` folded onto it in #840 phase D; holding keys for
            // someone and signing without exporting them is generic to any
            // agent, so the family is top-level rather than VTA-private.
            "https://trusttasks.org/spec/keys/",
            // Canonical Policy Decision Point management — `policy/{list,get,
            // upsert,delete}`. Top-level rather than VTA-private because a
            // policy module is a Rego document with a decision rule, which is
            // generic to any maintainer running a PDP: VTC already serves the
            // same family. This is where the declarative approvals model is
            // read and written, so it is also the surface that made approval
            // posture editable at runtime instead of via config + restart.
            "https://trusttasks.org/spec/policy/",
            // Canonical capability negotiation — `trust-task-discovery/0.3`.
            // Top-level and framework-level rather than VTA-private: "which
            // Trust Tasks do you serve" is a question about any responder, not
            // about an agent's domain, which is why the registry puts it beside
            // the framework spec rather than under a maintainer's namespace.
            // Note the family has no sub-path — the version follows the family
            // name directly.
            "https://trusttasks.org/spec/trust-task-discovery/",
            // Canonical data rooms — `rooms/*`, authored upstream in
            // dtgwg-trust-tasks-tf#346 / #349 / #354. Top-level rather than
            // VTA-private because most of the family is a *host's* surface,
            // not an agent's: a VTC serves it, and so does a standalone room
            // host that is no kind of agent at all.
            //
            // The one member a VTA serves is the oracle side — `rooms/keys/
            // present`, where a member's own VTA mints a scoped presentation
            // for their agent. That is squarely an agent's job, and it is why
            // this prefix appears here for exactly one URI.
            "https://trusttasks.org/spec/rooms/",
            // Canonical personas — `persona/*`, authored upstream in
            // dtgwg-trust-tasks-tf#360. Top-level rather than VTA-private
            // because the family describes a *holder's* self-presentation:
            // which of their own attributes a profile projects, which persona
            // DID a context sees, and what was disclosed to whom. None of that
            // is specific to an agent's domain — a wallet with no VTA in it
            // answers the same questions — so the family sits beside `vault/`
            // and `keys/` rather than under a maintainer's namespace.
            "https://trusttasks.org/spec/persona/",
            // External accounts — `external/*`, authored upstream in
            // dtgwg-trust-tasks-tf#740. Top-level rather than VTA-private:
            // the family describes a key custodian holding identities at
            // clouds and third-party services for the integrations bound to
            // them, which any custodian could serve, not a VTA-specific
            // operation.
            "https://trusttasks.org/spec/external/",
            // An originator's notification and a relayer's relay of it (VTI-NTF-001 – 046).
            "https://trusttasks.org/spec/notifications/",
            // The Human Context Protocol (`hcp/*`), authored in the
            // dtgwg-trust-tasks-tf suite and pinned in `vti-specs-hcp`.
            // Top-level rather than VTA-private: HCP is a protocol between a
            // provider and its clients that any provider could serve; the VTA
            // serves it behind its `hcp` feature (docs/05-design-notes/hcp.md).
            "https://trusttasks.org/spec/hcp/",
        ];
        for uri in ALL_URIS {
            assert!(
                ALLOWED_PREFIXES.iter().any(|p| uri.starts_with(p)),
                "URI must live under one of {ALLOWED_PREFIXES:?}: {uri}"
            );
        }
    }

    #[test]
    fn every_uri_has_maj_min_version_suffix() {
        for uri in ALL_URIS {
            let tail = uri.rsplit('/').next().unwrap();
            let parts: Vec<&str> = tail.split('.').collect();
            assert_eq!(parts.len(), 2, "version must be maj.min only: {uri}");
            assert!(
                parts[0].chars().all(|c| c.is_ascii_digit())
                    && parts[1].chars().all(|c| c.is_ascii_digit()),
                "version components must be digits: {uri}"
            );
        }
    }

    /// The #854 rename-pass guard: every literal-assigned `TASK_*` constant's
    /// `_MAJ_MIN` suffix must match the version segment of the URI it names.
    /// `TASK_ACL_LIST_1_0 = ".../acl/list/0.1"` was exactly the drift this
    /// module carried for months — greppable names that lied about the wire.
    ///
    /// Scans this file's own source text (the same technique as
    /// `vtc-service/tests/trust_task_manifest.rs`) because consts have no
    /// runtime name. Alias-assigned constants (no string literal on the
    /// declaration) are asserted individually below.
    #[test]
    fn constant_suffix_matches_uri_version() {
        let src: String = include_str!("trust_tasks.rs")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let mut checked = 0usize;
        for decl in src.split("pub const TASK_").skip(1) {
            let Some(name_end) = decl.find(':') else {
                continue;
            };
            let name = format!("TASK_{}", &decl[..name_end]);
            // Only literal assignments: `: &str = "https://..."`. Alias
            // assignments (`= crate::protocols::…`) and stray occurrences of
            // the split pattern in other string literals fail the prefix
            // check and are skipped.
            let Some(rest) = decl[name_end..].strip_prefix(": &str = \"") else {
                continue;
            };
            let Some(lit_end) = rest.find('"') else {
                continue;
            };
            let uri = &rest[..lit_end];
            let version = uri.rsplit('/').next().unwrap();
            let expected_suffix = format!("_{}", version.replace('.', "_"));
            assert!(
                name.ends_with(&expected_suffix),
                "constant `{name}` names `{uri}` but its suffix does not match \
                 the URI version `{version}` — rename the constant (the #854 \
                 convention: suffix always mirrors the wire version)"
            );
            checked += 1;
        }
        assert!(
            checked > 100,
            "scanned only {checked} constants — the source scan is broken, not the code"
        );
        // The one alias-assigned constant: `TASK_ACL_SWAP_KEY_0_1` points at
        // `protocols::acl_management::ACL_SWAP_KEY`, which the scan above
        // cannot see through.
        assert!(
            TASK_ACL_SWAP_KEY_0_1.ends_with("/0.1"),
            "acl/swap-key alias drifted from its 0.1 suffix"
        );
    }

    #[test]
    fn no_duplicate_uris() {
        let mut sorted: Vec<&str> = ALL_URIS.to_vec();
        sorted.sort();
        for window in sorted.windows(2) {
            assert_ne!(window[0], window[1], "duplicate URI: {}", window[0]);
        }
    }

    /// Every URI must round-trip through the framework's TypeUri
    /// deserialiser — the wire-format `type` field on a trust-task
    /// document goes through this path. Catches a regression where a
    /// future const is added that doesn't match the framework's
    /// canonical shape.
    #[test]
    fn every_uri_parses_as_framework_type_uri() {
        use std::str::FromStr;
        for uri in ALL_URIS {
            let parsed = trust_tasks_rs::TypeUri::from_str(uri);
            assert!(
                parsed.is_ok(),
                "URI must parse as framework TypeUri: {uri}, error: {:?}",
                parsed.err()
            );
            let parsed = parsed.unwrap();
            // Round-trip via Display must equal the input byte-for-byte.
            assert_eq!(
                parsed.to_string(),
                *uri,
                "URI must round-trip through TypeUri::Display unchanged"
            );
        }
    }
}
