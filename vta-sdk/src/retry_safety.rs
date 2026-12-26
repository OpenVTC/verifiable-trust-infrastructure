//! Retry safety classification for every Trust Task the VTA serves.
//!
//! A client that retries a timed-out request is doing the right thing: the
//! dominant transport fault is a request that never arrived. The dangerous case
//! is the other one — the VTA *did* process it and only the reply was lost — and
//! whether that case is harmful depends entirely on the operation. Deleting an
//! already-deleted DID is free. Creating a second auto-assigned `did:webvh` is
//! not: the first is published in the log with nobody holding a reference to it.
//!
//! Today a caller cannot tell those apart, so it has to guess, and
//! [`crate::client::VtaClient`]'s own retry helpers guess conservatively for
//! everything. This module makes the property explicit and machine-readable, so
//! a retry layer can consult it instead of guessing, and so no new task can be
//! added without someone deciding which case it is.
//!
//! # The classification is about *lost replies*, not about mutation
//!
//! [`RetrySafety::RetrySafe`] does not mean "read-only". It means **a second
//! execution does no harm** — either because the operation converges on the same
//! end state (revoke, disable, delete) or because the duplicate artefact is inert
//! and self-expiring (a spare auth challenge). Both are safe to blind-retry, and
//! that is the only question a retry layer is asking.
//!
//! [`RetrySafety::Keyed`] means the opposite: a second execution leaves a
//! *second durable artefact that persists and matters*. These are the operations
//! that need an idempotency key the VTA dedups on.
//!
//! # Conservative by construction
//!
//! Where an operation's convergence is not obvious from its contract, it is
//! classified [`Keyed`](RetrySafety::Keyed) rather than
//! [`RetrySafe`](RetrySafety::RetrySafe). The asymmetry is deliberate and nearly
//! free: an over-classified task costs one dedup record, while an
//! under-classified one silently loses the protection in exactly the rare
//! lost-reply case the classification exists for. When you tighten one of these,
//! say why in the entry's comment.
//!
//! # This does not gate anything on its own
//!
//! Classification changes how a *keyed* request is handled. A request carrying no
//! idempotency key behaves exactly as it always has, on every task in the table —
//! so adding an entry here can never reject traffic that used to work.

use crate::trust_tasks;

/// What a second execution of a Trust Task costs, when the first one landed and
/// only its reply was lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetrySafety {
    /// No durable effect at all. Retry freely; no dedup record is worth keeping.
    ReadOnly,

    /// Mutating, but a repeat is harmless — it either converges on the same end
    /// state or leaves an inert, self-expiring duplicate. Safe to blind-retry
    /// with no idempotency key.
    RetrySafe,

    /// Non-convergent: a second execution leaves a second durable artefact that
    /// persists and matters. Needs an idempotency key; the response is cached
    /// and replayed to the retry.
    Keyed,

    /// As [`Keyed`](Self::Keyed), but the response carries secret material
    /// (mnemonics, sealed bundles, private keys), so the response is **not**
    /// cached. A replay is recognised and refused with a typed "already
    /// performed" answer rather than a stored copy of the secret — deduping the
    /// effect without turning the dedup store into a second place secrets live.
    KeyedSecret,
}

impl RetrySafety {
    /// Whether a caller may retry this task without an idempotency key.
    pub fn is_blind_retry_safe(self) -> bool {
        matches!(self, Self::ReadOnly | Self::RetrySafe)
    }

    /// Whether the VTA should dedup this task on an idempotency key when one is
    /// supplied.
    pub fn needs_key(self) -> bool {
        matches!(self, Self::Keyed | Self::KeyedSecret)
    }

    /// Whether a replayed request may be answered from the cached response.
    /// False for [`KeyedSecret`](Self::KeyedSecret), whose body is never stored.
    pub fn response_is_replayable(self) -> bool {
        !matches!(self, Self::KeyedSecret)
    }
}

use RetrySafety::{Keyed, KeyedSecret, ReadOnly, RetrySafe};

/// Every URI in [`trust_tasks::ALL_URIS`], with what a lost reply costs it.
///
/// Pinned exhaustively by `every_uri_is_classified` — a new task cannot reach
/// the catalog without an entry here, which is the point. Same discipline as
/// [`trust_tasks::REST_ROUTED_URIS`].
pub const RETRY_SAFETY: &[(&str, RetrySafety)] = &[
    // ── Auth ────────────────────────────────────────────────────────────
    // A spare challenge is inert and expires on its own.
    (trust_tasks::TASK_AUTH_CHALLENGE_0_1, RetrySafe),
    // Consumes the challenge, mints a session. A repeat fails deterministically
    // (challenge spent) or leaves a spare expiring session.
    (trust_tasks::TASK_AUTH_AUTHENTICATE_0_3, RetrySafe),
    (trust_tasks::TASK_AUTH_AUTHENTICATE_0_4, RetrySafe),
    (trust_tasks::TASK_AUTH_AUTHENTICATE_0_5, RetrySafe),
    // Refresh-token *rotation*: the old token is consumed as the new one is
    // issued, so a lost reply leaves the caller holding a spent token and no
    // replacement — locked out until re-auth. The one auth task that genuinely
    // needs the key.
    (trust_tasks::TASK_AUTH_REFRESH_0_2, Keyed),
    // Converges: a repeat finds the sessions already gone and answers
    // `revokedCount: 0`, which the spec makes a success.
    (trust_tasks::TASK_AUTH_REVOKE_SESSION_0_2, RetrySafe),
    (trust_tasks::TASK_AUTH_REVOKE_SESSION_0_3, RetrySafe),
    (trust_tasks::TASK_AUTH_REVOKE_SESSION_0_4, RetrySafe),
    (trust_tasks::TASK_AUTH_WHOAMI_0_1, ReadOnly),
    (trust_tasks::TASK_AUTH_SESSIONS_LIST_0_1, ReadOnly),
    (trust_tasks::TASK_AUTH_PASSKEY_LOGIN_START_0_2, RetrySafe),
    (trust_tasks::TASK_AUTH_PASSKEY_LOGIN_FINISH_0_2, RetrySafe),
    // Consumes a one-shot step-up approval. A lost reply spends the approval
    // without the caller learning it was granted.
    // No looser for being answerable with `recorded`: a bound approval is
    // still a one-shot, and a lost reply still spends it.
    (trust_tasks::TASK_AUTH_STEP_UP_APPROVE_RESPONSE_0_7, Keyed),
    // 0.7 signed for `authentication` (VTI-KEY-089): the same one-shot.
    (trust_tasks::TASK_AUTH_STEP_UP_APPROVE_RESPONSE_0_8, Keyed),
    // ── Device ──────────────────────────────────────────────────────────
    // Registration is keyed by a caller-supplied device identity, so a repeat
    // lands on the same record — but it also mints device credentials, and
    // whether those are re-minted is not visible from the contract. Conservative.
    (trust_tasks::TASK_DEVICE_REGISTER_0_2, Keyed),
    (trust_tasks::TASK_DEVICE_HEARTBEAT_0_3, RetrySafe),
    (trust_tasks::TASK_DEVICE_LIST_0_3, ReadOnly),
    (trust_tasks::TASK_DEVICE_DISABLE_0_1, RetrySafe),
    (trust_tasks::TASK_DEVICE_WIPE_0_2, RetrySafe),
    (trust_tasks::TASK_DEVICE_SET_WAKE_0_2, RetrySafe),
    // ── Messaging ───────────────────────────────────────────────────────
    (trust_tasks::TASK_MESSAGING_PING_0_2, ReadOnly),
    // ── ACL ─────────────────────────────────────────────────────────────
    (trust_tasks::TASK_ACL_LIST_0_4, ReadOnly),
    // Grant is addressed by subject DID + context, so a repeat overwrites the
    // same entry rather than adding a second.
    (trust_tasks::TASK_ACL_GRANT_0_3, RetrySafe),
    (trust_tasks::TASK_ACL_SHOW_0_3, ReadOnly),
    (trust_tasks::TASK_ACL_UPDATE_0_3, RetrySafe),
    (trust_tasks::TASK_ACL_CHANGE_ROLE_0_3, RetrySafe),
    (trust_tasks::TASK_ACL_REVOKE_0_3, RetrySafe),
    // A repeat finds no entry (`subjectNotPresent`) and moves or suspends no
    // dependant again (the spec's retry class `harmless`).
    (trust_tasks::TASK_ACL_REVOKE_0_4, RetrySafe),
    (trust_tasks::TASK_ACL_SHOW_0_5, ReadOnly),
    (trust_tasks::TASK_ACL_SUSPENDED_LIST_0_1, ReadOnly),
    // A repeat finds no suspended dependant (`notFound`) and changes nothing.
    (trust_tasks::TASK_ACL_SUSPENDED_REESTABLISH_0_1, RetrySafe),
    // Swap deletes the current subject's entry as it creates the new one. A lost
    // reply strands the caller: old entry gone, new one unknown to them. This is
    // remediation-plan F6 seen from the wire.
    (trust_tasks::TASK_ACL_SWAP_KEY_0_1, Keyed),
    // AclEntry 0.6 versions of the above, with the same retry behaviour.
    (trust_tasks::TASK_ACL_REVOKE_0_5, RetrySafe),
    (trust_tasks::TASK_ACL_SHOW_0_6, ReadOnly),
    (trust_tasks::TASK_ACL_LIST_0_7, ReadOnly),
    (trust_tasks::TASK_ACL_SUSPENDED_LIST_0_2, ReadOnly),
    // ── Contexts ────────────────────────────────────────────────────────
    (trust_tasks::TASK_CONTEXTS_LIST_1_0, ReadOnly),
    // Allocates an immutable BIP-32 base path. A second create is a second
    // context with a second path — the caller only ever hears about one.
    (trust_tasks::TASK_CONTEXTS_CREATE_1_0, Keyed),
    (trust_tasks::TASK_CONTEXTS_GET_1_0, ReadOnly),
    (trust_tasks::TASK_CONTEXTS_UPDATE_1_0, RetrySafe),
    // Clearing is a set-to-absent: repeating it leaves the same state.
    (trust_tasks::TASK_CONTEXTS_UPDATE_DID_1_2, RetrySafe),
    (trust_tasks::TASK_CONTEXTS_PREVIEW_DELETE_2_0, ReadOnly),
    // A retry after a `hostCleanupFailed` refusal is the point of the code:
    // nothing local went, and host copies already removed count as removed.
    (trust_tasks::TASK_CONTEXTS_DELETE_1_2, RetrySafe),
    // ── Services ────────────────────────────────────────────────────────
    //
    // Every mutation here republishes the agent's did:webvh log, and that log
    // is append-only history. The question is therefore not "does the end state
    // converge" — it does — but "does a repeat leave a second entry", and for
    // an operation that writes one unconditionally it can.
    //
    // `enable` refuses a transport already enabled, so a repeat is a conflict
    // rather than a duplicate, which reads like RetrySafe. It is Keyed anyway:
    // the caller who lost the reply cannot tell that conflict apart from "it
    // never landed", and the cached response is exactly what resolves that.
    (trust_tasks::TASK_SERVICES_LIST_1_1, ReadOnly),
    (trust_tasks::TASK_SERVICES_GET_1_1, ReadOnly),
    (trust_tasks::TASK_SERVICES_ENABLE_1_1, Keyed),
    (trust_tasks::TASK_SERVICES_UPDATE_1_2, Keyed),
    (trust_tasks::TASK_SERVICES_REPORT_0_2, ReadOnly),
    // Disable schedules a drain, and a repeat inside the window would restart
    // it — extending the life of a mediator the operator is decommissioning.
    (trust_tasks::TASK_SERVICES_DISABLE_1_1, Keyed),
    (trust_tasks::TASK_SERVICES_ROLLBACK_1_2, Keyed),
    (trust_tasks::TASK_SERVICES_DRAIN_LIST_1_1, ReadOnly),
    // Destructive and not undoable: the messages the cancelled drain was
    // protecting are already gone by the time a retry arrives.
    (trust_tasks::TASK_SERVICES_DRAIN_CANCEL_1_0, Keyed),
    // ── Keys ────────────────────────────────────────────────────────────
    (trust_tasks::TASK_KEYS_LIST_0_2, ReadOnly),
    (trust_tasks::TASK_KEYS_LIST_0_3, ReadOnly),
    (trust_tasks::TASK_KEYS_LIST_0_4, ReadOnly),
    (trust_tasks::TASK_KEYS_LIST_0_5, ReadOnly),
    // The orphan-key case the OpenVTC retry helper already documents: a lost
    // reply mints a second key nobody references.
    (trust_tasks::TASK_KEYS_CREATE_0_1, Keyed),
    (trust_tasks::TASK_KEYS_CREATE_0_2, Keyed),
    (trust_tasks::TASK_KEYS_CREATE_0_3, Keyed),
    (trust_tasks::TASK_KEYS_CREATE_0_4, Keyed),
    (trust_tasks::TASK_KEYS_IMPORT_0_1, Keyed),
    (trust_tasks::TASK_KEYS_IMPORT_0_2, Keyed),
    (trust_tasks::TASK_KEYS_IMPORT_0_3, Keyed),
    (trust_tasks::TASK_KEYS_IMPORT_0_4, Keyed),
    (trust_tasks::TASK_KEYS_IMPORT_0_5, Keyed),
    // A repeat mints a second wrapping key, held only in memory, single-use,
    // gone in 60 seconds: the inert, self-expiring duplicate `RetrySafe` names.
    (trust_tasks::TASK_KEYS_IMPORT_WRAPPING_KEY_0_1, RetrySafe),
    // 0.2 adds an X-Wing key pair beside the wrapping key: as inert, and as
    // short-lived.
    (trust_tasks::TASK_KEYS_IMPORT_WRAPPING_KEY_0_2, RetrySafe),
    // 0.3 adds an ML-KEM-1024 key pair the same way.
    (trust_tasks::TASK_KEYS_IMPORT_WRAPPING_KEY_0_3, RetrySafe),
    (trust_tasks::TASK_KEYS_SHOW_0_1, ReadOnly),
    (trust_tasks::TASK_KEYS_SHOW_0_2, ReadOnly),
    (trust_tasks::TASK_KEYS_SHOW_0_3, ReadOnly),
    (trust_tasks::TASK_KEYS_SHOW_0_4, ReadOnly),
    (trust_tasks::TASK_KEYS_RENAME_0_1, RetrySafe),
    (trust_tasks::TASK_KEYS_RENAME_0_2, RetrySafe),
    (trust_tasks::TASK_KEYS_REVOKE_0_1, RetrySafe),
    (trust_tasks::TASK_KEYS_REVOKE_0_2, RetrySafe),
    // `RetrySafe`, not `Keyed`: `exportable` is an absolute state, so a second
    // execution converges on the same record rather than leaving a second
    // artefact. That is the property the spec insists on, and it is exactly
    // what makes a blind retry safe — a producer that retried a lost `false`
    // must land on `false`, never toggle back to `true`.
    (trust_tasks::TASK_KEYS_SET_EXPORTABILITY_0_1, RetrySafe),
    (trust_tasks::TASK_KEYS_SET_EXPORTABILITY_0_2, RetrySafe),
    (trust_tasks::TASK_KEYS_SET_EXPORTABILITY_0_3, RetrySafe),
    (trust_tasks::TASK_KEYS_SET_EXPORTABILITY_0_4, RetrySafe),
    // `ReadOnly`, for the same reason as `vta/contexts/secrets` above: it reads
    // one key and changes nothing, so it needs no dedup record and therefore
    // parks no secret in one. The URI it replaces was classified `KeyedSecret`
    // on the stated grounds that "the export guard is one-shot" — there was no
    // guard, and there never had been. The name said mnemonic, the comment said
    // guard, and the code did neither.
    (trust_tasks::TASK_KEYS_EXPORT_SECRET_0_1, ReadOnly),
    (trust_tasks::TASK_KEYS_EXPORT_SECRET_0_2, ReadOnly),
    (trust_tasks::TASK_KEYS_EXPORT_SECRET_0_3, ReadOnly),
    (trust_tasks::TASK_KEYS_EXPORT_SECRET_0_4, ReadOnly),
    // Signing is a pure function of key + payload; the same request signs the
    // same bytes. No durable effect beyond the audit row.
    (trust_tasks::TASK_KEYS_SIGN_0_1, ReadOnly),
    (trust_tasks::TASK_KEYS_SIGN_0_2, ReadOnly),
    (trust_tasks::TASK_KEYS_SIGN_0_3, ReadOnly),
    // The same digest under the same key signs the same bytes (Ed25519 is
    // deterministic; an ES256 retry yields another valid signature). Nothing
    // durable beyond the audit row.
    (trust_tasks::TASK_KEYS_SIGN_SSHSIG_0_1, ReadOnly),
    (trust_tasks::TASK_KEYS_SIGN_SSHSIG_0_2, ReadOnly),
    // The VTA builds the same signing input from the same request (RFC 8785),
    // and a certificate request from the same subject and key; a retry yields
    // another valid signature over it. Nothing durable beyond the audit row.
    (trust_tasks::TASK_KEYS_SIGN_JWS_0_1, ReadOnly),
    (trust_tasks::TASK_KEYS_SIGN_JWS_0_2, ReadOnly),
    (trust_tasks::TASK_KEYS_SIGN_JWS_0_3, ReadOnly),
    (trust_tasks::TASK_KEYS_SIGN_CSR_0_1, ReadOnly),
    // The same components build the same base apart from `created`, which the
    // VTA writes; a retry yields another valid signature over the same
    // components. Nothing durable beyond the audit row.
    (trust_tasks::TASK_KEYS_SIGN_HTTP_MESSAGE_0_1, ReadOnly),
    (trust_tasks::TASK_KEYS_SIGN_CSR_0_2, ReadOnly),
    // The same document and proof configuration hash to the same bytes, and
    // Ed25519 signs them the same way; with `created` left to the VTA a retry
    // is another valid proof. Nothing durable beyond the audit row.
    (trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_1, ReadOnly),
    (trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_2, ReadOnly),
    (trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_3, ReadOnly),
    (trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_4, ReadOnly),
    (trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_5, ReadOnly),
    (trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_6, ReadOnly),
    (trust_tasks::TASK_KEYS_DERIVE_AND_SIGN_0_1, ReadOnly),
    (
        trust_tasks::TASK_KEYS_DERIVE_AND_SIGN_DOCUMENT_0_1,
        ReadOnly,
    ),
    // ── Seeds ───────────────────────────────────────────────────────────
    (trust_tasks::TASK_SEEDS_LIST_1_0, ReadOnly),
    // Rotation re-parents the key hierarchy. A second rotation on a lost reply
    // rotates again, past the seed the caller thinks it landed on.
    (trust_tasks::TASK_SEEDS_ROTATE_1_0, Keyed),
    // `ReadOnly` even though the response carries private keys, and the
    // reasoning is worth keeping because it is not the obvious answer.
    // `KeyedSecret` exists for a task that needs dedup *and* returns a secret,
    // so that the dedup store never becomes a second place secrets live. This
    // task needs no dedup at all: `sideEffects: none`, and a second call
    // returns the same bundle. `ReadOnly` therefore takes the dedup path out
    // altogether (`idempotency.rs` early-returns unless `needs_key()`), so no
    // response body is stored — the same protection, reached by the
    // classification actually being true rather than by a stronger one.
    (trust_tasks::TASK_CONTEXTS_SECRETS_1_0, ReadOnly),
    // 2.0: the keys sealed v3 to the request's `sealingKey`. A retry resends
    // the same document, so the same key; the VTA evaluates a duplicate anew
    // (entitlement and the DID's current keys) and keeps no response. Its one
    // durable effect, the holder-of-record row, converges.
    (trust_tasks::TASK_CONTEXTS_SECRETS_2_0, RetrySafe),
    // ── Audit ───────────────────────────────────────────────────────────
    (trust_tasks::TASK_AUDIT_LIST_0_2, ReadOnly),
    (trust_tasks::TASK_AUDIT_VERIFY_0_1, ReadOnly),
    (trust_tasks::TASK_AUDIT_GET_RETENTION_1_0, ReadOnly),
    (trust_tasks::TASK_AUDIT_UPDATE_RETENTION_1_0, RetrySafe),
    // ── Discovery ───────────────────────────────────────────────────────
    (trust_tasks::TASK_TRUST_TASK_DISCOVERY_0_4, ReadOnly),
    (trust_tasks::TASK_TRUST_TASK_DISCOVERY_0_3, ReadOnly),
    // ── Metrics ─────────────────────────────────────────────────────────
    // A snapshot read: no durable effect, nothing to dedup.
    (trust_tasks::TASK_METRICS_SHOW_0_1, ReadOnly),
    // ── Password vault ──────────────────────────────────────────────────
    (trust_tasks::TASK_VAULT_LIST_0_4, ReadOnly),
    (trust_tasks::TASK_VAULT_GET_0_3, ReadOnly),
    // `Keyed`, not `RetrySafe` (VTI-B062). A repeat is not harmless: without
    // an `id` it creates a second entry, and with one it writes the caller's
    // old value back over any update another writer made in between — a lost
    // update nothing detects. Dedup on the idempotency key replays the first
    // answer instead; a caller wanting the write itself to be safe against
    // concurrent writers passes `expectedVersion`, which upsert already honours.
    (trust_tasks::TASK_VAULT_UPSERT_0_4, Keyed),
    (trust_tasks::TASK_VAULT_DELETE_0_1, RetrySafe),
    (trust_tasks::TASK_VAULT_ARCHIVE_0_1, RetrySafe),
    (trust_tasks::TASK_VAULT_UNARCHIVE_0_1, RetrySafe),
    (trust_tasks::TASK_VAULT_RESTORE_0_1, RetrySafe),
    (trust_tasks::TASK_VAULT_PURGE_0_1, RetrySafe),
    // Release and proxy-login read stored secrets and seal them to the caller.
    // No durable mutation, so a repeat is a repeat read — but the *response* is
    // secret-bearing, which matters to anything that would cache it.
    (trust_tasks::TASK_VAULT_RELEASE_0_2, ReadOnly),
    (trust_tasks::TASK_VAULT_PROXY_LOGIN_0_2, ReadOnly),
    (trust_tasks::TASK_VAULT_SIGN_TRUST_TASK_0_2, ReadOnly),
    // `Keyed`, not `ReadOnly`: on 0.4 a signature can spend a single-use user
    // verification (item 7a). A repeat after a lost reply would be refused as
    // `userVerificationSpent`, and the signature the first attempt made would
    // be lost; dedup on the idempotency key replays it instead.
    (trust_tasks::TASK_VAULT_SIGN_TRUST_TASK_0_4, Keyed),
    // ── did-management (remote DID-hosting control plane) ───────────────
    // Register/publish create a hosted record and a log entry respectively.
    (trust_tasks::TASK_DID_MANAGEMENT_DID_REGISTER_0_1, Keyed),
    (trust_tasks::TASK_DID_MANAGEMENT_DID_DELETE_0_1, RetrySafe),
    (
        trust_tasks::TASK_DID_MANAGEMENT_DID_SET_STATE_0_1,
        RetrySafe,
    ),
    (trust_tasks::TASK_DID_MANAGEMENT_DID_LIST_0_2, ReadOnly),
    (trust_tasks::TASK_DID_MANAGEMENT_DID_INFO_0_1, ReadOnly),
    (
        trust_tasks::TASK_DID_MANAGEMENT_DID_CHECK_NAME_0_1,
        ReadOnly,
    ),
    (
        trust_tasks::TASK_DID_MANAGEMENT_DID_CHANGE_OWNER_0_1,
        RetrySafe,
    ),
    // Rollback is a *relative* step — applying it twice rewinds twice.
    (trust_tasks::TASK_DID_MANAGEMENT_DID_ROLLBACK_0_1, Keyed),
    (
        trust_tasks::TASK_DID_MANAGEMENT_DID_PROBLEM_REPORT_0_1,
        RetrySafe,
    ),
    (trust_tasks::TASK_DID_MANAGEMENT_DOMAIN_CREATE_0_1, Keyed),
    (
        trust_tasks::TASK_DID_MANAGEMENT_DOMAIN_UPDATE_0_1,
        RetrySafe,
    ),
    (
        trust_tasks::TASK_DID_MANAGEMENT_DOMAIN_SET_STATE_0_1,
        RetrySafe,
    ),
    (trust_tasks::TASK_DID_MANAGEMENT_DOMAIN_PURGE_0_1, RetrySafe),
    (
        trust_tasks::TASK_DID_MANAGEMENT_DOMAIN_SET_DEFAULT_0_1,
        RetrySafe,
    ),
    (
        trust_tasks::TASK_DID_MANAGEMENT_DOMAIN_ASSIGN_0_1,
        RetrySafe,
    ),
    (
        trust_tasks::TASK_DID_MANAGEMENT_DOMAIN_UNASSIGN_0_1,
        RetrySafe,
    ),
    (trust_tasks::TASK_DID_MANAGEMENT_SERVER_REGISTER_0_2, Keyed),
    (trust_tasks::TASK_DID_MANAGEMENT_SERVER_HEALTH_0_1, ReadOnly),
    (
        trust_tasks::TASK_DID_MANAGEMENT_SERVER_STATS_SYNC_0_1,
        RetrySafe,
    ),
    (
        trust_tasks::TASK_DID_MANAGEMENT_REGISTRY_ADMIN_REGISTER_0_2,
        Keyed,
    ),
    (
        trust_tasks::TASK_DID_MANAGEMENT_REGISTRY_DEREGISTER_0_1,
        RetrySafe,
    ),
    // ── Config + management ─────────────────────────────────────────────
    (trust_tasks::TASK_CONFIG_SHOW_0_1, ReadOnly),
    (trust_tasks::TASK_CONFIG_PATCH_0_1, RetrySafe),
    (trust_tasks::TASK_MANAGEMENT_RELOAD_SERVICES_1_0, RetrySafe),
    // ── Passkey VMs ─────────────────────────────────────────────────────
    (
        trust_tasks::TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_1,
        RetrySafe,
    ),
    (
        trust_tasks::TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_2,
        RetrySafe,
    ),
    // Enrolment adds a verification method to the DID document — a second
    // submission adds a second.
    (trust_tasks::TASK_PASSKEY_VMS_ENROLL_SUBMIT_0_2, Keyed),
    (trust_tasks::TASK_PASSKEY_VMS_LIST_0_1, ReadOnly),
    (trust_tasks::TASK_PASSKEY_VMS_REVOKE_0_1, RetrySafe),
    // ── Provisioning ────────────────────────────────────────────────────
    // Mints a DID, keys, an ACL grant and an authorization VC, and returns them
    // HPKE-sealed. Non-convergent in every one of those, and the response is the
    // secret bundle. Remediation-plan F3.
    (trust_tasks::TASK_PROVISION_INTEGRATION_0_3, KeyedSecret),
    (trust_tasks::TASK_PROVISION_INTEGRATION_0_4, KeyedSecret),
    (trust_tasks::TASK_PROVISION_INTEGRATION_0_5, KeyedSecret),
    // ── WebVH servers ───────────────────────────────────────────────────
    (trust_tasks::TASK_WEBVH_SERVERS_LIST_1_0, ReadOnly),
    (trust_tasks::TASK_WEBVH_SERVERS_REGISTER_1_0, Keyed),
    (trust_tasks::TASK_WEBVH_SERVERS_REMOVE_1_0, RetrySafe),
    (trust_tasks::TASK_WEBVH_SERVERS_DOMAINS_0_1, ReadOnly),
    (trust_tasks::TASK_WEBVH_SERVERS_RECONCILE_0_1, RetrySafe),
    // Destructive, but convergent: once the slot is gone a repeat removes
    // nothing — the same reasoning as `dids/delete` below. The one hazard is a
    // host that re-allocates the slot id, and two guards already close it: the
    // VTA re-derives orphanhood (a re-allocated slot with a local record is
    // refused outright), and `expectedDid` refuses a slot that no longer serves
    // what the caller saw.
    (trust_tasks::TASK_WEBVH_SERVERS_RETIRE_ORPHAN_0_1, RetrySafe),
    // ── WebVH DIDs ──────────────────────────────────────────────────────
    (trust_tasks::TASK_VTA_DIDS_LIST_0_1, ReadOnly),
    (trust_tasks::TASK_VTA_DIDS_GET_0_1, ReadOnly),
    (trust_tasks::TASK_VTA_DIDS_GET_0_2, ReadOnly),
    (trust_tasks::TASK_VTA_DIDS_GET_0_3, ReadOnly),
    // A preview (no `previewId`) writes only a plan, and a repeat supersedes it
    // — the sweep destroys the first plan's keys. An apply spends its plan, so a
    // repeat cannot create a second identity: it is refused `previewStale`. But
    // a lost reply to an apply leaves the caller without the new DID and its
    // publication artefacts, which only the cached response can return: keyed,
    // and replayed (the response carries public material only).
    (trust_tasks::TASK_VTA_DIDS_CREATE_1_2, Keyed),
    (trust_tasks::TASK_VTA_DIDS_CREATE_1_3, Keyed),
    (trust_tasks::TASK_VTA_DIDS_CREATE_1_4, Keyed),
    // A read of the identity's log and custodian records; changes nothing.
    (trust_tasks::TASK_VTA_DIDS_KEYS_LIST_1_1, ReadOnly),
    (trust_tasks::TASK_VTA_DIDS_KEYS_LIST_1_2, ReadOnly),
    // Every request signs again and records again (vta/dids/attest/0.1, *A
    // repeated request*): a second execution leaves a second record.
    (trust_tasks::TASK_VTA_DIDS_ATTEST_0_1, Keyed),
    // As create: a preview writes only a plan (a repeat supersedes it, and the
    // sweep destroys the first plan's successor key), and an apply spends its
    // plan, so a repeat cannot append a second entry: it resumes the same one
    // or is refused `previewStale`. A lost reply to an apply leaves the caller
    // without the new `versionId` and, self-published, the entry to publish:
    // keyed, and replayed (public material only).
    (trust_tasks::TASK_VTA_DIDS_UPDATE_1_1, Keyed),
    (trust_tasks::TASK_VTA_DIDS_UPDATE_1_2, Keyed),
    (trust_tasks::TASK_VTA_DIDS_UPDATE_1_3, Keyed),
    // As update: a preview writes only a plan (a repeat supersedes it, and the
    // sweep destroys the first plan's pending keys), and an apply spends its
    // plan, so a repeat cannot add a second key: it resumes the same entry or
    // is refused `previewStale`. A lost reply to an apply leaves the caller
    // without the new `versionId` and the key's identifier: keyed, and
    // replayed (public material only).
    (trust_tasks::TASK_VTA_DIDS_KEYS_ADD_1_1, Keyed),
    (trust_tasks::TASK_VTA_DIDS_KEYS_ADD_1_2, Keyed),
    (trust_tasks::TASK_VTA_DIDS_KEYS_ADD_1_3, Keyed),
    (trust_tasks::TASK_VTA_DIDS_KEYS_ADD_1_4, Keyed),
    // As keys/add: a preview writes only a plan (a repeat supersedes it, and
    // the sweep destroys the first plan's pending successors), and an apply
    // spends its plan, so a repeat cannot rotate twice: it resumes the same
    // entry or is refused `previewStale`. A lost reply to an apply leaves the
    // caller without the new `versionId`, the successors' identifiers and the
    // switch time: keyed, and replayed (public material only).
    (trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_1, Keyed),
    (trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_2, Keyed),
    (trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_3, Keyed),
    // As keys/rotate: a preview writes only a plan, and an apply spends it, so
    // a repeat cannot retire twice — it resumes the same entry or is refused
    // `previewStale`. A lost reply to an apply leaves the caller without the
    // new `versionId` and the rotation's end: keyed, and replayed (public
    // material only).
    (trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_1, Keyed),
    (trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_2, Keyed),
    (trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_3, Keyed),
    (trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_5, Keyed),
    // As keys/retire: a preview writes only a plan, and an apply spends it, so
    // a repeat cannot revoke twice — it resumes the same entry or is refused
    // `previewStale` (a key already revoked is `keyNotFound`). Keyed, so a
    // lost reply is replayed with the new `versionId` (public material only).
    (trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_1, Keyed),
    (trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_2, Keyed),
    (trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_3, Keyed),
    (trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_5, Keyed),
    (trust_tasks::TASK_VTA_DIDS_UPGRADE_1_1, Keyed),
    (trust_tasks::TASK_VTA_DIDS_UPGRADE_1_2, Keyed),
    (trust_tasks::TASK_VTA_DIDS_UPGRADE_1_3, Keyed),
    (trust_tasks::TASK_VTA_DIDS_UPGRADE_1_5, Keyed),
    (trust_tasks::TASK_VTA_DIDS_CREATE_1_5, Keyed),
    (trust_tasks::TASK_VTA_DIDS_POSTURE_SET_1_0, Keyed),
    (trust_tasks::TASK_VTA_DIDS_POSTURE_SET_1_1, Keyed),
    (trust_tasks::TASK_VTA_DIDS_METHODS_LIST_0_1, ReadOnly),
    // Fetches public DID material and changes nothing the VTA keeps.
    (trust_tasks::TASK_VTA_DIDS_RESOLVE_0_1, ReadOnly),
    (trust_tasks::TASK_VTA_DIDS_RESOLVE_0_2, ReadOnly),
    (trust_tasks::TASK_VTA_DIDS_RESOLVE_0_3, ReadOnly),
    // The finding that opened all of this. Production callers use
    // `WebvhPathMode::AutoAssign`, so a retried create is assigned a *different*
    // path: the first DID stays published in the log with no local reference.
    // An explicit path would collide and surface as a Conflict; auto-assign
    // silently orphans.
    (trust_tasks::TASK_WEBVH_DIDS_CREATE_1_2, Keyed),
    (trust_tasks::TASK_WEBVH_DIDS_GET_1_0, ReadOnly),
    // Deleting an already-deleted DID answers not-found, which is deterministic
    // and therefore never retried.
    (trust_tasks::TASK_WEBVH_DIDS_DELETE_1_0, RetrySafe),
    // Each update appends a log entry; two updates append two.
    (trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_0, Keyed),
    (trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_1, Keyed),
    (trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_4, Keyed),
    (trust_tasks::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0, Keyed),
    (trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_5, Keyed),
    (trust_tasks::TASK_WEBVH_DIDS_ROTATE_KEYS_1_1, Keyed),
    // ── did:webs DIDs ───────────────────────────────────────────────────
    // Every create incepts a new AID: a retried one is a second DID.
    (trust_tasks::TASK_VTA_WEBS_DIDS_CREATE_0_1, Keyed),
    (trust_tasks::TASK_VTA_WEBS_DIDS_CREATE_0_2, Keyed),
    (trust_tasks::TASK_VTA_WEBS_DIDS_GET_0_1, ReadOnly),
    // Each update and rotation appends events to the key event log; two append
    // two (a second rotation installs a key the first committed).
    (trust_tasks::TASK_VTA_WEBS_DIDS_UPDATE_0_1, Keyed),
    (trust_tasks::TASK_VTA_WEBS_DIDS_ROTATE_KEYS_0_1, Keyed),
    // A repeated delete finds the DID deactivated, publishes nothing and only
    // retries the slot removal: it converges.
    (trust_tasks::TASK_VTA_WEBS_DIDS_DELETE_0_1, RetrySafe),
    // `RetrySafe` where its two neighbours above are `Keyed`, and the difference
    // is convergence rather than caution. `update` and `rotate-keys` append a
    // log entry, so a second execution leaves a second durable artefact. A
    // realign appends nothing: it re-derives its plan from the document current
    // at execution time and renames records to match, so a repeat finds every
    // record already aligned and moves none. `a_second_run_has_nothing_left_to_do`
    // in `operations::did_webvh::realign` is that property, pinned.
    (trust_tasks::TASK_WEBVH_DIDS_REALIGN_KEYS_1_0, RetrySafe),
    (trust_tasks::TASK_WEBVH_DIDS_REGISTER_WITH_SERVER_1_0, Keyed),
    (trust_tasks::TASK_WEBVH_AGENT_NAME_LIST_1_1, ReadOnly),
    (trust_tasks::TASK_WEBVH_AGENT_NAME_CHECK_1_0, ReadOnly),
    (trust_tasks::TASK_WEBVH_AGENT_NAME_SET_1_0, RetrySafe),
    (trust_tasks::TASK_WEBVH_AGENT_NAME_REMOVE_1_0, RetrySafe),
    (trust_tasks::TASK_WEBVH_AGENT_NAME_DISABLE_1_0, RetrySafe),
    (trust_tasks::TASK_WEBVH_AGENT_NAME_ENABLE_1_0, RetrySafe),
    // ── DID templates ───────────────────────────────────────────────────
    (trust_tasks::TASK_DID_TEMPLATES_LIST_3_1, ReadOnly),
    // Addressed by template name, so a repeat overwrites rather than duplicates.
    (trust_tasks::TASK_DID_TEMPLATES_CREATE_3_1, RetrySafe),
    (trust_tasks::TASK_DID_TEMPLATES_GET_3_1, ReadOnly),
    (trust_tasks::TASK_DID_TEMPLATES_UPDATE_3_1, RetrySafe),
    (trust_tasks::TASK_DID_TEMPLATES_LIST_3_2, ReadOnly),
    (trust_tasks::TASK_DID_TEMPLATES_CREATE_3_2, RetrySafe),
    (trust_tasks::TASK_DID_TEMPLATES_GET_3_2, ReadOnly),
    (trust_tasks::TASK_DID_TEMPLATES_UPDATE_3_2, RetrySafe),
    (trust_tasks::TASK_DID_TEMPLATES_LIST_3_3, ReadOnly),
    (trust_tasks::TASK_DID_TEMPLATES_CREATE_3_3, RetrySafe),
    (trust_tasks::TASK_DID_TEMPLATES_GET_3_3, ReadOnly),
    (trust_tasks::TASK_DID_TEMPLATES_UPDATE_3_3, RetrySafe),
    (trust_tasks::TASK_DID_TEMPLATES_LIST_3_4, ReadOnly),
    (trust_tasks::TASK_DID_TEMPLATES_CREATE_3_4, RetrySafe),
    (trust_tasks::TASK_DID_TEMPLATES_GET_3_4, ReadOnly),
    (trust_tasks::TASK_DID_TEMPLATES_UPDATE_3_4, RetrySafe),
    (trust_tasks::TASK_DID_TEMPLATES_DELETE_2_0, RetrySafe),
    // Render is a pure function of template + variables.
    (trust_tasks::TASK_DID_TEMPLATES_RENDER_2_0, ReadOnly),
    // 3.0 carries the same operations with a wider template schema, so the
    // retry properties are identical — a create is still addressed by name and
    // still overwrites rather than duplicates.
    // ── Backup ──────────────────────────────────────────────────────────
    // The descriptor flow. `initiate-export` stages the encrypted state and
    // answers with the descriptor — including `transportToken`, the bearer
    // credential that fetches the whole VTA under its passphrase — so its reply
    // is the secret one and must never sit in the dedup store. `complete-export`
    // only acknowledges: it returns `{bundleId, downloaded}` and no bytes. (This
    // comment used to say complete returned the encrypted state, and the two
    // classifications were swapped to match.) All four non-abort verbs are
    // non-convergent: a repeat mints another bundle or re-commits.
    // `initiate-export/1.1`'s chunked reply carries no bearer token, but its
    // `stream` reply does, and one classification covers the URI.
    (trust_tasks::TASK_BACKUP_INITIATE_EXPORT_1_1, KeyedSecret),
    (trust_tasks::TASK_BACKUP_COMPLETE_EXPORT_1_0, Keyed),
    (trust_tasks::TASK_BACKUP_INITIATE_IMPORT_1_1, Keyed),
    (trust_tasks::TASK_BACKUP_FINALIZE_IMPORT_1_1, Keyed),
    (trust_tasks::TASK_BACKUP_ABORT_1_0, RetrySafe),
    // Non-consuming: a repeat returns the same bytes and at most slides the
    // bundle's expiry again, within its ceiling. Not `ReadOnly` because it does
    // record the index as served and extend that expiry.
    (trust_tasks::TASK_BACKUP_GET_CHUNK_1_0, RetrySafe),
    // Idempotent per index by construction — the manifest fixes each index's
    // bytes before any arrive, so a repeat stores nothing new (`stored: false`).
    (trust_tasks::TASK_BACKUP_PUT_CHUNK_1_0, RetrySafe),
    // ── Health + restore ────────────────────────────────────────────────
    (trust_tasks::TASK_VTA_HEALTH_DETAILS_0_1, ReadOnly),
    (trust_tasks::TASK_VTA_RESTORE_STATUS_0_1, ReadOnly),
    // ── Attestation ─────────────────────────────────────────────────────
    (trust_tasks::TASK_ATTESTATION_STATUS_0_1, ReadOnly),
    // A fresh quote per request, but no state changes: a repeat with the same
    // nonce yields equivalent evidence for the same verifier.
    (trust_tasks::TASK_ATTESTATION_REPORT_0_1, ReadOnly),
    (trust_tasks::TASK_ATTESTATION_CONFIG_REPORT_0_1, ReadOnly),
    // One-time: a repeat is refused once the entropy is gone, and the reply is
    // the (sealed) root mnemonic, which never sits in the dedup store.
    (
        trust_tasks::TASK_ATTESTATION_MNEMONIC_EXPORT_1_1,
        KeyedSecret,
    ),
    (
        trust_tasks::TASK_ATTESTATION_MNEMONIC_EXPORT_1_2,
        KeyedSecret,
    ),
    (
        trust_tasks::TASK_ATTESTATION_MNEMONIC_EXPORT_1_3,
        KeyedSecret,
    ),
    // A status read over the export window: no durable effect, no secret in
    // the reply.
    (trust_tasks::TASK_ATTESTATION_MNEMONIC_STATUS_0_2, ReadOnly),
    // ── Consent (DTTE) ──────────────────────────────────────────────────
    // A consent request is addressed by the payload digest it binds, so a
    // repeat lands on the same pending request.
    (trust_tasks::TASK_CONSENT_REQUEST_1_0, RetrySafe),
    (trust_tasks::TASK_CONSENT_DECISION_1_0, RetrySafe),
    (trust_tasks::TASK_TASK_CONSENT_DECISION_0_2, RetrySafe),
    // 0.2 signed for `authentication` (VTI-KEY-089): the same decision.
    (trust_tasks::TASK_TASK_CONSENT_DECISION_0_3, RetrySafe),
    (trust_tasks::TASK_CONSENT_REVOKE_1_0, RetrySafe),
    (trust_tasks::TASK_CONSENT_LIST_1_1, ReadOnly),
    (trust_tasks::TASK_CONSENT_APPROVER_SET_1_0, RetrySafe),
    (trust_tasks::TASK_CONSENT_APPROVER_LIST_1_0, ReadOnly),
    // ── Credentials ─────────────────────────────────────────────────────
    // Every issuance mints a new credential id; a lost reply leaves one issued
    // and unknown to the holder.
    (trust_tasks::TASK_VTA_CREDENTIALS_ISSUE_0_2, Keyed),
    (trust_tasks::TASK_VTA_CREDENTIALS_REVOKE_0_1, RetrySafe),
    // A read, like `acl/list` and `policy/list`. No durable effect, nothing to
    // dedup, and `status` is derived at read time — so a retry is not merely
    // safe, it is the way to get a fresher answer.
    (trust_tasks::TASK_VTA_CREDENTIALS_LIST_0_2, ReadOnly),
    // ── Memory ──────────────────────────────────────────────────────────
    (trust_tasks::TASK_VTA_MEMORY_PUT_0_1, RetrySafe),
    (trust_tasks::TASK_VTA_MEMORY_LIST_0_1, ReadOnly),
    // 0.2 is versioned (#2115): a replayed unconditional put takes a second
    // version, so a device syncing the context sees a change that never
    // happened — `Keyed`, like `vta/app-state/put`. (A conditional one
    // converges on its own, but the class is per task type.) 0.1 keeps its
    // class: its clients have no change feed to mislead.
    (trust_tasks::TASK_VTA_MEMORY_PUT_0_2, Keyed),
    (trust_tasks::TASK_VTA_MEMORY_DELETE_0_2, RetrySafe),
    (trust_tasks::TASK_VTA_MEMORY_LIST_0_2, ReadOnly),
    (trust_tasks::TASK_VTA_MEMORY_GET_0_1, ReadOnly),
    (trust_tasks::TASK_VTA_MEMORY_PUT_0_3, Keyed),
    (trust_tasks::TASK_VTA_MEMORY_DELETE_0_3, RetrySafe),
    (trust_tasks::TASK_VTA_MEMORY_LIST_0_3, ReadOnly),
    (trust_tasks::TASK_VTA_MEMORY_GET_0_2, ReadOnly),
    (trust_tasks::TASK_VTA_MEMORY_LIST_0_4, ReadOnly),
    (trust_tasks::TASK_VTA_MEMORY_GET_0_3, ReadOnly),
    // ── Hidden-vetting PCS engine (`vta/pcs/*`) ─────────────────────────
    // A second create is a second application with a second key.
    (trust_tasks::TASK_VTA_PCS_APPLICATIONS_CREATE_0_1, Keyed),
    (trust_tasks::TASK_VTA_PCS_APPLICATIONS_SHOW_0_1, ReadOnly),
    // A retry after a lost reply would answer `notFound`; keyed so it gets
    // the original answer.
    (trust_tasks::TASK_VTA_PCS_APPLICATIONS_DELETE_0_1, Keyed),
    // Replaces an attestation with the same tag, so a repeat converges.
    (trust_tasks::TASK_VTA_PCS_VERIFY_ATTESTATION_0_1, RetrySafe),
    // Builds a proof and stores nothing; the challenge is spent at the
    // community, not here.
    (trust_tasks::TASK_VTA_PCS_PROVE_0_1, ReadOnly),
    // A repeat replaces the blinding state for the same label; the client sends
    // whichever request it received last, and it unblinds.
    (trust_tasks::TASK_VTA_PCS_ROOT_REQUEST_0_1, RetrySafe),
    // A repeat finds no enrolment in flight; keyed so it gets the original answer.
    (trust_tasks::TASK_VTA_PCS_ROOT_ACCEPT_0_1, Keyed),
    // A repeat is refused `alreadyInFlight`, a lost first reply strands the
    // draw: keyed so the retry is answered with the commitments it would have
    // had. They are blinded; the serials never leave the VTA.
    (trust_tasks::TASK_VTA_PCS_TOKENS_REQUEST_0_1, Keyed),
    (trust_tasks::TASK_VTA_PCS_TOKENS_ACCEPT_0_1, Keyed),
    (trust_tasks::TASK_VTA_PCS_TOKENS_ABANDON_0_1, Keyed),
    // Spends a token: a second execution is a second attestation and a second
    // token gone.
    (trust_tasks::TASK_VTA_PCS_ATTEST_0_1, Keyed),
    (trust_tasks::TASK_VTA_PCS_VETTER_SHOW_0_1, ReadOnly),
    // Converges: a repeat finds the engine already holding the bound key and answers
    // `recovered: false`, changing nothing.
    (trust_tasks::TASK_VTA_PCS_VETTER_RECOVER_0_1, RetrySafe),
    // ── Voter role (`vta/pcs/voter/*`, `vta/pcs/vote`) ──────────────────
    // A repeat before the ticket is held answers with the request already kept,
    // under the same key and blinding state, so a replayed answer still unblinds.
    (trust_tasks::TASK_VTA_PCS_VOTER_REGISTER_0_2, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_VOTER_REGISTER_0_3, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_VOTER_REGISTER_0_5, RetrySafe),
    // Signs a read as the member and keeps nothing: a repeat is another signed read.
    (trust_tasks::TASK_VTA_PCS_VOTER_READ_0_2, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_VOTER_READ_0_3, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_VOTER_READ_0_6, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_VOTER_READ_0_7, RetrySafe),
    // ── Member events engine (`vta/pcs/member/*`) ───────────────────────
    // Each request draws fresh blinding state and replaces the last for its classes, so a
    // retry must get the original document, whose answer the kept state unblinds.
    (trust_tasks::TASK_VTA_PCS_MEMBER_ENROL_REQUEST_0_1, Keyed),
    // 0.2 adds a feedback form's class (VTI-EVT-295): fresh blinding state each time too.
    (trust_tasks::TASK_VTA_PCS_MEMBER_ENROL_REQUEST_0_2, Keyed),
    // A repeat finds no enrolment in flight; keyed so it gets the original answer.
    (trust_tasks::TASK_VTA_PCS_MEMBER_ENROL_ACCEPT_0_1, Keyed),
    (trust_tasks::TASK_VTA_PCS_MEMBER_ENROL_ACCEPT_0_2, Keyed),
    // Each execution is a new attestation under a new one-time key: keyed so a retry is
    // answered with the same document rather than a second one the community would take as
    // another document.
    (trust_tasks::TASK_VTA_PCS_MEMBER_ATTEST_0_1, Keyed),
    // 0.2 adds the anonymous board posts (VTI-EVT-253): each a new document under a new
    // one-time key, so keyed for the same reason.
    (trust_tasks::TASK_VTA_PCS_MEMBER_ATTEST_0_2, Keyed),
    // A repeat finds no request in flight; keyed so it gets the original answer.
    (trust_tasks::TASK_VTA_PCS_VOTER_ACCEPT_0_1, Keyed),
    // Not `Keyed`, though each execution is a new cast under a new one-time key:
    // answering a retry from a record means keeping the response, and with it the
    // ballot, beside the caller. Nothing is lost by it. A client whose response was
    // lost never held the first cast, so never sent it, and every cast under one
    // ticket carries the same tag, of which the ballot box counts one ballot
    // (VTI-VOT-031, VTI-VOT-041). What a repeat leaves is one more cast's hash in the
    // voter's own record, which admits no cast. A client that holds a cast resends
    // that document and never calls again for the same ballot.
    (trust_tasks::TASK_VTA_PCS_VOTE_0_2, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_VOTE_0_3, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_VOTE_0_4, RetrySafe),
    // Keeping a receipt already kept stores nothing new.
    (trust_tasks::TASK_VTA_PCS_VOTER_RECEIPT_0_1, RetrySafe),
    // A read of what is kept: a repeat is the same answer.
    (trust_tasks::TASK_VTA_PCS_VOTER_RECEIPTS_LIST_0_1, RetrySafe),
    // As vote: a new encrypted cast each time, and its response, kept, would tie the
    // caller to the cast's tag.
    (trust_tasks::TASK_VTA_PCS_VOTE_ENCRYPTED_0_3, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_VOTE_ENCRYPTED_0_4, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_VOTE_ENCRYPTED_0_5, RetrySafe),
    // The trustee role: the transport key and the dealing are fixed on first use and
    // derived again after, so a repeat is the same enrolment or dealing re-signed —
    // which the ballot box answers as the first. keys keeps a share that is a
    // function of the board; justify and decrypt keep nothing.
    (trust_tasks::TASK_VTA_PCS_TRUSTEE_ENROL_0_2, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_TRUSTEE_ENROL_0_3, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_TRUSTEE_ENROL_0_4, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_TRUSTEE_DEAL_0_3, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_TRUSTEE_DEAL_0_4, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_TRUSTEE_DEAL_0_5, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_TRUSTEE_KEYS_0_3, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_TRUSTEE_KEYS_0_4, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_TRUSTEE_KEYS_0_5, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_3, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_4, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_TRUSTEE_JUSTIFY_0_5, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_TRUSTEE_DECRYPT_0_2, RetrySafe),
    // Signs a read as the trustee and keeps nothing.
    (trust_tasks::TASK_VTA_PCS_TRUSTEE_READ_0_2, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_TRUSTEE_READ_0_3, RetrySafe),
    (trust_tasks::TASK_VTA_PCS_TRUSTEE_READ_0_4, RetrySafe),
    // ── Witnessed party (`vta/witness/*`) ───────────────────────────────
    // Each step is safe to repeat (`vta/_shared/0.6/CONVENTIONS.md` §5): a
    // repeated open is an unsent, expiring session; a repeated present builds a
    // fresh submit document, and the witness spends its challenge on the first
    // it accepts; a repeated accept of the same outcome is answered again and
    // stores nothing new.
    (trust_tasks::TASK_VTA_WITNESS_OPEN_0_2, RetrySafe),
    (trust_tasks::TASK_VTA_WITNESS_PRESENT_0_2, RetrySafe),
    (trust_tasks::TASK_VTA_WITNESS_ACCEPT_0_2, RetrySafe),
    // A read of what accept stored.
    (trust_tasks::TASK_VTA_WITNESS_LIST_0_2, ReadOnly),
    // ── Notifications (`notifications/*`, `vta/notifications/*`) ────────
    // The second retry class (VTI-OPS-060, VTI-NTF-021): the recipient holds one
    // record per originator and `notificationId`, replaced only by a higher
    // `revision`, so a repeat of the same revision changes nothing and is
    // answered with the same receipt. Dismissing a dismissed notification
    // answers `changed: false`.
    (trust_tasks::TASK_NOTIFICATIONS_NOTIFY_0_1, RetrySafe),
    (trust_tasks::TASK_NOTIFICATIONS_RELAY_0_1, RetrySafe),
    (trust_tasks::TASK_VTA_NOTIFICATIONS_DISMISS_0_1, RetrySafe),
    // `vta/notifications/deposit`: retry class 2 by specification — the VTA holds one record
    // per originator and notificationId, so a repeat of the same document (or another
    // document carrying the same revision) changes nothing and answers the same receipt.
    (trust_tasks::TASK_VTA_NOTIFICATIONS_DEPOSIT_0_1, RetrySafe),
    // Reads of what the VTA holds; nothing is marked or sent.
    (trust_tasks::TASK_VTA_NOTIFICATIONS_LIST_0_1, ReadOnly),
    (trust_tasks::TASK_VTA_NOTIFICATIONS_SHOW_0_1, ReadOnly),
    // ── The member's calendar (`vta/calendar/*`, VTI-CAL-001 – 071) ──────────
    // Reads of what the VTA holds.
    (trust_tasks::TASK_VTA_CALENDAR_LIST_0_1, ReadOnly),
    (trust_tasks::TASK_VTA_CALENDAR_LIST_0_3, ReadOnly),
    (trust_tasks::TASK_VTA_CALENDAR_LIST_0_4, ReadOnly),
    (trust_tasks::TASK_VTA_CALENDAR_AGENDA_LIST_0_1, ReadOnly),
    // An item is kept once per session: a repeat answers the item unchanged, and a seat the
    // community already holds for the registration answers `changed: false` there.
    (trust_tasks::TASK_VTA_CALENDAR_AGENDA_ADD_0_1, RetrySafe),
    // Removing what is gone answers `notFound`; a released seat released again changes nothing.
    (trust_tasks::TASK_VTA_CALENDAR_AGENDA_REMOVE_0_1, RetrySafe),
    (trust_tasks::TASK_VTA_CALENDAR_SETTINGS_SHOW_0_1, ReadOnly),
    (trust_tasks::TASK_VTA_CALENDAR_FEEDS_LIST_0_1, ReadOnly),
    (
        trust_tasks::TASK_VTA_CALENDAR_POLLS_SETTINGS_SHOW_0_1,
        ReadOnly,
    ),
    (trust_tasks::TASK_VTA_CALENDAR_EXPORT_0_1, ReadOnly),
    (trust_tasks::TASK_VTA_CALENDAR_RECEIPTS_LIST_0_1, ReadOnly),
    // Set-a-state writes: a repeat changes nothing more. `sync` reads the communities
    // again, which tells them nothing they did not already answer.
    (trust_tasks::TASK_VTA_CALENDAR_SYNC_0_1, RetrySafe),
    (
        trust_tasks::TASK_VTA_CALENDAR_SETTINGS_UPDATE_0_1,
        RetrySafe,
    ),
    (trust_tasks::TASK_VTA_CALENDAR_ALERTS_SET_0_1, RetrySafe),
    (trust_tasks::TASK_VTA_CALENDAR_ALERTS_CLEAR_0_1, RetrySafe),
    (trust_tasks::TASK_VTA_CALENDAR_FEEDS_REVOKE_0_1, RetrySafe),
    (trust_tasks::TASK_VTA_CALENDAR_BUSY_SHARE_0_1, RetrySafe),
    // A choice set to a value: repeating it sets the same value.
    (
        trust_tasks::TASK_VTA_CALENDAR_POLLS_SETTINGS_SET_0_1,
        RetrySafe,
    ),
    // A receipt is kept once per document; a repeat answers `alreadyKept`.
    (
        trust_tasks::TASK_VTA_CALENDAR_RECEIPTS_DEPOSIT_0_1,
        RetrySafe,
    ),
    // Creates a feed whose address is returned once: a repeat must not mint a second,
    // and the answer carries a bearer credential.
    (trust_tasks::TASK_VTA_CALENDAR_FEEDS_CREATE_0_1, KeyedSecret),
    // ── Calendar connectors (VTI-CAL-100 – 118) ───────────────────────────
    (trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_LIST_0_1, ReadOnly),
    (trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_1, ReadOnly),
    // A second create holds a second connector (the specification's third retry class).
    (trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_1, Keyed),
    // A `state` is accepted once: a repeat after success is answered with the stored
    // response, and one after a refusal is refused again (the second class).
    (
        trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_AUTHORIZE_COMPLETE_0_1,
        RetrySafe,
    ),
    // Set-a-state: the same change again changes nothing (`reauthorize` answers a fresh
    // request, which the older one is replaced by).
    (
        trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_1,
        RetrySafe,
    ),
    // Removing one already `removing` answers it again; one forgotten is `notFound`.
    (
        trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_1,
        RetrySafe,
    ),
    (
        trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_2,
        RetrySafe,
    ),
    // 0.2 (VTI-CAL-119 – 126), classed as 0.1 is. A create answering a device authorization
    // is still Keyed: a repeat must not open a second, and its user code is never recorded
    // for redelivery (VTI-CAL-121) — a redelivery is absorbed with no body, never replayed.
    (trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_LIST_0_2, ReadOnly),
    (trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_2, ReadOnly),
    (trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_2, Keyed),
    (
        trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_2,
        RetrySafe,
    ),
    // What this VTA offers: reads configuration and counts connectors.
    (
        trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_PROVIDERS_LIST_0_1,
        ReadOnly,
    ),
    // 0.3 (VTI-CAL-127 – 132), classed as 0.2 is: a create is the third class, an update
    // and a remove the second, and the reasons of providers/list 0.2 are a read.
    (trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_LIST_0_3, ReadOnly),
    (trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_3, ReadOnly),
    (trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_3, Keyed),
    (
        trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_3,
        RetrySafe,
    ),
    (
        trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_3,
        RetrySafe,
    ),
    (
        trust_tasks::TASK_VTA_CALENDAR_CONNECTORS_PROVIDERS_LIST_0_2,
        ReadOnly,
    ),
    // ── Events hosted by a person (`vta/events/*`, VTI-PEV-001 – 043) ─────
    // Reads of what the VTA holds.
    (trust_tasks::TASK_VTA_EVENTS_LIST_0_1, ReadOnly),
    (trust_tasks::TASK_VTA_EVENTS_SHOW_0_1, ReadOnly),
    // A second create holds a second event.
    (trust_tasks::TASK_VTA_EVENTS_CREATE_0_1, Keyed),
    // Set-a-state writes: applying a change again leaves the event as it is; publishing,
    // cancelling or deleting again is refused (`notDraft`, `notPublished`, `notFound`),
    // which a retry reads as done.
    (trust_tasks::TASK_VTA_EVENTS_UPDATE_0_1, RetrySafe),
    (trust_tasks::TASK_VTA_EVENTS_PUBLISH_0_1, RetrySafe),
    (trust_tasks::TASK_VTA_EVENTS_CANCEL_0_1, RetrySafe),
    (trust_tasks::TASK_VTA_EVENTS_DELETE_0_1, RetrySafe),
    // A repeat finds each invitee already invited and sends nothing new; revoking a revoked
    // invitation answers it as it stands; a repeated decision is refused `notPending`.
    (trust_tasks::TASK_VTA_EVENTS_INVITATIONS_SEND_0_1, RetrySafe),
    (
        trust_tasks::TASK_VTA_EVENTS_INVITATIONS_REVOKE_0_1,
        RetrySafe,
    ),
    (
        trust_tasks::TASK_VTA_EVENTS_REGISTRATIONS_LIST_0_1,
        ReadOnly,
    ),
    (
        trust_tasks::TASK_VTA_EVENTS_REGISTRATIONS_DECIDE_0_1,
        RetrySafe,
    ),
    // Answering a person's invitation (VTI-PEV-032 – 036). `list` reads what the VTA holds.
    // `show` reads the event from its host; opening it again tells the host nothing new.
    // `respond` sends one document per request `id`: a retry under the same key resends that
    // document, or answers from the reply already kept (VTI-PEV-034) — keyed, so the client
    // holds the key stable across attempts.
    (trust_tasks::TASK_VTA_EVENTS_INVITED_LIST_0_1, ReadOnly),
    (trust_tasks::TASK_VTA_EVENTS_INVITED_SHOW_0_1, RetrySafe),
    (trust_tasks::TASK_VTA_EVENTS_INVITED_RESPOND_0_1, Keyed),
    // Finding a time with contacts (VTI-PEV-050 – 063). `create` makes a new request each time
    // it is sent, so it is keyed. `close` and `delete` repeated find the request closed or gone
    // and change nothing (a second close makes no second draft). `invited/show` reads the
    // request from its host again; `invited/answer` sends one document per request key, a
    // retry resending it (VTI-PEV-063, VTI-PEV-034). `settings/set` sets a state.
    (trust_tasks::TASK_VTA_FINDTIME_CREATE_0_1, Keyed),
    (trust_tasks::TASK_VTA_FINDTIME_SHOW_0_1, ReadOnly),
    (trust_tasks::TASK_VTA_FINDTIME_LIST_0_1, ReadOnly),
    (trust_tasks::TASK_VTA_FINDTIME_CLOSE_0_1, RetrySafe),
    (trust_tasks::TASK_VTA_FINDTIME_DELETE_0_1, RetrySafe),
    (trust_tasks::TASK_VTA_FINDTIME_INVITED_LIST_0_1, ReadOnly),
    (trust_tasks::TASK_VTA_FINDTIME_INVITED_SHOW_0_1, RetrySafe),
    (trust_tasks::TASK_VTA_FINDTIME_INVITED_ANSWER_0_1, Keyed),
    (trust_tasks::TASK_VTA_FINDTIME_SETTINGS_SET_0_1, RetrySafe),
    (trust_tasks::TASK_VTA_FINDTIME_SETTINGS_SHOW_0_1, ReadOnly),
    // ── Collection (`vta/collection/*`, VTI-NTF-082 – 091) ───────────────
    // Retry class 2 by specification: a claim by the client already holding it
    // is a renewal that sets the end again, and releasing a claim that is
    // already released, or none, changes nothing.
    (trust_tasks::TASK_VTA_COLLECTION_CLAIM_0_1, RetrySafe),
    (trust_tasks::TASK_VTA_COLLECTION_RELEASE_0_1, RetrySafe),
    (trust_tasks::TASK_VTA_COLLECTION_LIST_0_1, ReadOnly),
    // Retry class 1 and 2 by specification (#1049): `show` reads; `set` sets a
    // state, so a repeat of the same value answers `changed: false` and does
    // nothing (VTI-NTF-095).
    (trust_tasks::TASK_VTA_COLLECTION_SETTINGS_SHOW_0_1, ReadOnly),
    (trust_tasks::TASK_VTA_COLLECTION_SETTINGS_SET_0_1, RetrySafe),
    // ── External accounts (`external/*`) ────────────────────────────────
    (trust_tasks::TASK_EXTERNAL_ACCOUNTS_LIST_0_2, ReadOnly),
    (trust_tasks::TASK_EXTERNAL_ACCOUNTS_GET_0_2, ReadOnly),
    (trust_tasks::TASK_EXTERNAL_ACCOUNTS_SETUP_0_1, ReadOnly),
    // Writes canary objects and deletes them again, and records the report on
    // the account; a second probe converges on the same state.
    (trust_tasks::TASK_EXTERNAL_ACCOUNTS_PROBE_0_2, RetrySafe),
    // A create names its id, so a retry after a lost reply answers
    // `alreadyExists` instead of the account it made. Keyed so the retry gets
    // the original answer.
    (trust_tasks::TASK_EXTERNAL_ACCOUNTS_CREATE_0_2, Keyed),
    (trust_tasks::TASK_EXTERNAL_ACCOUNTS_UPDATE_0_2, RetrySafe),
    // The sealed bundle opens once (its wrapping key is single-use), so a
    // blind retry fails where the first succeeded. The response is only a
    // fingerprint, never the secret, so caching it is safe.
    (trust_tasks::TASK_EXTERNAL_ACCOUNTS_SECRET_SET_0_1, Keyed),
    (
        trust_tasks::TASK_EXTERNAL_ACCOUNTS_BINDINGS_GRANT_0_2,
        RetrySafe,
    ),
    (
        trust_tasks::TASK_EXTERNAL_ACCOUNTS_BINDINGS_REVOKE_0_2,
        Keyed,
    ),
    (trust_tasks::TASK_EXTERNAL_ACCOUNTS_KEYS_ROTATE_0_2, Keyed),
    // State transitions refuse a second application (`invalidTransition`),
    // so a lost reply needs the original answer replayed, not a refusal.
    (trust_tasks::TASK_EXTERNAL_ACCOUNTS_SUSPEND_0_2, Keyed),
    (trust_tasks::TASK_EXTERNAL_ACCOUNTS_RESUME_0_2, Keyed),
    (trust_tasks::TASK_EXTERNAL_ACCOUNTS_ARCHIVE_0_2, Keyed),
    (trust_tasks::TASK_EXTERNAL_ACCOUNTS_RESTORE_0_2, Keyed),
    (trust_tasks::TASK_EXTERNAL_ACCOUNTS_DELETE_0_1, Keyed),
    // Issuance is idempotent in effect: a second credential for the same scope,
    // or a second set of presigned requests, is harmless and expires within the
    // binding's TTL ceiling (`issue/0.3`, Retries). The response carries a
    // sealed credential, so it must never be cached — which `RetrySafe`
    // guarantees by keeping no record at all. A `responseTooLarge` refusal is
    // answered by splitting the batch into new, smaller requests (consumer
    // item 5) — not by sending this one again — and spent none of the
    // binding's rate.
    (trust_tasks::TASK_EXTERNAL_CREDENTIALS_ISSUE_0_3, RetrySafe),
    // 0.4: 0.3's request and response, sealed v2 to a published X-Wing key.
    (trust_tasks::TASK_EXTERNAL_CREDENTIALS_ISSUE_0_4, RetrySafe),
    // 0.5: 0.4's request plus `sealingKey`, sealed v3 to that key alone. A
    // retry resends the same document, so the same key.
    (trust_tasks::TASK_EXTERNAL_CREDENTIALS_ISSUE_0_5, RetrySafe),
    // The room oracle mints a presentation and **stores nothing** — the spec's
    // own `sideEffects: none`. A second execution leaves this VTA's state
    // byte-identical, which is what `RetrySafe` means; it does not mean the
    // call is read-only, and this one signs.
    //
    // Not `Keyed`, and the reasoning is worth stating because the conservative
    // instinct points the other way: a retry mints a second short-lived leaf,
    // and two live presentations sound worse than one. They are not. Both
    // confer exactly what the first did, both expire on the same 4-hour bound,
    // and a caller that lost the reply has no way to use the one it never saw.
    // Keying it would buy a dedup record against a duplicate that costs
    // nothing, at the price of failing a retry the caller legitimately needs.
    (trust_tasks::TASK_ROOMS_KEYS_PRESENT_0_2, RetrySafe),
    // 0.3 as 0.2: a retry mints another leaf no longer-lived than the first (the same
    // `validUntil` narrows it the same way, and one now in the past is refused) and writes a
    // second audit row of a mint that did happen. `grantId` decides nothing.
    (trust_tasks::TASK_ROOMS_KEYS_PRESENT_0_3, RetrySafe),
    // Signs and records the disclosure, like `rooms/keys/present`: a retry makes a
    // second presentation of the same claims for the same audience and nonce,
    // which the verifier accepts at most once, and a second record of a
    // disclosure that happened. Nothing a duplicate confers is new.
    (trust_tasks::TASK_VAULT_CREDENTIALS_PRESENT_0_1, RetrySafe),
    // Reads one stored credential and returns its body. Nothing is written.
    (trust_tasks::TASK_VAULT_CREDENTIALS_GET_0_2, ReadOnly),
    // Reads group state and returns plaintext. Nothing is written, and a second
    // execution is indistinguishable from one.
    (trust_tasks::TASK_ROOMS_KEYS_OPEN_0_2, ReadOnly),
    (trust_tasks::TASK_ROOMS_KEYS_OPEN_0_3, ReadOnly),
    // A pure derivation: the same request yields the same key, and nothing is
    // stored but the audit line.
    (trust_tasks::TASK_ROOMS_KEYS_FILE_KEY_0_2, ReadOnly),
    (trust_tasks::TASK_ROOMS_KEYS_FILE_KEY_0_3, ReadOnly),
    // Converges: a repeat for the same room, member and invitation returns the
    // KeyPackage the first one minted (recipient item 3), and leaves nothing behind.
    (trust_tasks::TASK_ROOMS_KEYS_KEY_PACKAGE_0_2, RetrySafe),
    // Joining is once. A retry after a lost reply finds the group already
    // present and fails `alreadyJoined` — so without a key the caller cannot
    // tell "my join was lost" from "my join worked and the reply was", and the
    // conservative reading strands a member who is actually in.
    (trust_tasks::TASK_ROOMS_KEYS_WELCOME_0_1, Keyed),
    // Idempotent by specification: a replayed commit is success with the epoch
    // unchanged. That property exists precisely so delivery can retry, and
    // keying it would add a dedup record to something already deduplicated by
    // the epoch it names.
    (trust_tasks::TASK_ROOMS_KEYS_COMMIT_0_1, RetrySafe),
    // Rungs are identified by epoch and one already held is never replaced, so a
    // redelivery stores nothing and reports the same reachability. A lost reply
    // costs the caller the answer, never the state. The floor only rises: applying it
    // twice discards nothing more and reports the same floor.
    (trust_tasks::TASK_ROOMS_KEYS_CHAIN_0_2, RetrySafe),
    // Idempotent by epoch on both halves: a rung already held is never replaced,
    // and re-fetching from the host yields the same rungs. A retry that arrives
    // after the first succeeded stores nothing and reports the same reach. The floor the
    // host serves only rises — idempotent as the rungs are.
    (trust_tasks::TASK_ROOMS_KEYS_BACKFILL_0_2, RetrySafe),
    // As 0.2: a verified floor only rises, so a redelivery discards nothing more.
    (trust_tasks::TASK_ROOMS_KEYS_CHAIN_0_3, RetrySafe),
    (trust_tasks::TASK_ROOMS_KEYS_BACKFILL_0_3, RetrySafe),
    // A read changes nothing at the host: it serves the same record, and this
    // agent opens it again. What it may change here is the agent's own epoch
    // state — before refusing, it applies relayed commits and keeps epoch links
    // (trust-tasks-tf #848) — and both are idempotent by epoch, exactly as
    // `rooms/keys/commit` and `rooms/keys/backfill` above, so a retry repeats
    // nothing. What a retry costs is one more disclosure of the presentation to
    // the host, which is why it is safe rather than free.
    // `Keyed`, and the reason is that "harmless duplicate" is not quite true
    // here. A second anchor supersedes the first and says the same thing, so it
    // converges on state — but each attempt appends a permanent witnessed log
    // entry AND rotates the room DID's update key. Both are durable artefacts
    // that persist and matter, which is what `Keyed` is for.
    (trust_tasks::TASK_ROOMS_OWNER_ANCHOR_0_1, Keyed),
    (trust_tasks::TASK_ROOMS_KEYS_READ_0_1, RetrySafe),
    // 0.1 for each of up to 32 keys. The repair it may make applies the commits and keeps
    // the links the host relays — a retry finds them applied and fetches nothing.
    (trust_tasks::TASK_ROOMS_KEYS_READ_0_2, RetrySafe),
    (trust_tasks::TASK_ROOMS_KEYS_READ_0_3, RetrySafe),
    (trust_tasks::TASK_ROOMS_KEYS_READ_0_4, RetrySafe),
    // Same, over a listing. The room may have moved between attempts, so two
    // tries can differ — that is the room changing, not the task misbehaving,
    // and `headVersion` is what tells them apart.
    // `lastPrune` passes through from the host: still a read, stores nothing.
    (trust_tasks::TASK_ROOMS_KEYS_BROWSE_0_3, RetrySafe),
    // 0.3 over list/0.6's rows: still a read, stores nothing.
    (trust_tasks::TASK_ROOMS_KEYS_BROWSE_0_4, RetrySafe),
    // 0.4, in either order and a page at a time: still a read, stores nothing. A resend
    // with the same cursor reads the same position again.
    (trust_tasks::TASK_ROOMS_KEYS_BROWSE_0_5, RetrySafe),
    // 0.5 within an exclusive `beforeVersion`: still a read, stores nothing.
    (trust_tasks::TASK_ROOMS_KEYS_BROWSE_0_6, RetrySafe),
    (trust_tasks::TASK_ROOMS_KEYS_BROWSE_0_7, RetrySafe),
    // Sealing is a pure function of the key and the bytes, and it stores nothing:
    // a lost reply costs the caller a round trip, never any state. Re-sealing the
    // same body yields a different nonce, which is correct and changes nothing. The
    // optional signature over the body (`signAsPrincipal`) is a pure function of the
    // body and the key too: a retry signs and seals again and leaves this VTA's state as
    // it was.
    (trust_tasks::TASK_ROOMS_KEYS_SEAL_0_2, RetrySafe),
    (trust_tasks::TASK_ROOMS_KEYS_SEAL_0_3, RetrySafe),
    // `sideEffects: none` — the VTA completes, signs and returns one document and keeps
    // neither it nor the presentation. A retry mints a second short-lived leaf and a second
    // signature over the SAME document `id`, so whichever copy reaches the host is the one
    // operation the host's duplicate-execution record keys on. Not `Keyed`: caching the
    // answer would buy nothing a host does not already dedupe, and the client that lost
    // the reply legitimately needs it again. Completing an acceptance checks the
    // KeyPackage this VTA minted and leaves it unused — a Welcome consumes it — so a
    // repeat completes it again, as the lost-answer retry of the acceptance needs.
    (trust_tasks::TASK_ROOMS_KEYS_ACT_0_8, RetrySafe),
    (trust_tasks::TASK_ROOMS_KEYS_ACT_0_9, RetrySafe),
    (trust_tasks::TASK_ROOMS_KEYS_ACT_0_10, RetrySafe),
    (trust_tasks::TASK_ROOMS_KEYS_ACT_0_11, RetrySafe),
    (trust_tasks::TASK_ROOMS_KEYS_ACT_0_12, RetrySafe),
    (trust_tasks::TASK_ROOMS_KEYS_ACT_0_13, RetrySafe),
    // `rooms/keys/watch/0.1` *A repeated request*: it sets a state. Re-arming a watch already
    // armed at the same watermark keeps its address and answers the same; cancelling one
    // the VTA does not hold answers `armed: false` (VTI-OPS-060's second class).
    (trust_tasks::TASK_ROOMS_KEYS_WATCH_0_1, RetrySafe),
    // A live renewal extends the lease of the same watch at the same address; a repeat is
    // harmless (rooms/keys/watch/0.2, *A repeated request*).
    (trust_tasks::TASK_ROOMS_KEYS_WATCH_0_2, RetrySafe),
    (trust_tasks::TASK_ROOMS_KEYS_WATCH_0_3, RetrySafe),
    // A one-way signal: the VTA passes it on once to the client that armed the watch and
    // forgets the watch, which a repeat finds gone and drops.
    (trust_tasks::TASK_ROOMS_CHANGED_0_1, RetrySafe),
    // A read: names each entry's member and can carry the member's own labels.
    (trust_tasks::TASK_ROOMS_KEYS_LIST_0_2, RetrySafe),
    // Idempotent by specification (`rooms/keys/label/0.1` *Retry safety*): each detail is
    // replaced, not appended, so a repeat leaves the label as the first left it and answers
    // `changed: false`. No key needed — there is nothing a repeat could duplicate.
    (trust_tasks::TASK_ROOMS_KEYS_LABEL_0_1, RetrySafe),
    (trust_tasks::TASK_ROOMS_KEYS_LABEL_0_2, RetrySafe),
    // 0.2's read, which can also carry the member's read markers.
    (trust_tasks::TASK_ROOMS_KEYS_LIST_0_3, RetrySafe),
    (trust_tasks::TASK_ROOMS_KEYS_LIST_0_4, RetrySafe),
    // Idempotent by specification (`rooms/keys/read-marker/set/0.1` *Retry safety*,
    // VTI-OPS-060's second class): a repeated forward set finds the marker where it put it
    // and answers `moved: false`; a repeated rewind finds it equal. A late forward set after
    // a rewind is the client's to avoid (it SHOULD NOT retry one issued before a rewind).
    (trust_tasks::TASK_ROOMS_KEYS_READ_MARKER_SET_0_1, RetrySafe),
    (trust_tasks::TASK_ROOMS_KEYS_READ_MARKER_SET_0_2, RetrySafe),
    // `rooms/keys/read-marker/moved/0.1` is not here: the VTA sends it and serves nothing
    // under it, as `rooms/keys/changed/0.1`, so it is not in `ALL_URIS`.
    // A read, as `rooms/keys/read` is: the host serves the same records and this agent
    // opens and judges them again. A retry costs another disclosure of the presentation.
    (trust_tasks::TASK_ROOMS_KEYS_PROFILE_READ_0_1, RetrySafe),
    (trust_tasks::TASK_ROOMS_KEYS_PROFILE_READ_0_2, RetrySafe),
    // Convergent: the profile is one record per epoch, so a second write replaces the
    // first at the same key with the same profile (one more version, the same end state),
    // and a second clear finds the record already retracted and changes nothing. The
    // specification says as much of `contended`: retrying is safe.
    (trust_tasks::TASK_ROOMS_KEYS_PROFILE_WRITE_0_1, RetrySafe),
    (trust_tasks::TASK_ROOMS_KEYS_PROFILE_WRITE_0_2, RetrySafe),
    // Issuance mints a NEW credential with a fresh id on every call, so a retry
    // without a key leaves a second durable artefact that persists and matters —
    // two memberships for one member, or two grants where the owner meant one.
    // `Keyed` rather than `KeyedSecret`: a room credential is presented to a host
    // on every operation, so it is not secret material, and replaying the cached
    // response is exactly what a caller who lost the reply wants — the same
    // credential rather than another one.
    (trust_tasks::TASK_ROOMS_OWNER_INVITE_0_1, Keyed),
    // Convergent, unlike its `Keyed` neighbours here: the issuance verbs each
    // mint a fresh credential, so a second execution leaves a second durable
    // artefact — this one mints nothing. A host keys a room by its `roomId`, so
    // registering the same room twice converges on the one row rather than
    // creating a second.
    //
    // A host MAY answer the repeat as a conflict rather than a no-op, so a
    // retry can report an error over a registration that in fact succeeded.
    // That is a worse *message*, not a worse world, which is the distinction
    // this axis is about.
    // A second execution also delivers the room's list again, which
    // a host answers as accepted. Its `revocation` reports the list at the host *now*, so a
    // retry's answer is the more current one, not a worse one.
    (trust_tasks::TASK_ROOMS_OWNER_REGISTER_0_2, RetrySafe),
    // 0.2's, with the room's record retention and signal delay passed to the host's
    // create: a repeat names the same settings, and a host holding the room already
    // answers as above.
    (trust_tasks::TASK_ROOMS_OWNER_REGISTER_0_3, RetrySafe),
    (trust_tasks::TASK_ROOMS_OWNER_ISSUE_MEMBERSHIP_0_1, Keyed),
    (trust_tasks::TASK_ROOMS_OWNER_ISSUE_AUTHORITY_0_2, Keyed),
    (trust_tasks::TASK_ROOMS_OWNER_ISSUE_AUTHORITY_0_3, Keyed),
    // Founding converges: a second execution is refused `alreadyExists` and
    // changes nothing, so a retry after a lost reply reports a refusal over a
    // group that in fact exists — a worse message, not a worse world.
    (trust_tasks::TASK_ROOMS_OWNER_GROUP_CREATE_0_1, RetrySafe),
    (trust_tasks::TASK_ROOMS_OWNER_GROUP_CREATE_0_2, RetrySafe),
    // `Keyed`, because the answer is the only copy of something. The Welcome
    // exists in the response and nowhere else once the admission is applied:
    // a retry after a lost reply is refused `alreadyMember`, and the member can
    // then never join without a removal and a fresh admission. Replaying the
    // cached response is exactly what that caller needs. Not `KeyedSecret`:
    // the Welcome is sealed to the newcomer's KeyPackage and opens nothing for
    // anyone else, including whoever holds the cached copy. A repeat is answered with
    // the kept Welcome (item 8), but only until the agent's next advance of the room or
    // 24 hours, so a key still covers a retry later than that. An `earlierRemovalRefused`
    // refusal did nothing of the request, so its repeat under a new key is a new request,
    // as the code's meaning says.
    (trust_tasks::TASK_ROOMS_OWNER_GROUP_ADD_0_3, Keyed),
    (trust_tasks::TASK_ROOMS_OWNER_GROUP_ADD_0_4, Keyed),
    // `Keyed`, like add. A second execution after a lost reply is refused
    // `notMember` — the removal happened, but the caller is told the member was never
    // there, and an operator reading that may conclude the wrong person was named; on an
    // attributed room it signs nothing new either. The first answer — `withdrawn`, the
    // list in force and the epoch — is what happened. Nothing in it is secret. An
    // `earlierRemovalRefused` refusal changed nothing of the request, so its repeat under
    // a new key is a new request, as the code's meaning says.
    (trust_tasks::TASK_ROOMS_OWNER_GROUP_REMOVE_0_4, Keyed),
    (trust_tasks::TASK_ROOMS_OWNER_GROUP_REMOVE_0_5, Keyed),
    // `Keyed`. With withdrawals, a second execution signs a second list carrying the same
    // withdrawals again at a later `revokedAt` — harmless to a host, but a list that grows
    // with every lost reply and a second sequence the caller asked for once. Replaying the
    // first answer reports the list and each host's outcome. With nothing to withdraw it is
    // a re-delivery and could simply run again; the key costs nothing there.
    (trust_tasks::TASK_ROOMS_OWNER_REVOKE_0_1, Keyed),
    (trust_tasks::TASK_ROOMS_OWNER_REVOKE_0_2, Keyed),
    // `RetrySafe`: `rooms/owner/retire/0.1` defines its own repeat (*Repeats*, item 1). The
    // VTA records the retirement before signing anything and answers a repeat from that
    // record — the same `retiredAt`, list, head and deactivation, nothing signed again — so
    // a second execution after a lost reply converges on the first, and a retirement cut off
    // part way resumes from its record (VTI-VTA-021).
    (trust_tasks::TASK_ROOMS_OWNER_RETIRE_0_1, RetrySafe),
    // `Keyed`, like add and remove. A second execution after a lost reply is not
    // refused — it renews again, advancing the room a second epoch the caller
    // asked for once, and every member's key holder then has two commits to
    // apply instead of one. Replaying the first answer reports the one renewal
    // that happened. Nothing in the answer is secret. An `earlierRemovalRefused` refusal
    // did nothing of the request, as at add.
    (trust_tasks::TASK_ROOMS_OWNER_GROUP_RENEW_0_2, Keyed),
    (trust_tasks::TASK_ROOMS_OWNER_GROUP_RENEW_0_3, Keyed),
    (trust_tasks::TASK_VTA_MEMORY_DELETE_0_1, RetrySafe),
    // ── Application state ───────────────────────────────────────────────
    //
    // `put` and `put-many` are `Keyed`, and the reason is worth stating
    // because a future reader will be tempted to "optimise" them.
    //
    // A `put` carrying `expectedVersion` genuinely converges: the replay
    // fails its own precondition and one record results. But the class is
    // per URI, not per payload, and a `put` WITHOUT the precondition does
    // not converge — the replay writes twice and takes two values of the
    // namespace counter, so every consumer watching that namespace's change
    // feed sees a change that never happened. Since one URI carries both
    // shapes, the conservative reading this module already prescribes
    // applies: where convergence is not obvious from the contract, classify
    // `Keyed`. The `expectedVersion` path simply benefits twice.
    //
    // `put-many` is worse still: partial application in `independent` mode
    // means a blind replay's conflicts differ from the first attempt's.
    //
    // `delete` converges — a second delete finds the tombstone, returns
    // `existed: false`, and deliberately does NOT take a new counter value,
    // so a watcher sees nothing.
    (trust_tasks::TASK_VTA_APP_STATE_GET_1_0, ReadOnly),
    (trust_tasks::TASK_VTA_APP_STATE_PUT_1_1, Keyed),
    (trust_tasks::TASK_VTA_APP_STATE_LIST_1_1, ReadOnly),
    (trust_tasks::TASK_VTA_APP_STATE_DELETE_1_0, RetrySafe),
    (trust_tasks::TASK_VTA_APP_STATE_GET_MANY_1_0, ReadOnly),
    (trust_tasks::TASK_VTA_APP_STATE_PUT_MANY_1_1, Keyed),
    // ── Policy ──────────────────────────────────────────────────────────
    (trust_tasks::TASK_POLICY_LIST_0_3, ReadOnly),
    (trust_tasks::TASK_POLICY_GET_0_1, ReadOnly),
    (trust_tasks::TASK_POLICY_UPSERT_0_3, RetrySafe),
    (trust_tasks::TASK_POLICY_DELETE_0_1, RetrySafe),
    // ─── Persona slice ───────────────────────────────────────────────────
    //
    // Writes are `Keyed`, following the `app-state` precedent and for its
    // stated reason: without a precondition a replay writes twice and bumps
    // the counter twice, so a watcher sees a change that never happened. The
    // `expectedVersion` path simply benefits twice.
    //
    // Deletes are `RetrySafe` because they converge — a repeat finds a
    // tombstone, returns `existed: false`, and deliberately takes no new
    // counter value. Had it taken one, delete would have had to be `Keyed`
    // like the writes.
    //
    // Two entries are worth reading twice. `disclosure/preview` looks like a
    // read and is `Keyed`: it mints a single-use token that `present`
    // consumes, so a replayed preview hands out a second authorisation to
    // disclose. And `disclosure/present` is `Keyed` because a replay is a
    // SECOND RELEASE OF PERSONAL DATA to a third party and a second permanent
    // record of it — the one task in this family where a lost reply must never
    // be retried blind.
    (
        trust_tasks::TASK_PERSONA_ATTRIBUTE_PUT_1_1,
        RetrySafety::Keyed,
    ),
    (
        trust_tasks::TASK_PERSONA_ATTRIBUTE_GET_1_0,
        RetrySafety::ReadOnly,
    ),
    (
        trust_tasks::TASK_PERSONA_ATTRIBUTE_LIST_1_0,
        RetrySafety::ReadOnly,
    ),
    (
        trust_tasks::TASK_PERSONA_ATTRIBUTE_DELETE_1_0,
        RetrySafety::RetrySafe,
    ),
    // Converges: a version already purged is not held, so a retry purges
    // nothing and succeeds.
    (
        trust_tasks::TASK_PERSONA_ATTRIBUTE_PURGE_VERSION_1_0,
        RetrySafety::RetrySafe,
    ),
    // Converges in effect — the steps are ordered so a retry of an interrupted
    // promote finishes it, reusing the attributes it made — but a retry of a
    // COMPLETED one finds no local face and answers notFound, which reads as a
    // failure to a caller whose first attempt succeeded. Keyed, so the replay
    // returns the first response.
    (
        trust_tasks::TASK_PERSONA_ATTRIBUTE_PROMOTE_1_1,
        RetrySafety::Keyed,
    ),
    // Both converge: a repeat retire takes no version and clears whatever is
    // still bound; a repeat reinstate of an active face changes nothing.
    (
        trust_tasks::TASK_PERSONA_PROFILE_RETIRE_1_0,
        RetrySafety::RetrySafe,
    ),
    (
        trust_tasks::TASK_PERSONA_PROFILE_REINSTATE_1_0,
        RetrySafety::RetrySafe,
    ),
    (
        trust_tasks::TASK_PERSONA_PROFILE_USAGE_1_0,
        RetrySafety::ReadOnly,
    ),
    (
        trust_tasks::TASK_PERSONA_PROFILE_TIMELINE_1_1,
        RetrySafety::ReadOnly,
    ),
    // Each execution makes a new face with a new id.
    (
        trust_tasks::TASK_PERSONA_PROFILE_COMPOSE_1_1,
        RetrySafety::Keyed,
    ),
    (
        trust_tasks::TASK_PERSONA_PROFILE_COMPOSE_1_2,
        RetrySafety::Keyed,
    ),
    (
        trust_tasks::TASK_PERSONA_PROFILE_PUT_1_1,
        RetrySafety::Keyed,
    ),
    (
        trust_tasks::TASK_PERSONA_PROFILE_GET_1_0,
        RetrySafety::ReadOnly,
    ),
    (
        trust_tasks::TASK_PERSONA_PROFILE_LIST_1_0,
        RetrySafety::ReadOnly,
    ),
    (
        trust_tasks::TASK_PERSONA_PROFILE_DELETE_1_0,
        RetrySafety::RetrySafe,
    ),
    (trust_tasks::TASK_PERSONA_WORLD_PUT_1_1, RetrySafety::Keyed),
    (
        trust_tasks::TASK_PERSONA_WORLD_LIST_1_0,
        RetrySafety::ReadOnly,
    ),
    (
        trust_tasks::TASK_PERSONA_WORLD_DELETE_1_0,
        RetrySafety::RetrySafe,
    ),
    (
        trust_tasks::TASK_PERSONA_BINDING_SET_1_0,
        RetrySafety::Keyed,
    ),
    (
        trust_tasks::TASK_PERSONA_BINDING_SET_1_1,
        RetrySafety::Keyed,
    ),
    (
        trust_tasks::TASK_PERSONA_BINDING_GET_1_0,
        RetrySafety::ReadOnly,
    ),
    (
        trust_tasks::TASK_PERSONA_BINDING_GET_1_1,
        RetrySafety::ReadOnly,
    ),
    (
        trust_tasks::TASK_PERSONA_BINDING_LIST_1_0,
        RetrySafety::ReadOnly,
    ),
    (
        trust_tasks::TASK_PERSONA_CONTACT_DELETE_1_0,
        RetrySafety::RetrySafe,
    ),
    (
        trust_tasks::TASK_PERSONA_CONTACT_PUT_1_2,
        RetrySafety::Keyed,
    ),
    (
        trust_tasks::TASK_PERSONA_CONTACT_PUT_1_3,
        RetrySafety::Keyed,
    ),
    (
        trust_tasks::TASK_PERSONA_CONTACT_GET_1_1,
        RetrySafety::ReadOnly,
    ),
    (
        trust_tasks::TASK_PERSONA_CONTACT_LIST_1_1,
        RetrySafety::ReadOnly,
    ),
    (
        trust_tasks::TASK_PERSONA_CONTACT_LISTS_PUT_1_1,
        RetrySafety::Keyed,
    ),
    (
        trust_tasks::TASK_PERSONA_CONTACT_LISTS_LIST_1_0,
        RetrySafety::ReadOnly,
    ),
    (
        trust_tasks::TASK_PERSONA_CONTACT_LISTS_SHOW_1_0,
        RetrySafety::ReadOnly,
    ),
    (
        trust_tasks::TASK_PERSONA_CONTACT_LISTS_DELETE_1_0,
        RetrySafety::RetrySafe,
    ),
    (
        trust_tasks::TASK_PERSONA_DISCLOSURE_PREVIEW_1_0,
        RetrySafety::Keyed,
    ),
    (
        trust_tasks::TASK_PERSONA_DISCLOSURE_PREVIEW_1_1,
        RetrySafety::Keyed,
    ),
    (
        trust_tasks::TASK_PERSONA_DISCLOSURE_PRESENT_1_0,
        RetrySafety::Keyed,
    ),
    (
        trust_tasks::TASK_PERSONA_DISCLOSURE_HISTORY_1_0,
        RetrySafety::ReadOnly,
    ),
    (
        trust_tasks::TASK_PERSONA_DISCLOSURE_HISTORY_1_1,
        RetrySafety::ReadOnly,
    ),
    (
        trust_tasks::TASK_PERSONA_CORRELATION_ANALYZE_1_2,
        RetrySafety::ReadOnly,
    ),
    (
        trust_tasks::TASK_PERSONA_RENDERERS_LIST_1_0,
        RetrySafety::ReadOnly,
    ),
    // A compile-time table describing the agent's vocabulary. Reads nothing,
    // writes nothing, and returns the same answer to every caller.
    (
        trust_tasks::TASK_PERSONA_CLAIM_TYPES_LIST_1_0,
        RetrySafety::ReadOnly,
    ),
    (
        trust_tasks::TASK_PERSONA_LOCAL_PROFILE_PUT_1_1,
        RetrySafety::Keyed,
    ),
    (
        trust_tasks::TASK_PERSONA_LOCAL_PROFILE_GET_1_0,
        RetrySafety::ReadOnly,
    ),
    (
        trust_tasks::TASK_PERSONA_LOCAL_PROFILE_LIST_1_0,
        RetrySafety::ReadOnly,
    ),
    (
        trust_tasks::TASK_PERSONA_LOCAL_PROFILE_DELETE_1_0,
        RetrySafety::RetrySafe,
    ),
    (
        trust_tasks::TASK_PERSONA_LOCAL_BINDING_SET_1_0,
        RetrySafety::Keyed,
    ),
    (
        trust_tasks::TASK_PERSONA_LOCAL_BINDING_SET_1_1,
        RetrySafety::Keyed,
    ),
    // ── The Human Context Protocol (`hcp/*`, the VTA's `hcp` feature) ───
    // `grants/request`: a resubmission on the same (`threadId`, `issuer`) is the
    // protocol's own retry, and after approval converges on the same grant (the
    // same `grantId`, no second `grant.issued`) with a newly minted token. Never
    // `Keyed`: a keyed task's response is cached for its replay, and this one
    // carries a plaintext access token, which no retained copy may hold
    // (docs/05-design-notes/hcp.md §3, "Retained copies").
    (trust_tasks::TASK_HCP_GRANTS_REQUEST_0_1, RetrySafe),
    (trust_tasks::TASK_HCP_GRANTS_REQUEST_0_2, RetrySafe),
    (trust_tasks::TASK_HCP_GRANTS_REQUEST_0_3, RetrySafe),
    // Naming the Management Client converges: a repeat of the same `did` is a
    // same-value set and changes nothing, a replacement repeated is one too
    // (its "Repeated requests"). The read changes nothing.
    (trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_SET_0_1, RetrySafe),
    (trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_SET_0_2, RetrySafe),
    (trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_GET_0_1, ReadOnly),
    (trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_GET_0_2, ReadOnly),
    // The VTA's removal notice to a Management Client key: a fresh document
    // per attempt under one `noticeId`, which the key de-duplicates on, and a
    // report that changes nothing.
    (
        trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_1,
        RetrySafe,
    ),
    (
        trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_2,
        RetrySafe,
    ),
    // An election is made once per request: a second, fresh document is
    // `alreadyElected`, and a re-delivered one is answered from the record.
    (trust_tasks::TASK_HCP_GRANTS_ELECT_0_1, Keyed),
    // A renewal is safe to repeat (its "Repeated requests"), and its response
    // carries a token, so it is never keyed.
    (trust_tasks::TASK_HCP_GRANTS_RENEW_0_1, RetrySafe),
    // Revoking a revoked grant succeeds with no second event or notice.
    (trust_tasks::TASK_HCP_GRANTS_REVOKE_0_1, RetrySafe),
    // The VTA's notice: a fresh document per attempt under one `noticeId`, which
    // the client de-duplicates on.
    (trust_tasks::TASK_HCP_GRANTS_REVOKED_0_1, RetrySafe),
    // A repeated fetch converges: a re-delivered document is answered with the
    // original response, and a fresh one for the same offer gets `notFetched`
    // because the site hands its request over once; nothing is held twice.
    (trust_tasks::TASK_HCP_GRANTS_FETCH_REQUEST_0_1, RetrySafe),
    (trust_tasks::TASK_HCP_GRANTS_FETCH_REQUEST_0_2, RetrySafe),
    // Sent by the provider; each attempt is a fresh document under the same
    // grant, and the client keeps the newest token.
    (trust_tasks::TASK_HCP_GRANTS_ISSUED_0_1, RetrySafe),
    // A read; its `context.read` row is the audit trail, not state.
    (trust_tasks::TASK_HCP_ENTRIES_QUERY_0_1, ReadOnly),
    // A second execution stores a second entry.
    (trust_tasks::TASK_HCP_ENTRIES_CREATE_0_1, Keyed),
    (trust_tasks::TASK_HCP_ENTRIES_CREATE_0_2, Keyed),
    (trust_tasks::TASK_HCP_AUDIT_READ_0_1, ReadOnly),
    (trust_tasks::TASK_HCP_DISCLOSURES_SUMMARY_0_1, ReadOnly),
    (trust_tasks::TASK_HCP_DISCLOSURES_SUMMARY_0_2, ReadOnly),
    // A second execution sets a second, identical directive (the suite's
    // "Repeated requests"); its response carries no token.
    (trust_tasks::TASK_HCP_DIRECTIVES_SET_0_1, Keyed),
    // A rule set twice makes two rules (the suite's "Repeated requests"): the
    // document id is the key, so a retry is absorbed and a new act is a new id.
    (trust_tasks::TASK_HCP_RULES_SET_0_1, Keyed),
    // A read: nothing changes, nothing is recorded (HCP 8.1).
    (trust_tasks::TASK_HCP_RULES_LIST_0_1, ReadOnly),
    // A second removal of the same rule is `permissionDenied`, so a retry must
    // be absorbed by the document id, not re-run.
    (trust_tasks::TASK_HCP_RULES_REMOVE_0_1, Keyed),
    // Consequential: a re-delivered document produces no second export and no
    // second `context.exported`, and is answered with the original response
    // (the suite's `hcp/export`, "Repeated requests"); it carries no token.
    (trust_tasks::TASK_HCP_EXPORT_0_1, Keyed),
    (trust_tasks::TASK_HCP_IMPORT_0_1, Keyed),
    (trust_tasks::TASK_HCP_IMPORT_0_2, Keyed),
    // Chunked export and import (trust-tasks-tf #1486). Initiating stages a
    // new transfer (an export records `context.exported`), so a retry must be
    // absorbed by the document id, not open a second one.
    (trust_tasks::TASK_HCP_EXPORT_INITIATE_0_1, Keyed),
    (trust_tasks::TASK_HCP_IMPORT_INITIATE_0_1, Keyed),
    // A chunk already held is never rewritten (`stored: false`), and serving
    // one is non-consuming (it records the index served and slides the
    // expiry): both are safe to repeat, as the backup family's are.
    (trust_tasks::TASK_HCP_TRANSFER_PUT_CHUNK_0_1, RetrySafe),
    (trust_tasks::TASK_HCP_TRANSFER_GET_CHUNK_0_1, RetrySafe),
    // Runs the import once; a second finalize is `terminalState`, so a retry
    // is absorbed by the document id and answered with the first response.
    (trust_tasks::TASK_HCP_IMPORT_FINALIZE_0_1, Keyed),
    // Ending an ended transfer succeeds while it is remembered.
    (trust_tasks::TASK_HCP_TRANSFER_END_0_1, RetrySafe),
    // Agent payments (`payments/*`).
    // A second execution enrols a second instrument.
    (trust_tasks::TASK_PAYMENTS_INSTRUMENTS_ENROL_0_1, Keyed),
    (trust_tasks::TASK_PAYMENTS_INSTRUMENTS_LIST_0_1, ReadOnly),
    // A read that may settle a pending enrolment; a repeat converges.
    (trust_tasks::TASK_PAYMENTS_INSTRUMENTS_GET_0_1, RetrySafe),
    (
        trust_tasks::TASK_PAYMENTS_INSTRUMENTS_SUSPEND_0_1,
        RetrySafe,
    ),
    (trust_tasks::TASK_PAYMENTS_INSTRUMENTS_RESUME_0_1, RetrySafe),
    // Converges: a repeat after success finds the state used and the
    // account linked, and answers the instrument as it stands.
    (
        trust_tasks::TASK_PAYMENTS_INSTRUMENTS_AUTHORIZE_0_1,
        RetrySafe,
    ),
    (trust_tasks::TASK_PAYMENTS_INSTRUMENTS_DELETE_0_1, RetrySafe),
    // The limits given replace the limits held.
    (trust_tasks::TASK_PAYMENTS_POLICY_SET_0_1, RetrySafe),
    // A second execution gives a second mandate.
    (trust_tasks::TASK_PAYMENTS_MANDATES_CREATE_0_1, Keyed),
    (trust_tasks::TASK_PAYMENTS_MANDATES_LIST_0_1, ReadOnly),
    (trust_tasks::TASK_PAYMENTS_MANDATES_REVOKE_0_1, RetrySafe),
    // A payment is keyed by its own `reference`: asking again is asking about
    // the same payment, and the ledger never holds or pays twice for one.
    (trust_tasks::TASK_PAYMENTS_PAY_0_1, RetrySafe),
    (trust_tasks::TASK_PAYMENTS_STATUS_0_1, ReadOnly),
    (trust_tasks::TASK_PAYMENTS_CANCEL_0_1, RetrySafe),
    (trust_tasks::TASK_PAYMENTS_BUDGET_USAGE_0_1, ReadOnly),
    (trust_tasks::TASK_PAYMENTS_TRANSACTIONS_LIST_0_1, ReadOnly),
    // The scope given replaces the scope held.
    (trust_tasks::TASK_PAYMENTS_SCOPE_SET_0_1, RetrySafe),
    // Sets the governance whole: the same request again changes nothing.
    (trust_tasks::TASK_PAYMENTS_GOVERNANCE_SET_0_1, RetrySafe),
    (trust_tasks::TASK_PAYMENTS_RECEIPTS_GET_0_1, ReadOnly),
    // A second execution returns the same copy and adds one audit row.
    (
        trust_tasks::TASK_PAYMENTS_TRANSACTIONS_EXPORT_0_1,
        RetrySafe,
    ),
    // A stopped instrument stays stopped; an active one stays active.
    (trust_tasks::TASK_PAYMENTS_FREEZE_0_1, RetrySafe),
    (trust_tasks::TASK_PAYMENTS_UNFREEZE_0_1, RetrySafe),
    // The note or flag given replaces the one held.
    (
        trust_tasks::TASK_PAYMENTS_TRANSACTIONS_ANNOTATE_0_1,
        RetrySafe,
    ),
    (trust_tasks::TASK_PAYMENTS_TRANSACTIONS_FLAG_0_1, RetrySafe),
    // The retention given replaces the retention held.
    (trust_tasks::TASK_PAYMENTS_RETENTION_SET_0_1, RetrySafe),
    (trust_tasks::TASK_PAYMENTS_RETENTION_GET_0_1, ReadOnly),
    (trust_tasks::TASK_PAYMENTS_PROVIDERS_STATUS_0_1, ReadOnly),
    (trust_tasks::TASK_PAYMENTS_CREDENTIALS_LIST_0_1, ReadOnly),
    // A credential already revoked, or a payment already settled, is left as
    // it is.
    (trust_tasks::TASK_PAYMENTS_CREDENTIALS_REVOKE_0_1, RetrySafe),
    // Replaces the setting whole. A blind re-run could put back a setting the
    // person has since replaced, so a retry is absorbed by the document id.
    (trust_tasks::TASK_HCP_CONTEXT_SOURCES_SET_0_1, Keyed),
    (trust_tasks::TASK_HCP_CONTEXT_SOURCES_GET_0_1, ReadOnly),
    // Governance reads; neither records an event (HCP 6.1.5, 8.1).
    (trust_tasks::TASK_HCP_GRANTS_LIST_0_1, ReadOnly),
    (trust_tasks::TASK_HCP_DIRECTIVES_LIST_0_1, ReadOnly),
    // A second execution of a new document finds the directive gone and is
    // refused (question 27); a re-delivered document is answered with the
    // original empty response (the suite's "Repeated requests").
    (trust_tasks::TASK_HCP_DIRECTIVES_REMOVE_0_1, Keyed),
    // A read; its `context.read` row is the audit trail, not state.
    (trust_tasks::TASK_HCP_ENTRIES_GET_0_1, ReadOnly),
    (trust_tasks::TASK_HCP_ENTRIES_GET_0_2, ReadOnly),
    (trust_tasks::TASK_HCP_ENTRIES_GET_0_3, ReadOnly),
    // A second execution of the same revision fails with a version conflict
    // (HCP 9.6), so its first answer is kept for the replay.
    (trust_tasks::TASK_HCP_ENTRIES_REVISE_0_1, Keyed),
    (trust_tasks::TASK_HCP_ENTRIES_REVISE_0_2, Keyed),
    (trust_tasks::TASK_HCP_ENTRIES_REVISE_0_3, Keyed),
    // Withdrawing a withdrawn entry succeeds with the same result (HCP 9.6,
    // question 10).
    (trust_tasks::TASK_HCP_ENTRIES_WITHDRAW_0_1, RetrySafe),
    (trust_tasks::TASK_HCP_ENTRIES_WITHDRAW_0_2, RetrySafe),
    (trust_tasks::TASK_HCP_ENTRIES_WITHDRAW_0_3, RetrySafe),
    (trust_tasks::TASK_HCP_GRANTS_READ_OWN_0_1, ReadOnly),
    // Once relinquished, the grant has ended; a retry with a new document is
    // `hcp:invalidToken`, so the same document is the retry (question 2).
    (trust_tasks::TASK_HCP_GRANTS_RELINQUISH_0_1, Keyed),
    // One share is recorded once: a retry resends the same document (question 26).
    (trust_tasks::TASK_HCP_SHARES_REPORT_0_1, Keyed),
    // Consequential governance: a re-delivered document is absorbed and
    // answered with the original response; a new document is a new act (a
    // second hard delete is `permissionDenied`, a second confirmation appends a
    // second record, a second change a second event; the suite's "Repeated
    // requests", question 61).
    (trust_tasks::TASK_HCP_ENTRIES_HARD_DELETE_0_1, Keyed),
    (trust_tasks::TASK_HCP_ENTRIES_CONFIRM_0_1, Keyed),
    (trust_tasks::TASK_HCP_ENTRIES_SET_CATEGORIES_0_1, Keyed),
    (trust_tasks::TASK_HCP_ENTRIES_RESTRICT_PURPOSES_0_1, Keyed),
];

/// The retry-safety class of `uri`, or `None` if it is not a task this VTA
/// serves.
///
/// `None` means "unknown task", never "safe" — a caller deciding whether to
/// retry should treat it as [`Keyed`](RetrySafety::Keyed) and supply a key. The
/// census test guarantees `None` cannot mean "we forgot to classify it".
pub fn retry_safety(uri: &str) -> Option<RetrySafety> {
    RETRY_SAFETY
        .iter()
        .find(|(u, _)| *u == uri)
        .map(|(_, s)| *s)
}

/// Every task that needs an idempotency key, in catalog order. Handy for
/// operator tooling and for the VTA's own dispatch-side table.
pub fn keyed_uris() -> Vec<&'static str> {
    RETRY_SAFETY
        .iter()
        .filter(|(_, s)| s.needs_key())
        .map(|(u, _)| *u)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// The census. A task cannot join the catalog without someone deciding what
    /// a lost reply costs it — which is the entire value of the table.
    #[test]
    fn every_uri_is_classified() {
        let classified: HashSet<&str> = RETRY_SAFETY.iter().map(|(u, _)| *u).collect();
        let missing: Vec<&&str> = trust_tasks::ALL_URIS
            .iter()
            .filter(|u| !classified.contains(*u))
            .collect();
        let template: String = missing
            .iter()
            .map(|uri| format!("    (\"{uri}\", RetrySafety::Keyed),\n"))
            .collect();
        assert!(
            missing.is_empty(),
            "these tasks have no retry-safety classification — decide what a lost reply costs \
             each one and paste a line into RETRY_SAFETY (shown here as the conservative \
             default; change the variant if you know better):\n{template}"
        );
    }

    /// The other direction: a stale entry for a URI the catalog dropped is dead
    /// weight that reads like coverage.
    #[test]
    fn no_classification_without_a_task() {
        let catalog: HashSet<&str> = trust_tasks::ALL_URIS.iter().copied().collect();
        let orphans: Vec<_> = RETRY_SAFETY
            .iter()
            .map(|(u, _)| *u)
            .filter(|u| !catalog.contains(u))
            .collect();
        assert!(
            orphans.is_empty(),
            "classified URIs that are no longer in ALL_URIS: {orphans:#?}"
        );
    }

    #[test]
    fn no_duplicate_entries() {
        let mut seen = HashSet::new();
        for (u, _) in RETRY_SAFETY {
            assert!(seen.insert(*u), "duplicate classification for {u}");
        }
    }

    /// The two questions a retry layer actually asks, kept consistent: anything
    /// that needs a key is by definition not safe to blind-retry, and vice versa.
    #[test]
    fn needs_key_and_blind_retry_safe_partition_the_space() {
        for class in [
            RetrySafety::ReadOnly,
            RetrySafety::RetrySafe,
            RetrySafety::Keyed,
            RetrySafety::KeyedSecret,
        ] {
            assert_ne!(
                class.is_blind_retry_safe(),
                class.needs_key(),
                "{class:?} is both or neither"
            );
        }
    }

    #[test]
    fn secret_bearing_responses_are_never_replayable() {
        assert!(!RetrySafety::KeyedSecret.response_is_replayable());
        assert!(RetrySafety::Keyed.response_is_replayable());
    }

    /// The findings that opened the issue, pinned so a later edit cannot quietly
    /// downgrade them.
    #[test]
    fn the_operations_that_prompted_this_are_keyed() {
        for uri in [
            trust_tasks::TASK_WEBVH_DIDS_CREATE_1_2,
            trust_tasks::TASK_KEYS_CREATE_0_1,
            trust_tasks::TASK_CONTEXTS_CREATE_1_0,
            trust_tasks::TASK_ACL_SWAP_KEY_0_1,
        ] {
            assert_eq!(
                retry_safety(uri).map(|s| s.needs_key()),
                Some(true),
                "{uri} must stay keyed"
            );
        }
        assert_eq!(
            retry_safety(trust_tasks::TASK_PROVISION_INTEGRATION_0_3),
            Some(RetrySafety::KeyedSecret)
        );
    }

    /// Deliberately *not* a `trusttasks.org/spec/` URI. The workspace manifest
    /// test treats every bound `spec/` URI as an assertion that the upstream
    /// registry publishes it, so a plausible-looking fake here fails that check
    /// rather than this one.
    #[test]
    fn unknown_uris_are_none() {
        assert_eq!(retry_safety("https://example.invalid/not-a-task/0.1"), None);
    }

    #[test]
    fn keyed_uris_are_a_subset_of_the_catalog() {
        let catalog: HashSet<&str> = trust_tasks::ALL_URIS.iter().copied().collect();
        let keyed = keyed_uris();
        assert!(!keyed.is_empty());
        for u in keyed {
            assert!(catalog.contains(u), "{u} not in ALL_URIS");
        }
    }
}
