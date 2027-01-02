use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_tdk::common::TDKSharedState;
use affinidi_tdk::common::config::TDKConfig;
use affinidi_tdk::messaging::ATM;
use affinidi_tdk::messaging::config::ATMConfig;
use affinidi_tdk::secrets_resolver::{SecretsResolver, ThreadedSecretsResolver};

use crate::auth::AuthState;
use crate::auth::jwt::{JwtKeys, SessionTokenKey};
use crate::auth::session::cleanup_expired_sessions;
use crate::config::{AppConfig, AuthConfig};
#[cfg(any(feature = "didcomm", feature = "tsp"))]
use crate::didcomm_bridge::DIDCommBridge;
use crate::error::AppError;
use crate::keys::KeyRecord;
use crate::keys::seed_store::SeedStore;
#[cfg(feature = "rest")]
use crate::routes;
use crate::store::{KeyspaceHandle, Store};
use tokio::sync::{RwLock, watch};
use tokio_util::sync::CancellationToken;
#[cfg(feature = "rest")]
use tower_http::trace::{DefaultOnRequest, DefaultOnResponse, TraceLayer};
#[cfg(feature = "rest")]
use tracing::Level;
use tracing::{debug, error, info, warn};

// D2 P2a: the reliable-messaging delivery layer replaces the
// `affinidi-messaging-didcomm-service` framework. `MessagingService` (built in
// `messaging::service`) drives inbound + outbound over a `DidCommTransport`.

/// TEE context passed by the caller (main.rs or vta-enclave).
/// None when running outside a TEE.
///
/// When the `tee` feature is not compiled in, this is a unit struct
/// that is never constructed — callers pass `None::<TeeContext>`.
#[derive(Clone)]
#[cfg(feature = "tee")]
pub struct TeeContext {
    pub state: crate::tee::TeeState,
    pub mnemonic_guard: Option<Arc<crate::tee::mnemonic_guard::MnemonicExportGuard>>,
}

/// Stub type when TEE is not compiled in. Never constructed.
#[derive(Clone)]
#[cfg(not(feature = "tee"))]
pub struct TeeContext(());

/// Maximum time to wait for a transport to finish sending a restart-triggering
/// reply before the safety backstop starts the restart anyway.
///
/// This matches the current TSP reply-send budget: 10 seconds for peer
/// mediator lookup plus 20 seconds for rate-limit retries. Keep this value in
/// sync if either transport budget changes; the Rust const evaluator cannot
/// currently add `Duration` constants here (rust-lang/rust#143874).
const RESTART_BACKSTOP: Duration = Duration::from_secs(30);

/// Coordinates a restart request with the reply that caused it.
///
/// One owner per step. A handler only marks its outcome
/// (`TrustTaskOutcome::with_restart`); the dispatch spine
/// (`dispatch_trust_task_core`) arms the gate for every transport alike; and
/// the transport holds a [`RestartOnDrop`] across its send, so the restart
/// fires once the reply is out — on every path out of the send, failed or not.
/// The backstop covers an outcome no transport ever sends (a consent replay, a
/// send that hangs), so a successful mutation cannot leave the service enabled
/// but inactive forever.
pub struct RestartGate {
    tx: watch::Sender<bool>,
    pending: AtomicBool,
    fired: AtomicBool,
    backstop_cancel: CancellationToken,
}

impl RestartGate {
    pub(crate) fn new(tx: watch::Sender<bool>) -> Self {
        Self {
            tx,
            pending: AtomicBool::new(false),
            fired: AtomicBool::new(false),
            backstop_cancel: CancellationToken::new(),
        }
    }

    /// Request a restart and arm the delayed safety backstop. Called by the
    /// dispatch spine only; a transport releases the request with
    /// [`Self::fire_on_drop`].
    pub(crate) fn request(self: &Arc<Self>) {
        self.request_with_delay(RESTART_BACKSTOP);
    }

    /// A guard that fires the restart when dropped. A transport takes one
    /// before sending a restart-carrying reply and keeps it until the send is
    /// finished, so no early return can strand the restart on the backstop.
    pub(crate) fn fire_on_drop(self: &Arc<Self>) -> RestartOnDrop {
        RestartOnDrop(Arc::clone(self))
    }

    fn request_with_delay(self: &Arc<Self>, delay: Duration) {
        if self.fired.load(Ordering::Acquire) || self.pending.swap(true, Ordering::AcqRel) {
            return;
        }
        let gate = Arc::clone(self);
        let cancellation = self.backstop_cancel.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = tokio::time::sleep(delay) => gate.fire(),
                _ = cancellation.cancelled() => {}
            }
        });
    }

    /// Fire the restart exactly once.
    fn fire(&self) {
        if !self.fired.swap(true, Ordering::AcqRel) {
            self.backstop_cancel.cancel();
            let _ = self.tx.send(true);
        }
    }

    #[cfg(test)]
    fn is_pending(&self) -> bool {
        self.pending.load(Ordering::Acquire) && !self.fired.load(Ordering::Acquire)
    }
}

/// Fires its [`RestartGate`] when dropped — see [`RestartGate::fire_on_drop`].
pub(crate) struct RestartOnDrop(Arc<RestartGate>);

impl Drop for RestartOnDrop {
    fn drop(&mut self) {
        self.0.fire();
    }
}

/// Shared handle graph for every route, task handler and sweeper.
///
/// **`#[non_exhaustive]` is load-bearing, not decoration.** This struct is 46
/// public fields with no private field and no constructor guard, so before
/// this attribute any crate could write an `AppState { .. }` literal — which
/// made *adding a field* a source-breaking change under
/// `constructible_struct_adds_field`. Twenty-nine commits have added at least
/// one field to it; one added five.
///
/// That break was never reported, because `cargo semver-checks` cannot build
/// this crate's baseline (its published dependency ranges resolve two
/// `trust-tasks-rs` versions into one graph) and a crate whose baseline fails
/// to build is silently not compared. Version numbers stayed correct anyway
/// — at 0.x a break needs a minor bump and conventional commits already force
/// one for `feat:`, which every field addition since release-plz happened to
/// be. Both of those are coincidences: `refactor:`/`fix:`/`perf:`/`chore:`
/// yield a patch and can add fields just as easily (c93c7b57 added five under
/// `refactor:`), and the alignment disappears entirely at 1.0, where a break
/// needs a major and `feat:` gives only a minor.
///
/// Marking it non-exhaustive closes the class permanently rather than relying
/// on any of that holding. Construction inside this crate is unaffected —
/// both sites (`build_state` below and `test_support`) are in-crate, and
/// `vta_test_support::MockVta` is the supported entry point for consumers.
#[derive(Clone)]
#[non_exhaustive]
pub struct AppState {
    pub keys_ks: KeyspaceHandle,
    pub sessions_ks: KeyspaceHandle,
    pub acl_ks: KeyspaceHandle,
    pub contexts_ks: KeyspaceHandle,
    pub did_templates_ks: KeyspaceHandle,
    /// The audit keyspace, for **reads and retention only** — the audit-list
    /// query and `cleanup_expired_logs`. Writes go through [`Self::audit_sink`].
    ///
    /// The two are separate because an alternative sink may be write-only and
    /// remote, and "delete rows older than N days" is not an operation an
    /// append-only or anchored backend can offer — the immutability is the
    /// point. Retention therefore stays a property of the local keyspace, which
    /// is what the retention API is documented to govern.
    pub audit_ks: KeyspaceHandle,
    /// Signed checkpoints over the audit log's chain
    /// (`operations::audit_checkpoint`, `vta_audit::checkpoint`).
    pub audit_checkpoint_ks: KeyspaceHandle,
    /// Pluggable audit sink — every audit *write* goes through this.
    /// Default impl is the `audit` keyspace ([`KeyspaceAuditSink`]);
    /// an append-only log, transparency log, or hash chain plugs in via the
    /// `AuditSink` trait without any call site changing (#1031).
    pub audit_sink: vta_audit::SharedAuditSink,
    pub imported_ks: KeyspaceHandle,
    /// Non-extractable internal signing keys. Separate from `imported_ks`
    /// because that keyspace wraps under a seed-derived KEK; these must have
    /// no path back to the mnemonic.
    pub internal_ks: KeyspaceHandle,
    /// The store check behind `GET /readyz` (`vti_common::health`). Shared,
    /// so its one-check-per-second cache holds across every request.
    pub readiness: vti_common::health::ReadinessProbe,
    /// Vault — third-party credentials the holder has stored on this VTA.
    /// M1 reads only; upsert/delete/sync/release land in M2+. Encrypted at
    /// rest like every other secret-bearing keyspace.
    pub vault_ks: KeyspaceHandle,
    /// Persistent runtime state for service enable/disable
    /// (`operations::protocol::runtime_state`). Replaces the legacy
    /// `[services]` block in `config.toml` as the source of truth for whether
    /// REST / DIDComm are currently active.
    pub service_state_ks: KeyspaceHandle,
    /// Anti-replay log for sealed-bootstrap `bundle_id`s. One row per seal;
    /// `PersistentNonceStore` refuses duplicates.
    pub sealed_nonces_ks: KeyspaceHandle,
    /// Idempotency records for keyed Trust Tasks (`trust_tasks::idempotency`).
    /// One row per `(actor, idempotency-key)`, so a client's retry of a lost
    /// reply converges on the first execution instead of producing a second
    /// durable effect.
    pub idempotency_ks: KeyspaceHandle,
    /// The record of accepted Trust Task document identifiers (VTI-OPS-025 …
    /// 027, SPEC §7.2 item 11), shared by every binding. Read through
    /// [`Self::accepted_ids`].
    pub accepted_ids_ks: KeyspaceHandle,
    /// In-flight backup-bundle records for the descriptor-pattern
    /// export/import slice (see
    /// `docs/05-design-notes/backup-descriptor-pattern.md`). Holds
    /// only the control-plane state — `.vtabak` bytes live on disk
    /// under [`Self::backup_blob_dir`]. Encrypted at rest (records
    /// include hashed bearer tokens; nothing useful leaks if the
    /// keyspace is read, but encrypting it keeps storage-layer
    /// invariants uniform across slices).
    pub backup_bundles_ks: KeyspaceHandle,
    /// Filesystem directory under which `.vtabak` byte blobs are
    /// staged for in-flight backup bundles. Created lazily at first
    /// `initiate-*` call. Permissions: 0700 (owner-only). Each
    /// blob is at `{backup_blob_dir}/{bundle_id}.vtabak` with mode
    /// 0600. The sweeper deletes both the file and the record
    /// when a bundle ages out.
    pub backup_blob_dir: std::path::PathBuf,
    #[cfg(feature = "webvh")]
    pub webvh_ks: KeyspaceHandle,
    /// `did:webs` DID records (`crate::webs_store`). Opened in every build, so
    /// a build without the `webs` feature still purges and backs them up.
    pub webs_ks: KeyspaceHandle,
    /// IACA roots this VTA accepts as ISO 18013-5 mdoc issuers, parsed once at
    /// boot from `[vault] mdoc_iaca_trust_anchors`.
    ///
    /// Empty unless configured, and the resolver fails closed on empty — mdoc
    /// is the one credential format whose issuer is not a resolvable DID, so
    /// there is no safe default to fall back to.
    pub mdoc_trust: Arc<vta_vault::mdoc_trust::IacaTrustAnchors>,
    /// In-flight WebAuthn registration state for the
    /// passkey-as-verificationMethod enrolment ceremony. Holds
    /// `PasskeyRegistration` keyed by ceremony id; consumed (taken)
    /// at finish.
    #[cfg(feature = "webvh")]
    pub passkey_vms_ks: KeyspaceHandle,
    /// The roots a passkey verification method's attestation is verified
    /// against (`[webauthn.attestation]`): FIDO metadata, kept current by the
    /// background refresh `run` starts, and configured roots.
    pub attestation_trust: Arc<vti_passkey::AttestationTrustStore>,
    /// Inbound-messaging consent store (grants + pending requests).
    pub consent_ks: KeyspaceHandle,
    /// Per-(platform, context) approver bindings for consent routing.
    pub consent_approvers_ks: KeyspaceHandle,
    /// VTA-issued credentials minted via `vta/credentials/issue/0.1` and
    /// revoked via `vta/credentials/revoke/0.1`. Keyed `cred:<id>`; revoke is a
    /// tombstone (`revokedAt`), not a delete.
    pub issued_credentials_ks: KeyspaceHandle,
    /// Per-context key/value store for AI-agent memory (`vta/memory/{put,list,
    /// delete}/0.1`). Entries keyed `mem:<contextId>:<key>`; gated on context
    /// access. Durable user data.
    pub memory_ks: KeyspaceHandle,
    /// External accounts (`external/accounts/*`): settings, bindings, state.
    pub external_accounts_ks: KeyspaceHandle,
    /// Their wrapped secrets — excluded from backup.
    pub external_secrets_ks: KeyspaceHandle,
    /// Per-binding issuance rate for `external/credentials/issue`.
    pub external_rate: Arc<vta_external::rate::BindingRateLimiter>,
    /// Per-caller rate for `vta/dids/resolve` (its rule 15).
    pub did_resolve_rate: Arc<crate::trust_tasks::ResolveRateLimiter>,
    /// The Human Context Protocol provider (feature `hcp`): its keyspaces, its
    /// custody-backed keys, and the provider the spine calls, `StubHcp` until
    /// the HCP task modules land (docs/05-design-notes/hcp.md).
    #[cfg(feature = "hcp")]
    pub hcp: crate::operations::hcp::HcpState,
    /// The operation budgets Trust Tasks are charged against on every
    /// transport — appliance, per client, unauthenticated
    /// (`trust_tasks::operation_budget`, VTI-TRN-029). Built from `[server]`
    /// with the state, so a soft restart picks up a change.
    pub operation_budget: Arc<crate::trust_tasks::operation_budget::OperationBudget>,
    /// The hidden-vetting PCS engine (`vta/pcs/*`): vetter and applicant
    /// engines, their secret state wrapped under the seed-derived KEK.
    pub pcs_engine_ks: KeyspaceHandle,
    /// Witnessed sessions in flight (`vta/witness/*`), one record per session —
    /// see [`crate::keyspaces::WITNESS_SESSIONS`].
    pub witness_sessions_ks: KeyspaceHandle,
    /// Preview plans of key-role identity changes (`vta/dids/*`; CONVENTIONS
    /// §6.1) — see [`crate::keyspaces::DIDS_PLANS`] and
    /// [`crate::operations::dids::plans`].
    pub dids_plans_ks: KeyspaceHandle,
    /// The notifications held for the principal (`vta/notifications/*`) — see
    /// [`crate::keyspaces::NOTIFICATIONS`].
    pub notifications_ks: KeyspaceHandle,
    /// The member's calendar (`vta/calendar/*`) — see [`crate::keyspaces::CALENDAR`].
    pub calendar_ks: KeyspaceHandle,
    /// Collection claims, conflicts and the setting's last applied value — see
    /// [`crate::keyspaces::COLLECTION`].
    pub collection_ks: KeyspaceHandle,
    /// Who collects for each persona DID: the handle the `vta/collection/*`
    /// handlers and the collector share (`operations::collection`).
    pub collection: Arc<crate::operations::collection::CollectionControl>,
    /// The watches armed for the principal's clients (`rooms/keys/watch/0.1`) and the
    /// connections receiving at their addresses — see
    /// [`crate::keyspaces::ROOM_KEY_WATCHES`].
    pub room_key_watches: Arc<crate::operations::room_key_watch::RoomKeyWatches>,
    /// A member's MLS group for each room they belong to. Group secrets — see
    /// [`crate::keyspaces::ROOM_GROUPS`].
    pub room_groups_ks: KeyspaceHandle,
    /// Invitations already spent joining a room.
    pub room_invitations_ks: KeyspaceHandle,
    /// Versioned, namespaced application state (`vta/app-state/*`) — the third
    /// store, beside the vault and agent memory, for JSON an application owns
    /// and the VTA does not interpret. Records keyed
    /// `app:<contextId>:<namespace>:<key>`, with a `appv:` version index and an
    /// `appc:` per-namespace write counter alongside; gated on context access.
    /// Durable user data an account's recoverability depends on.
    pub app_state_ks: KeyspaceHandle,
    /// The holder's persona store. Encrypted at rest like the vault: these are
    /// the person's own identity attributes, not application data.
    pub persona_ks: KeyspaceHandle,
    /// Per-agent key for the persona correlation index's keyed hash.
    ///
    /// Derived beside the at-rest key and never leaving the agent, which is
    /// what makes the blinded index blinded: the store can answer "does this
    /// value appear elsewhere" without holding a plaintext index of the
    /// holder's personal data.
    pub persona_correlation_key: [u8; 32],
    /// One lock per `(contextId, namespace)`, serialising the read-modify-write
    /// sequences the application-state store needs and that the store layer
    /// cannot make atomic on its own (it serialises individual operations, not
    /// sequences of them). See `operations::app_state` for why this is sound
    /// for a single-writer VTA and what it does not cover.
    pub app_state_locks: crate::operations::app_state::NamespaceLocks,
    /// The same, for agent memory (`operations::memory`), which keeps its items
    /// in the application-state layout inside the memory keyspace. A map of its
    /// own, because the keyspaces differ: an application namespace called
    /// `memory` and the memory store must not share a lock or a counter.
    pub memory_locks: crate::operations::app_state::NamespaceLocks,
    /// Rego policy modules for the Policy Decision Point (`policy/*`). One
    /// [`crate::policy::PolicyModule`] per id; the active set is every enabled
    /// row, priority-ordered. A migration-safe baseline is boot-installed if
    /// empty. Durable operator security config.
    pub policy_ks: KeyspaceHandle,
    /// Every DID an approver set names, for the operations that ask whose
    /// authority a key is.
    pub approvers: crate::operations::approvers::Approvers,
    /// The compiled active policy set, kept until `policy_ks` is written again
    /// (#2623) — the PDP no longer parses and compiles every module per task.
    pub policy_cache: Arc<crate::policy::PolicyCache>,
    /// Task-execution consent: pending approvals + granted consents the PDP's
    /// `requireConsent` disposition uses. Distinct from `consent_ks` (messaging).
    pub task_consent_ks: KeyspaceHandle,
    /// Persisted drain set for the protocol-management feature
    /// (`docs/05-design-notes/didcomm-protocol-management.md`).
    /// Keyed by mediator DID; replayed at boot.
    #[cfg(feature = "webvh")]
    pub drains_ks: KeyspaceHandle,
    /// Per-kind previous-config snapshot store for fail-forward
    /// rollback (spec §3.5a). Populated alongside `drains_ks`.
    #[cfg(feature = "webvh")]
    pub snapshot_ks: KeyspaceHandle,
    /// In-process registry of active + draining mediator listeners.
    /// Owns the per-listener bounded outbound buffer and the
    /// active/drain state machine.
    #[cfg(all(feature = "webvh", feature = "didcomm"))]
    pub mediator_registry: Arc<crate::messaging::registry::MediatorListenerRegistry>,
    /// Per-mediator TTL sweeper. Arms a `tokio::time::sleep_until`
    /// task per drain entry; on expiry, calls
    /// `record_expiries_persisted` and signals upstream listener
    /// teardown via the teardown channel.
    #[cfg(all(feature = "webvh", feature = "didcomm"))]
    pub drain_sweeper: Arc<crate::messaging::drain_sweeper::DrainSweeper>,
    /// Pluggable telemetry sink for mediator-attribution events.
    /// Default impl is the in-memory ring buffer; alternative
    /// backends plug in via the `TelemetrySink` trait.
    pub telemetry: vti_common::telemetry::SharedTelemetrySink,
    pub wrapping_cache: crate::keys::wrapping::WrappingKeyCache,
    pub config: Arc<RwLock<AppConfig>>,
    /// The node's key engine, the only holder of the seed store: the custody
    /// doors (`operations::key_custody`) and every operation that derives,
    /// signs or unwraps go through it. The seed store itself is reachable only
    /// by `KeyEngine::instance_seed_store`, for seed rotation, backup and
    /// restore.
    pub key_engine: Arc<crate::keys::engine::KeyEngine>,
    /// The store every keyspace handle above is opened from, and the at-rest
    /// key they are sealed under. A backup reads *every* keyspace — including
    /// ones no request path holds a handle to — and a restore is staged into
    /// the unencrypted `bootstrap` keyspace; see [`Self::backup_target`].
    pub store: Store,
    pub did_resolver: Option<DIDCacheClient>,
    /// Live status-list resolver for the present path: when set, the holder
    /// **re-resolves** a credential's revocation status at present time rather
    /// than trusting the stored tag (§14.5). `None` falls back to the stored
    /// status (the pre-live behaviour).
    pub status_list_resolver: Option<Arc<dyn crate::vault::status::StatusListResolver>>,
    pub secrets_resolver: Option<Arc<ThreadedSecretsResolver>>,
    /// The method ids the VTA signs, authenticates and decrypts as itself
    /// under — its authentication key (e.g. `{did}#key-0`, or a key-role
    /// identity's `operational` key) and its key-agreement key — read from
    /// [`Self::secrets_resolver`]. Populated by `init_auth`, and shared by
    /// every clone of this state and by the bridge, so a switch to changed
    /// ids (`own_identity::switch_own_keys`: a raise, a role rotation;
    /// VTI-KEY-147, VTI-KEY-150) reaches every reader at once, with no
    /// restart. Read one snapshot per operation.
    ///
    /// **Not feature-gated**: the Trust-Task spine signs every success
    /// response with the signing key, and conformance must not depend on which
    /// transports were compiled in. A `--no-default-features --features rest`
    /// build answers the same specifications as a full one, and those
    /// specifications require a proof on the response (SPEC §7.3 item 7).
    pub own_keys: crate::operations::own_identity::LiveOwnKeys,
    /// Outbound seam over the mediator socket. Present for either transport —
    /// the service it holds multiplexes DIDComm and TSP.
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    pub didcomm_bridge: Arc<DIDCommBridge>,

    /// Learn-from-inbound TSP reachability: which device DIDs were last seen
    /// sending over TSP, so device-push can prefer TSP over DIDComm for them.
    /// Populated by the inbound TSP dispatcher from the proven `sender_vid`.
    #[cfg(feature = "tsp")]
    pub tsp_reach: Arc<crate::messaging::tsp_reach::TspReachability>,
    /// Trust Task pushes in flight or recently finished
    /// (`crate::messaging::push`). Encrypted at rest.
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    pub trust_task_pushes_ks: KeyspaceHandle,
    /// The delivery layer's outbox, read by the push sweep for evidence.
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    pub outbox_ks: KeyspaceHandle,
    /// What each push site handed to `crate::messaging::push` (unit tests).
    #[cfg(all(test, any(feature = "didcomm", feature = "tsp")))]
    pub push_log: crate::messaging::push::PushLog,

    /// Waiters for replies to Trust Tasks this agent sent.
    ///
    /// Read by the dispatch spine before a document is treated as a request —
    /// see `trust_tasks::pending_replies`. Deliberately **not** feature-gated:
    /// correlation is a property of the document layer, so the spine consults it
    /// on every transport. TSP is only the first that needed it.
    pub pending_replies: crate::trust_tasks::pending_replies::PendingReplies,
    /// D6 single-flight recovery of §7.2.2 TSP relationships on the outbound send
    /// path: concurrent sends to one peer coalesce onto one re-invite, and a
    /// genuinely-down peer is capped rather than invite-flooded. Shared across
    /// every server-initiated send — they all funnel through
    /// [`TspTransport::send_to`](crate::messaging::tsp_transport::TspTransport::send_to).
    /// Design note `tsp-relationship-recovery.md`, D6.
    #[cfg(feature = "tsp")]
    pub tsp_recovery: Arc<affinidi_messaging_sdk::RecoveryCoordinator>,
    /// The durable TSP relationship store, over the (encrypted) `relationships`
    /// keyspace, for what the ATM's trait object cannot do: stamp a pair's
    /// last-active time on a successful round trip and read it back (D5), which
    /// the outbound path uses to re-invite a peer idle long enough to have lost
    /// its half, and the startup sweep uses to evict. The ATM holds its own
    /// instance over the same keyspace; neither caches, so they agree.
    #[cfg(feature = "tsp")]
    pub tsp_relationships: Arc<crate::messaging::tsp_relationship_store::VtaRelationshipStore>,
    /// Peers an idle-relationship re-invite is in flight to, so concurrent
    /// sends produce one invite. Deliberately not `tsp_recovery`: a proactive
    /// re-invite is not a recovery, and counting it as one would falsify the D8
    /// recovery metrics.
    #[cfg(feature = "tsp")]
    pub tsp_idle_reinvites: crate::operations::outbound::IdleReinvites,
    pub jwt_keys: Option<Arc<JwtKeys>>,
    pub atm: Option<ATM>,
    pub tee: Option<TeeContext>,
    /// Coordinates a reply-safe soft restart for this generation.
    pub restart_gate: Arc<RestartGate>,
    /// Which peer endpoints an outbound Trust-Task REST send may dial
    /// ([`vta_sdk::http::guard_peer_endpoint`]). The process policy at startup
    /// (`VTA_ALLOW_PRIVATE_ENDPOINTS`); a test harness whose stand-in peers
    /// listen on loopback states its own.
    pub endpoint_policy: vta_sdk::http::EndpointPolicy,
    /// Prometheus metrics handle for rendering `/metrics` endpoint.
    pub metrics_handle: Option<crate::metrics::PrometheusHandle>,
}

impl AppState {
    /// What a backup or a restore needs from this VTA.
    pub fn backup_access(&self) -> crate::restore::BackupAccess<'_> {
        crate::restore::BackupAccess {
            store: &self.store,
            in_enclave: self.tee.is_some(),
            seed_store: self.key_engine.instance_seed_store().as_ref(),
            config: &self.config,
        }
    }

    /// The accepted-document-id record over [`Self::accepted_ids_ks`]: the one
    /// every binding claims a document's `id` in before executing it.
    pub fn accepted_ids(&self) -> vti_trust_task_server::StoreAcceptedIds {
        vti_trust_task_server::StoreAcceptedIds::new(self.accepted_ids_ks.clone())
    }

    /// The resolver Trust Task Data-Integrity proofs are verified with.
    ///
    /// Carries the configured DID cache, so a proof by any DID that names a key
    /// — `did:webvh:<scid>:example.com:glenn#key-0` as much as a `did:key` —
    /// resolves. With no cache configured this degrades to `did:key` only,
    /// which is what a deployment with no outbound DID resolution gets.
    pub fn trust_task_vm_resolver(&self) -> vti_common::auth::TrustTaskVmResolver {
        vti_common::auth::TrustTaskVmResolver::from_optional(self.did_resolver.clone())
    }

    /// The one transport every TSP operation goes through, or `None` when this
    /// node has no live mediator session.
    ///
    /// Sending, sealing and unsealing all need the same ATM + mediator-bearing
    /// profile, and getting that pair from anywhere else is how this VTA came to
    /// answer over TSP while being unable to initiate. See
    /// [`TspTransport`](crate::messaging::tsp_transport::TspTransport) for the
    /// invariant and for what a mediator-less profile actually does.
    #[cfg(feature = "tsp")]
    pub fn tsp_transport(&self) -> Option<crate::messaging::tsp_transport::TspTransport> {
        crate::messaging::tsp_transport::TspTransport::from_app_state(self)
    }
}

impl AuthState for AppState {
    fn jwt_keys(&self) -> Option<&Arc<JwtKeys>> {
        self.jwt_keys.as_ref()
    }
    fn sessions_ks(&self) -> &KeyspaceHandle {
        &self.sessions_ks
    }
    /// The subject's entry as it stands, under sign-in's own rule
    /// ([`crate::auth::backend::current_authority`]) — never the token's
    /// `role` / `contexts` claims (VTI-ACL-001, VTI-ACL-004).
    async fn current_authority(
        &self,
        claims: &vti_common::auth::jwt::Claims,
    ) -> Result<(vti_common::acl::Role, Vec<String>), AppError> {
        crate::auth::backend::current_authority(&self.acl_ks, &claims.sub).await
    }
}

/// Run-path-specific shared components injected into [`build_app_state`].
///
/// The full server path (`run()`) builds these *before* the `AppState` because
/// it needs them for drain replay and the teardown-channel consumer, and they
/// must be the live wiring rather than the inert defaults. Non-axum front-ends
/// (Lambda, offline CLI) pass [`AppStateParts::default`] and `build_app_state`
/// fills in self-contained defaults: a fresh telemetry ring buffer + registry,
/// a drain sweeper whose teardown signals go nowhere, a placeholder DIDComm
/// bridge, and no metrics handle.
///
/// Injecting these (rather than letting `run()` assemble its own `AppState`
/// literal) keeps `build_app_state` the single `AppState` constructor — one
/// config `RwLock`, one `init_auth` — so the REST
/// and DIDComm transports can't diverge (P1.1).
/// **`#[non_exhaustive]` for the same reason [`AppState`] carries it** (#1024),
/// and the gap that motivated adding it here was found the same way: a field
/// addition landing as a source-breaking change nobody had labelled.
///
/// Every field is public with no private field and no constructor guard, so
/// before this attribute any crate could write an `AppStateParts { .. }`
/// literal — including the functional-update form — which made *adding a
/// field* break them under `constructible_struct_adds_field`. That is not
/// hypothetical: #1049 added `audit_sink` and #1051 nearly added
/// `app_state_locks` before the break was noticed and routed around.
///
/// Construction inside this crate is unaffected. Outside it, `Default` plus
/// field assignment replaces the literal:
///
/// ```ignore
/// let mut parts = AppStateParts::default();
/// parts.audit_sink = Some(sink);
/// ```
///
/// which is what this crate's own integration tests now do — they are separate
/// crates, so they were the first thing the attribute broke, and they are a
/// fair proxy for what a consumer has to change.
#[derive(Default)]
#[non_exhaustive]
pub struct AppStateParts {
    /// Telemetry sink shared with the mediator registry. `None` → fresh ring buffer.
    pub telemetry: Option<vti_common::telemetry::SharedTelemetrySink>,
    /// Audit sink. `None` → the `audit` keyspace, i.e. what the VTA has always
    /// done. An operator wiring tamper-evidence supplies one here — typically a
    /// `FanOutAuditSink` keeping the keyspace so the query API goes on working.
    pub audit_sink: Option<vta_audit::SharedAuditSink>,
    /// Live mediator listener registry. `None` → fresh registry over `telemetry`.
    #[cfg(all(feature = "webvh", feature = "didcomm"))]
    pub mediator_registry: Option<Arc<crate::messaging::registry::MediatorListenerRegistry>>,
    /// Drain sweeper wired to a real teardown channel. `None` → dead-channel no-op sweeper.
    #[cfg(all(feature = "webvh", feature = "didcomm"))]
    pub drain_sweeper: Option<Arc<crate::messaging::drain_sweeper::DrainSweeper>>,
    /// Outbound mediator bridge. `None` → placeholder (no live service).
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    pub didcomm_bridge: Option<Arc<DIDCommBridge>>,
    /// Peer endpoint policy for outbound sends. `None` →
    /// [`vta_sdk::http::EndpointPolicy::process_default`].
    pub endpoint_policy: Option<vta_sdk::http::EndpointPolicy>,
    /// Prometheus handle for `/metrics`. `None` → no metrics rendering.
    pub metrics_handle: Option<crate::metrics::PrometheusHandle>,
}

/// Record the boot audit event the TEE first-boot enrolment queued before the
/// audit sink existed, then drop it from the queue (VTI-AUD-001). A failure is
/// logged and the event stays queued for the next boot.
#[cfg(feature = "tee")]
pub(crate) async fn record_pending_boot_audit(
    keys_ks: &KeyspaceHandle,
    audit_sink: &vta_audit::SharedAuditSink,
) {
    use crate::tee::admin_bootstrap::{clear_pending_boot_audit, pending_boot_audit};
    let event = match pending_boot_audit(keys_ks).await {
        Ok(Some(event)) => event,
        Ok(None) => return,
        Err(e) => {
            warn!(error = %e, "could not read the queued boot audit event");
            return;
        }
    };
    if let Err(e) = vta_audit::record_with_detail(
        audit_sink,
        &event.action,
        &event.actor,
        Some(&event.resource),
        &event.outcome,
        Some("boot"),
        None,
        Some(&event.detail),
    )
    .await
    {
        warn!(error = %e, action = %event.action, "queued boot audit event not recorded; kept for the next boot");
        return;
    }
    if let Err(e) = clear_pending_boot_audit(keys_ks).await {
        warn!(error = %e, "recorded boot audit event could not be dequeued; it may be recorded again");
    }
}

/// Build the shared application state from config, store, and TEE context.
///
/// This is the **single** `AppState` constructor. The server path (`run()`)
/// injects its live shared components via `parts` and then derives the
/// DIDComm-transport `VtaState` from the returned `AppState` (so both
/// transports share the same Arcs); non-axum front-ends (e.g., Lambda handlers)
/// pass `AppStateParts::default()` and manage their own request loop.
pub async fn build_app_state(
    config: AppConfig,
    store: &Store,
    seed_store: Arc<dyn SeedStore>,
    tee_context: Option<TeeContext>,
    restart_tx: watch::Sender<bool>,
    parts: AppStateParts,
) -> Result<AppState, AppError> {
    // Parse the configured IACA roots once, here, so a malformed certificate
    // fails the boot rather than surfacing as a puzzling rejection on the first
    // mdoc that arrives. Empty is legal and means "this VTA accepts no mdoc
    // issuers" — the resolver fails closed on it.
    let mdoc_trust = Arc::new(vta_vault::mdoc_trust::IacaTrustAnchors::from_pem(
        &config.vault.mdoc_iaca_trust_anchors,
    )?);

    // `store` comes in sealed under the storage key (`run_with`, the offline
    // CLI's `CliStore`), or plain in tests: its handles come out encrypted
    // and nothing here holds the key (post-quantum-vta §5.8.2).

    let restart_gate = Arc::new(RestartGate::new(restart_tx));

    // A configured attestation root that cannot be read fails the boot, like
    // the IACA roots above; FIDO metadata being unreachable never does.
    let attestation_trust = Arc::new(
        config
            .webauthn
            .attestation
            .build_store()
            .map_err(|e| AppError::Config(e.to_string()))?,
    );
    // FIDO metadata is off unless turned on: name a `[webauthn.require]`
    // level no passkey enrolled from now on could meet (never a refusal —
    // methods already enrolled may still qualify, and every subject keeps
    // its DID key).
    {
        let trust = config.webauthn.attestation.trust();
        let require = &config.webauthn.require;
        for (role, level) in [
            ("admin", require.admin),
            ("initiator", require.initiator),
            ("application", require.application),
            ("reader", require.reader),
            ("monitor", require.monitor),
        ] {
            if let Some(why) = vti_passkey::attestation::requirement_unmeetable(
                &format!("[webauthn.require] {role}"),
                level,
                &trust,
            ) {
                tracing::warn!("{why}");
            }
        }
    }

    let keys_ks = store.keyspace(crate::keyspaces::KEYS)?;
    let sessions_ks = store.keyspace(crate::keyspaces::SESSIONS)?;
    let acl_ks = store.keyspace(crate::keyspaces::ACL)?;
    let contexts_ks = store.keyspace(crate::keyspaces::CONTEXTS)?;
    let did_templates_ks = store.keyspace(crate::keyspaces::DID_TEMPLATES)?;
    let audit_ks = store.keyspace(crate::keyspaces::AUDIT)?;
    let audit_key_ks = store.keyspace(crate::keyspaces::AUDIT_KEY)?;
    let audit_checkpoint_ks = store.keyspace(crate::keyspaces::AUDIT_CHECKPOINT)?;
    let imported_ks = store.keyspace(crate::keyspaces::IMPORTED_SECRETS)?;
    let internal_ks = store.keyspace(crate::keyspaces::INTERNAL_KEYS)?;
    let vault_ks = store.keyspace(crate::keyspaces::VAULT)?;
    // Persistent runtime state for service enable/disable. Encrypted because
    // a couple of bool records are cheap and the keyspace may grow.
    let service_state_ks = store.keyspace(crate::keyspaces::SERVICE_STATE)?;
    // Sealed-transfer anti-replay store. Bundle_ids are not secret and the
    // row is a one-byte sentinel, so the keyspace is intentionally
    // unencrypted — saves a decrypt hop on every request.
    let sealed_nonces_ks = store.keyspace(crate::keyspaces::SEALED_NONCES)?;
    // Trust-Task idempotency records. Encrypted like every other keyspace that
    // may hold response bodies — a `Keyed` record carries the original response
    // verbatim, which is caller data even when it is not secret material.
    let idempotency_ks = store.keyspace(crate::keyspaces::IDEMPOTENCY)?;
    // The accepted-document-id record. Encrypted for the same reason: a row
    // carries the first execution's response.
    let accepted_ids_ks = store.keyspace(crate::keyspaces::ACCEPTED_IDS)?;
    let backup_bundles_ks = store.keyspace(crate::keyspaces::BACKUP_BUNDLES)?;
    // Stage `.vtabak` blobs under `{data_dir}/backups`. Created lazily
    // by the op layer at first `initiate-*` call (so a VTA that never
    // does backups doesn't get an empty directory). See
    // `docs/05-design-notes/backup-descriptor-pattern.md` §"State
    // machine" for the file-system layout.
    let backup_blob_dir = config.store.data_dir.join("backups");
    #[cfg(feature = "webvh")]
    let webvh_ks = store.keyspace(crate::keyspaces::WEBVH)?;
    let webs_ks = store.keyspace(crate::keyspaces::WEBS)?;
    #[cfg(feature = "webvh")]
    let passkey_vms_ks = store.keyspace(crate::keyspaces::PASSKEY_VMS)?;
    let consent_ks = store.keyspace(crate::keyspaces::CONSENT)?;
    let consent_approvers_ks = store.keyspace(crate::keyspaces::CONSENT_APPROVERS)?;
    let issued_credentials_ks = store.keyspace(crate::keyspaces::ISSUED_CREDENTIALS)?;
    let memory_ks = store.keyspace(crate::keyspaces::MEMORY)?;
    let external_accounts_ks = store.keyspace(crate::keyspaces::EXTERNAL_ACCOUNTS)?;
    // Provider secrets, wrapped under the seed-derived KEK on top of the
    // keyspace's own at-rest encryption.
    let external_secrets_ks = store.keyspace(crate::keyspaces::EXTERNAL_SECRETS)?;
    // PCS engine state: wrapped under the seed-derived KEK, like the provider
    // secrets above, on top of the keyspace's own at-rest encryption.
    let pcs_engine_ks = store.keyspace(crate::keyspaces::PCS_ENGINE)?;
    // Witnessed sessions: a session record holds the session document, which names
    // both relationship DIDs — encrypted at rest like the rest of the vault's state.
    let witness_sessions_ks = store.keyspace(crate::keyspaces::WITNESS_SESSIONS)?;
    // Preview plans: each holds the document a change would publish and the
    // request it was previewed for, encrypted at rest like the rest.
    let dids_plans_ks = store.keyspace(crate::keyspaces::DIDS_PLANS)?;
    // Held notifications: each names who the principal belongs to, so it is
    // encrypted at rest like the vault.
    let notifications_ks = store.keyspace(crate::keyspaces::NOTIFICATIONS)?;
    let collection_ks = store.keyspace(crate::keyspaces::COLLECTION)?;
    // The calendar: which communities the principal belongs to and what they registered for,
    // encrypted at rest like the notifications.
    let calendar_ks = store.keyspace(crate::keyspaces::CALENDAR)?;
    // One set of memory namespace locks, shared by `vta/memory` and the HCP
    // one store (`operations::hcp_one_store`).
    let memory_locks = crate::operations::app_state::NamespaceLocks::default();
    // The HCP provider's keyspaces: grants, tokens' hashes, entries — the
    // person's context — encrypted at rest like the vault.
    #[cfg(feature = "hcp")]
    let hcp = crate::operations::hcp::HcpState::build(
        |name| store.keyspace(name),
        keys_ks.clone(),
        seed_store.clone(),
        config.vta_did.clone(),
        &config.hcp,
        config.store.data_dir.join("hcp-transfers"),
        memory_locks.clone(),
    )?;
    // Watches: each record holds its address's private keys.
    let room_key_watches_ks = store.keyspace(crate::keyspaces::ROOM_KEY_WATCHES)?;
    // Encrypted alongside the key store where a TEE deployment provides a storage key: a
    // group snapshot decrypts every record its room holds, which is the same class of
    // material as a derived key and deserves the same treatment.
    let room_groups_ks = store.keyspace(crate::keyspaces::ROOM_GROUPS)?;
    let room_invitations_ks = store.keyspace(crate::keyspaces::ROOM_INVITATIONS)?;
    let app_state_ks = store.keyspace(crate::keyspaces::APP_STATE)?;
    let persona_ks = store.keyspace(crate::keyspaces::PERSONA)?;
    // Domain-separated from the at-rest key so that compromise of one does not
    // hand over the other.
    let persona_correlation_key = crate::restore::persona_correlation_key(store);
    let policy_ks = store.keyspace(crate::keyspaces::POLICY)?;
    let task_consent_ks = store.keyspace(crate::keyspaces::TASK_CONSENT)?;
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    let trust_task_pushes_ks = store.keyspace(crate::keyspaces::TRUST_TASK_PUSHES)?;
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    let outbox_ks = store.keyspace(crate::keyspaces::OUTBOX)?;
    #[cfg(feature = "webvh")]
    let drains_ks = store.keyspace(crate::keyspaces::DRAINS)?;
    #[cfg(feature = "webvh")]
    let snapshot_ks = store.keyspace(crate::operations::protocol::snapshot::KEYSPACE_NAME)?;

    // Finish any key rotation a crash interrupted between its log write and its
    // promotion — before the VTA loads its own keys, which a rotation of its own
    // DID may have replaced. A failure here must not become a boot loop: the
    // staging records are inert and the next boot retries.
    //
    // A rotation of this VTA's own hosted DID whose entry is not confirmed
    // published is held: its replaced keys load, as the served document still
    // lists them, and the supervisor completes it before connecting
    // (`complete_pending_own_rotation`; #3284 re-review, M1).
    #[cfg(feature = "webvh")]
    match crate::operations::did_webvh::recover_staged_rotations(
        &keys_ks,
        &webvh_ks,
        config.vta_did.as_deref(),
    )
    .await
    {
        Ok(report) if report == Default::default() => {}
        Ok(report) => warn!(?report, "recovered interrupted did:webvh key rotations"),
        // Fail closed (#3284 third review, L9): a rotation of this VTA's own
        // DID may be among those not read, so it is treated as pending —
        // the completion, a staging scan when nothing is staged, decides
        // before any connect.
        Err(e) => {
            if let Some(did) = config.vta_did.as_deref() {
                // And its keys refused at every door, the store's included,
                // until the first completion attempt has read the staged
                // rotations: REST serves before that attempt runs.
                crate::operations::did_webvh::own_recovery_failed(did);
            }
            error!(
                security_alert = true,
                error = %e,
                "could not recover interrupted did:webvh key rotations; a rotation of this \
                 VTA's own DID is treated as pending until its completion has run"
            );
        }
    }

    // A role-key rotation of this VTA's own did:webs left staged by a failure
    // after its publish: its replaced keys are held out of force, so the keys
    // loaded below would be the held stream's and refused. Committed here,
    // before they load, and published again by the first boot's publish —
    // never the replaced keys brought back (VTI-KEY-125, VTI-VTA-009). A
    // failure stops boot: the VTA would come up as an identity it cannot act
    // as.
    #[cfg(feature = "webs")]
    match crate::operations::did_webs::commit_own_staged_role_rotation(
        &keys_ks,
        &webs_ks,
        config.vta_did.as_deref(),
    )
    .await
    {
        Ok(false) => {}
        Ok(true) => warn!(
            did = config.vta_did.as_deref().unwrap_or_default(),
            "committed a role-key rotation of this VTA's own did:webs that a failure left \
             staged; its replaced keys are revoked, and its key event stream is published again \
             before messaging starts"
        ),
        Err(e) => {
            return Err(AppError::Internal(format!(
                "a staged role-key rotation of this VTA's own did:webs could not be committed: \
                 {e}"
            )));
        }
    }

    // A staged did:webs rotation is finished by publishing it again, which
    // needs its host: the next write to the DID does that before anything
    // else (vta/webs/dids, CONVENTIONS §6). Say which are waiting.
    #[cfg(feature = "webs")]
    match crate::operations::did_webs::staged_webs_rotations(&webs_ks).await {
        Ok(dids) if dids.is_empty() => {}
        Ok(dids) => warn!(
            ?dids,
            "did:webs rotations are staged and not yet published; each completes on its \
             next update, rotation or deletion"
        ),
        Err(e) => warn!(error = %e, "could not read staged did:webs rotations"),
    }

    // Default sink = the audit keyspace, i.e. unchanged behaviour. A caller
    // that supplied its own keeps the keyspace handle too (`audit_ks` above),
    // because reads and retention deliberately do not route through the sink.
    let audit_sink: vta_audit::SharedAuditSink = parts
        .audit_sink
        .unwrap_or_else(|| vta_audit::shared_chained_sink(audit_ks.clone(), audit_key_ks.clone()));

    // The TEE first-boot enrolment of `[tee.kms] admin_did` (or its refusal)
    // ran before this sink existed and queued its audit event (VTI-AUD-001,
    // VTI-ACL-059 item 6). Record it now; drop it from the queue only once it
    // is recorded, so a failure here leaves it for the next boot.
    #[cfg(feature = "tee")]
    record_pending_boot_audit(&keys_ks, &audit_sink).await;

    // The node's key engine: the one holder of the seed store past this point.
    let key_engine = Arc::new(crate::keys::engine::KeyEngine::new(seed_store.clone()));

    // A raise of this VTA's own identity to key roles (VTI-KEY-147,
    // `did_webvh::own_raise`): once marked, a document that cannot be read
    // strictly refuses the start, whatever `allow_degraded` says — never the
    // level-1 keys the raise retired (VTI-KEY-125); and a raise held with a
    // signed entry is in flight again, its keys refused at every door until
    // the supervisor settles it.
    #[cfg(feature = "webvh")]
    if let Some(vta_did) = config.vta_did.as_deref() {
        crate::operations::did_webvh::own_raise::refuse_boot_if_unreadable(
            vta_did,
            Some(&webvh_ks),
            Some(&webs_ks),
        )
        .await?;
        crate::operations::did_webvh::own_raise::held_at_boot(&dids_plans_ks, &webvh_ks, vta_did)
            .await;
    }

    // Say which stored key records do not match their DIDs, this VTA's own
    // first of all: it loads its keys by them. Nothing is changed.
    #[cfg(feature = "webvh")]
    crate::operations::key_record_check::report_key_records(
        &keys_ks,
        &webvh_ks,
        Some(&webs_ks),
        config.vta_did.as_deref(),
    )
    .await;
    crate::operations::keys::KeySecrets {
        imported_ks: &imported_ks,
        internal_ks: &internal_ks,
        engine: Some(&*key_engine),
    }
    .report(&keys_ks)
    .await;

    let auth = init_auth(
        &config,
        &key_engine,
        &keys_ks,
        &contexts_ks,
        &audit_sink,
        #[cfg(feature = "webvh")]
        Some(&webvh_ks),
        #[cfg(not(feature = "webvh"))]
        None,
        Some(&webs_ks),
    )
    .await;

    // Every entry states its purposes before anything is served (VTI-ACL-101):
    // an entry written before they existed is rewritten with `any`, the
    // authority it already held. A row that cannot be rewritten still reads as
    // `any`, so a failure here is logged rather than fatal.
    match vti_common::acl::state_purposes_on_every_entry(&acl_ks).await {
        Ok(0) => {}
        Ok(n) => info!(
            rewritten = n,
            "ACL entries now state purposes: any (VTI-ACL-101)"
        ),
        Err(e) => warn!(error = %e, "ACL entries not rewritten with their purposes"),
    }

    // The one-time hand-off is withdrawn (VTI-ACL-054 – 058): an unexercised
    // marker becomes a bootstrap claim window (`claimBy`, VTI-CLT-014), and a
    // rollover successor's recorded bounds are dropped, settling the grants
    // its line wrote as unbound (VTI-ACL-112) — the safe direction. Runs
    // before grant writers are bound, so a settled grant stays settled. A
    // failure leaves the legacy members in place, which no code reads any
    // more: a marked entry then just expires where it always would have, and
    // a line's grants are honoured as any other — logged, not fatal.
    match vti_common::acl::migrate_handoff_entries(&acl_ks).await {
        Ok(report) => {
            for (did, claim_by, expires_at) in &report.claimed {
                let detail = format!(
                    "withdrawn hand-off marker migrated: claimBy {claim_by:?}, expiresAt \
                     {expires_at:?} (VTI-ACL-054, VTI-CLT-014). Rotate with acl/swap-key \
                     before claimBy."
                );
                info!(subject = %did, ?claim_by, ?expires_at, "{detail}");
                vta_audit::record_with_detail_best_effort(
                    &audit_sink,
                    "acl.handoff.migrated",
                    "vta",
                    Some(did),
                    "success",
                    Some("boot"),
                    None,
                    Some(&detail),
                )
                .await;
            }
            for did in &report.bounds_dropped {
                info!(
                    subject = %did,
                    "withdrawn hand-off bounds dropped from a rollover successor (VTI-ACL-058)"
                );
            }
            for u in &report.grants_unbound {
                let restore =
                    crate::operations::attestation_grants::restate_advice(&u.grantee, &u.did);
                warn!(
                    security_alert = true,
                    grantee = %u.grantee,
                    identity = %u.did,
                    granted_by = %u.granted_by,
                    reason = u.reason,
                    restore = %restore,
                    "sign-attestation grant written under a withdrawn hand-off is no longer \
                     honoured (VTI-ACL-112)"
                );
                let detail = format!(
                    "grant for {} written by {} not honoured: {} (VTI-ACL-112). {restore}",
                    u.did, u.granted_by, u.reason
                );
                vta_audit::record_with_detail_best_effort(
                    &audit_sink,
                    "acl.attestation_grant.unbound",
                    "vta",
                    Some(&u.grantee),
                    "denied",
                    Some("boot"),
                    None,
                    Some(&detail),
                )
                .await;
            }
        }
        Err(e) => warn!(
            security_alert = true,
            error = %e,
            "stored hand-off entries not migrated to claimBy; retried at the next boot"
        ),
    }

    // Every entry carries an entry id, and every sign-attestation grant names
    // its writer as an entry, before anything is served (VTI-ACL-112). A
    // legacy grant whose writer cannot be shown to be a live entry is settled
    // as unbound — never honoured until stated anew — and each one is logged
    // and audited so the operator can re-state it. Failing here leaves legacy
    // grants without a writing entry, which no use honours: it fails closed.
    match vti_common::acl::bind_attestation_grant_writers(
        &acl_ks,
        crate::auth::session::now_epoch(),
    )
    .await
    {
        Ok(report) => {
            if report.entry_ids_assigned > 0 {
                info!(
                    assigned = report.entry_ids_assigned,
                    "ACL entries given entry ids (VTI-ACL-112)"
                );
            }
            for (grantee, did) in &report.bound {
                info!(
                    grantee = %grantee,
                    identity = %did,
                    "sign-attestation grant bound to its writing entry (VTI-ACL-112)"
                );
                let detail = format!(
                    "legacy grant for {did} bound to the entry stored under its writer's DID \
                     (VTI-ACL-112)"
                );
                vta_audit::record_with_detail_best_effort(
                    &audit_sink,
                    "acl.attestation_grant.bound",
                    "vta",
                    Some(grantee),
                    "success",
                    Some("boot"),
                    None,
                    Some(&detail),
                )
                .await;
            }
            for u in &report.unbound {
                let restore =
                    crate::operations::attestation_grants::restate_advice(&u.grantee, &u.did);
                warn!(
                    security_alert = true,
                    grantee = %u.grantee,
                    identity = %u.did,
                    granted_by = %u.granted_by,
                    reason = u.reason,
                    restore = %restore,
                    "sign-attestation grant has no writing entry and is no longer honoured \
                     (VTI-ACL-112)"
                );
                let detail = format!(
                    "grant for {} written by {} not honoured: {} (VTI-ACL-112). {restore}",
                    u.did, u.granted_by, u.reason
                );
                vta_audit::record_with_detail_best_effort(
                    &audit_sink,
                    "acl.attestation_grant.unbound",
                    "vta",
                    Some(&u.grantee),
                    "denied",
                    Some("boot"),
                    None,
                    Some(&detail),
                )
                .await;
            }
        }
        Err(e) => warn!(
            security_alert = true,
            error = %e,
            "sign-attestation grant writers not migrated; legacy grants are not honoured \
             (VTI-ACL-112)"
        ),
    }

    // Every context creator record names its creating entry, beside the
    // entries, before anything is served (VTI-CTX-029, VTI-ACL-074). A legacy
    // row that named its creator by DID is bound to the entry under that DID
    // only where that entry can be the creator, and is otherwise recorded
    // suspended for an administrator to re-establish. Until migrated, a legacy
    // row makes no one the creator: this fails closed.
    match crate::contexts::migrate_legacy_creator_records(
        &contexts_ks,
        &acl_ks,
        crate::auth::session::now_epoch(),
    )
    .await
    {
        Ok(report) => {
            for (context, did) in &report.bound {
                info!(
                    context = %context,
                    creator = %did,
                    "context creator record bound to its creating entry (VTI-CTX-029)"
                );
            }
            for (context, did, why) in &report.suspended {
                warn!(
                    security_alert = true,
                    context = %context,
                    creator = %did,
                    reason = why,
                    "context creator record suspended: it makes no entry the creator until an \
                     administrator re-establishes it (VTI-CTX-029, VTI-ACL-077)"
                );
            }
            if report.left > 0 {
                warn!(
                    left = report.left,
                    "legacy context creator rows not migrated; retried at the next boot"
                );
            }
            // The suspensions' audit rows (VTI-ACL-079).
            let _ = crate::acl_sweeper::audit_departure_events(&acl_ks, &audit_sink).await;
        }
        Err(e) => warn!(
            security_alert = true,
            error = %e,
            "legacy context creator rows not migrated; they make no entry a creator (VTI-CTX-029)"
        ),
    }

    // The did:scid identities this VTA authorises resolve by their bare DID,
    // and refuse a log older than one verified before, from the first request
    // after a restart (VTI-KEY-162).
    if let Some(resolver) = auth.did_resolver.as_ref() {
        match vti_common::scid_floors::seed(&acl_ks, resolver).await {
            Ok(0) => {}
            Ok(n) => info!(seeded = n, "did:scid floors seeded from the store"),
            Err(e) => warn!(error = %e, "did:scid floors not seeded"),
        }
    }

    // Telemetry sink: reuse the run-path's live sink when injected, else a
    // fresh ring buffer for non-axum front-ends.
    let telemetry: vti_common::telemetry::SharedTelemetrySink = parts
        .telemetry
        .unwrap_or_else(|| Arc::new(vti_common::telemetry::RingBufferTelemetry::new()));
    #[cfg(all(feature = "webvh", feature = "didcomm"))]
    let mediator_registry = parts.mediator_registry.unwrap_or_else(|| {
        Arc::new(crate::messaging::registry::MediatorListenerRegistry::new(
            Arc::clone(&telemetry),
        ))
    });
    // The full `run()` path injects a sweeper whose teardown receiver is
    // consumed by a real task that calls `DIDCommService::remove_listener`.
    // Non-axum front-ends (e.g. Lambda) that don't run a teardown consumer get
    // a sweeper whose channel sender goes nowhere, so signals become no-ops.
    #[cfg(all(feature = "webvh", feature = "didcomm"))]
    let drain_sweeper = parts.drain_sweeper.unwrap_or_else(|| {
        let (tx, _rx) = crate::messaging::drain_sweeper::teardown_channel(
            crate::messaging::drain_sweeper::DEFAULT_TEARDOWN_CHANNEL_CAPACITY,
        );
        Arc::new(crate::messaging::drain_sweeper::DrainSweeper::new(
            Arc::clone(&mediator_registry),
            drains_ks.clone(),
            tx,
        ))
    });

    let readiness = vti_common::health::ReadinessProbe::new(keys_ks.clone());
    let approvers = crate::operations::approvers::Approvers::new(
        config.policy.approver_sets.clone(),
        policy_ks.clone(),
    );
    let state = AppState {
        readiness,
        approvers,
        keys_ks,
        sessions_ks,
        acl_ks,
        contexts_ks,
        did_templates_ks,
        audit_ks,
        audit_checkpoint_ks,
        audit_sink,
        imported_ks,
        internal_ks,
        vault_ks,
        service_state_ks,
        sealed_nonces_ks,
        idempotency_ks,
        accepted_ids_ks,
        backup_bundles_ks,
        backup_blob_dir,
        #[cfg(feature = "webvh")]
        webvh_ks,
        webs_ks,
        #[cfg(feature = "webvh")]
        passkey_vms_ks,
        attestation_trust,
        consent_ks,
        consent_approvers_ks,
        issued_credentials_ks,
        memory_ks,
        external_accounts_ks,
        external_secrets_ks,
        external_rate: Arc::new(vta_external::rate::BindingRateLimiter::new()),
        did_resolve_rate: Arc::new(crate::trust_tasks::ResolveRateLimiter::new()),
        #[cfg(feature = "hcp")]
        hcp,
        operation_budget: Arc::new(
            crate::trust_tasks::operation_budget::OperationBudget::from_config(&config.server),
        ),
        pcs_engine_ks,
        witness_sessions_ks,
        dids_plans_ks,
        notifications_ks,
        calendar_ks,
        collection_ks,
        collection: Arc::new(crate::operations::collection::CollectionControl::new(
            config.collection.suspend,
        )),
        room_key_watches: Arc::new(crate::operations::room_key_watch::RoomKeyWatches::new(
            room_key_watches_ks,
        )),
        room_groups_ks,
        room_invitations_ks,
        app_state_ks,
        persona_ks,
        persona_correlation_key,
        app_state_locks: crate::operations::app_state::NamespaceLocks::default(),
        memory_locks: memory_locks.clone(),
        policy_ks,
        policy_cache: Arc::new(crate::policy::PolicyCache::new()),
        task_consent_ks,
        #[cfg(feature = "webvh")]
        drains_ks,
        #[cfg(feature = "webvh")]
        snapshot_ks,
        #[cfg(all(feature = "webvh", feature = "didcomm"))]
        mediator_registry,
        #[cfg(all(feature = "webvh", feature = "didcomm"))]
        drain_sweeper,
        telemetry,
        wrapping_cache: crate::keys::wrapping::WrappingKeyCache::new(),
        mdoc_trust,
        config: Arc::new(RwLock::new(config)),
        key_engine,
        store: store.clone(),
        did_resolver: auth.did_resolver.clone(),
        status_list_resolver: crate::vault::status::default_status_resolver(auth.did_resolver),
        secrets_resolver: auth.secrets_resolver,
        own_keys: crate::operations::own_identity::LiveOwnKeys::new(
            crate::operations::own_identity::OwnKeyIds::new(
                auth.signing_vm_id,
                auth.ka_vm_id,
                auth.held_ids,
            )
            .with_reply_pq(auth.reply_pq),
        ),
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        didcomm_bridge: parts
            .didcomm_bridge
            .unwrap_or_else(|| Arc::new(DIDCommBridge::placeholder())),
        #[cfg(feature = "tsp")]
        tsp_reach: Arc::new(crate::messaging::tsp_reach::TspReachability::new()),
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        trust_task_pushes_ks,
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        outbox_ks,
        #[cfg(all(test, any(feature = "didcomm", feature = "tsp")))]
        push_log: Default::default(),
        pending_replies: crate::trust_tasks::pending_replies::PendingReplies::new(),
        #[cfg(feature = "tsp")]
        tsp_recovery: Arc::new(affinidi_messaging_sdk::RecoveryCoordinator::new(
            affinidi_messaging_sdk::BackoffPolicy::default(),
        )),
        #[cfg(feature = "tsp")]
        tsp_relationships: vti_common::relationship_store::build_relationship_store(
            store.keyspace(crate::keyspaces::RELATIONSHIPS)?,
        ),
        #[cfg(feature = "tsp")]
        tsp_idle_reinvites: Default::default(),
        jwt_keys: auth.jwt_keys,
        atm: auth.atm,
        tee: tee_context,
        restart_gate,
        endpoint_policy: parts
            .endpoint_policy
            .unwrap_or_else(vta_sdk::http::EndpointPolicy::process_default),
        metrics_handle: parts.metrics_handle,
    };
    // The bridge signs under the live ids, so a switch to changed ids
    // reaches its document signer with everything else.
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    if let Some(resolver) = &state.secrets_resolver
        && state.own_keys.signing_vm_id().is_some()
    {
        state
            .didcomm_bridge
            .set_live_document_signer(resolver.clone(), state.own_keys.clone());
        state
            .didcomm_bridge
            .set_proof_set_peers(state.service_state_ks.clone());
    }
    Ok(state)
}

/// Whether this build can **receive** TSP. One definition, so the startup check
/// and `enable_tsp` cannot disagree about it. It lives here rather than beside
/// `enable_tsp` because `operations::protocol` is compiled only under `webvh`,
/// and the startup check has to run in every build, including those built
/// without `tsp`.
pub(crate) const TSP_BUILT: bool = cfg!(feature = "tsp");

/// Why a `services.tsp = true` setting cannot be honoured by a build, if it
/// cannot (Keyring VTI-34). Pure, and parameterised on the build, so both
/// answers are testable from one build — `cfg!` alone would only ever exercise
/// whichever branch the test binary was compiled with.
pub(crate) fn tsp_configured_but_unbuilt(configured: bool, built: bool) -> Option<&'static str> {
    (configured && !built).then_some(
        "services.tsp is true, but this VTA was built without the `tsp` feature, so it \
         cannot receive TSP. Rebuild with `--features tsp`, or set `services.tsp = false` \
         (and `pnm services tsp disable` if `#tsp` was already published).",
    )
}

/// Whether any transport will actually serve: REST, DIDComm or TSP, each built
/// and enabled. TSP counts on its own (#937): its receive rides the mediator
/// socket the connect supervisor opens for `services.didcomm || services.tsp`,
/// so a TSP-only VTA is a complete one. `tsp_configured_but_unbuilt` has
/// already refused a TSP setting the build cannot honour, but the `TSP_BUILT`
/// AND keeps this answer right on its own.
pub(crate) fn any_transport_enabled(services: &vta_config::ServicesConfig) -> bool {
    cfg!(feature = "rest") && services.rest
        || cfg!(feature = "didcomm") && services.didcomm
        || TSP_BUILT && services.tsp
}

// `config` is only mutated when the `webvh` feature is on (mirror of
// runtime-state into the in-memory `config.services`). Allow the lint
// in other feature combos so `cargo check -D warnings` stays clean.
#[cfg_attr(not(feature = "webvh"), allow(unused_mut))]
pub async fn run(
    config: AppConfig,
    store: Store,
    seed_store: Arc<dyn SeedStore>,
    storage_encryption_key: Option<[u8; 32]>,
    tee_context: Option<TeeContext>,
    allow_degraded: bool,
    // Recovery: when set (via `--flush-queues`), purge BOTH this DID's mediator
    // inbox and its outbound (sender) queue before going live. See
    // [`RunOptions::flush_queues`].
    flush_queues: bool,
) -> Result<(), AppError> {
    run_with(
        config,
        store,
        seed_store,
        storage_encryption_key,
        tee_context,
        RunOptions {
            allow_degraded,
            flush_queues,
            ..RunOptions::default()
        },
    )
    .await
}

/// How [`run_with`] is hosted: the knobs that differ between the `vta` binary,
/// which owns its process, and a front-end that embeds the VTA in a process of
/// its own (an application running a personal VTA in-process).
///
/// [`Default`] is the binary's behaviour: OS signals stop the service, and REST
/// binds `config.server.host:port` itself.
#[derive(Debug, Default)]
pub struct RunOptions {
    /// Boot without a VTA identity or JWT key (TEE front-ends, which finish
    /// their bootstrap after the service is up).
    pub allow_degraded: bool,
    /// Purge this DID's mediator inbox and outbound (sender) queue before
    /// going live (`--flush-queues`).
    pub flush_queues: bool,
    /// Stop the service when this token is cancelled, **instead of** on
    /// Ctrl-C / SIGTERM. When set, no OS signal handler is installed and
    /// nothing in the service ends the process: the embedding application
    /// owns its signals and its exit, and `run_with` returns once every
    /// thread is joined and the store is flushed.
    pub shutdown: Option<CancellationToken>,
    /// A REST listener the caller has already bound, used instead of binding
    /// `config.server.host:port`. An embedder binds `127.0.0.1:0` first so it
    /// knows the port before the service starts, and so the port is never
    /// raced. Ignored when REST is disabled.
    pub rest_listener: Option<std::net::TcpListener>,
}

/// [`run`], with the hosting knobs of [`RunOptions`].
///
/// Once its store is poisoned, so that only a new process can write to it
/// again, the service stops by itself with an error
/// ([`PoisonWatch`](vti_common::health::PoisonWatch)). Not when
/// [`RunOptions::shutdown`] is set, nor with a `tee_context`: nothing would
/// start it again.
pub async fn run_with(
    config: AppConfig,
    store: Store,
    seed_store: Arc<dyn SeedStore>,
    storage_encryption_key: Option<[u8; 32]>,
    tee_context: Option<TeeContext>,
    options: RunOptions,
) -> Result<(), AppError> {
    run_with_poison_exit(
        config,
        store,
        seed_store,
        storage_encryption_key,
        tee_context,
        options,
        Default::default(),
    )
    .await
}

/// [`run_with`], with the times of its poisoned-store exit: for the tests of
/// that exit, which cannot wait for the real ones.
#[doc(hidden)]
pub async fn run_with_poison_exit(
    mut config: AppConfig,
    store: Store,
    seed_store: Arc<dyn SeedStore>,
    storage_encryption_key: Option<[u8; 32]>,
    tee_context: Option<TeeContext>,
    options: RunOptions,
    poison_exit: vti_common::health::PoisonExit,
) -> Result<(), AppError> {
    let RunOptions {
        allow_degraded,
        #[cfg_attr(not(feature = "didcomm"), allow(unused_variables))]
        flush_queues,
        shutdown: external_shutdown,
        #[cfg_attr(not(feature = "rest"), allow(unused_variables))]
            rest_listener: supplied_rest_listener,
    } = options;
    // Fail fast on a broken config rather than booting a half-started
    // service that passes a port-liveness check but can't function (P0.9).
    config.validate()?;
    // Before anything verifies: retired cryptosuites (VTI-KEY-013).
    config.crypto.apply()?;

    // From here the store holds the storage key and every keyspace handle
    // comes out of it encrypted — `bootstrap` excepted, by design. No handle
    // below is given the key (post-quantum-vta §5.8.2).
    if let Some(key) = storage_encryption_key {
        store.seal(key, crate::hardened_bootstrap::MIGRATION_EXCLUDED_KEYSPACES)?;
    }

    // Refuse to boot on a store an older build left half-imported (P0.5). That
    // import rewrote the live store in place behind this sentinel. Imports now
    // stage the restore and apply it at boot — the stage is its own crash marker
    // (`vta_support::restore_stage`) — but a store written by the old path must
    // still not be served.
    {
        let keys_ks_boot = store.keyspace(crate::keyspaces::KEYS)?;
        if keys_ks_boot
            .get_raw(crate::operations::backup::IMPORT_IN_PROGRESS_KEY)
            .await?
            .is_some()
        {
            return Err(AppError::Internal(
                "a previous backup import did not complete — the store is in a \
                 half-imported, inconsistent state. Re-run the import to restore a \
                 consistent snapshot before starting the VTA."
                    .into(),
            ));
        }
    }

    // Open the runtime-state keyspace once up front so the boot decisions
    // below can read it (and the migration can seed it from the legacy
    // `[services]` block on first boot post-upgrade). Same encryption policy
    // as the rest of the keyspaces.
    let boot_service_state_ks = store.keyspace(crate::keyspaces::SERVICE_STATE)?;
    // Runtime-state-to-fjall migration + read-back lives in
    // `operations::protocol`, which is `#[cfg(feature = "webvh")]`-
    // gated (the protocol-management surface that owns service
    // toggles only exists in webvh builds). Without webvh the
    // boot path falls back to reading `config.services.*` directly
    // from `config.toml` — the legacy behaviour, still useful for
    // headless / secrets-only builds in the CI feature-combos
    // matrix.
    #[cfg(feature = "webvh")]
    {
        crate::operations::protocol::runtime_state::migrate_from_config(
            &boot_service_state_ks,
            &config,
        )
        .await?;

        // Runtime state in fjall is authoritative; mirror it into the in-memory
        // `config.services` so the existing readers across the codebase keep
        // working unchanged. The on-disk `config.toml` [services] block is now
        // legacy (consumed only by the first-boot migration above).
        config.services.rest =
            crate::operations::protocol::runtime_state::is_rest_enabled(&boot_service_state_ks)
                .await?;
        config.services.didcomm =
            crate::operations::protocol::runtime_state::is_didcomm_enabled(&boot_service_state_ks)
                .await?;
        // TSP too: `pnm services tsp {enable,disable}` writes only the runtime
        // state, so without this a restart forgot it, and a TSP-only VTA was
        // judged by whatever `config.toml` last said.
        config.services.tsp =
            crate::operations::protocol::runtime_state::is_tsp_enabled(&boot_service_state_ks)
                .await?;
    }
    #[cfg(not(feature = "webvh"))]
    {
        let _ = &boot_service_state_ks;
    }

    // Reconcile the retired-seed archive (P0.7b): migrate any legacy plaintext
    // archive to ciphertext under the active seed, and repair any archive left
    // under a predecessor's KEK by an interrupted rotation. Idempotent and a
    // no-op for a never-rotated VTA (the overwhelmingly common case). Runs once
    // per process, before the restart loop. Failure is non-fatal — log and
    // continue (a stale/legacy archive is still readable via the load path).
    {
        let keys_ks_boot = store.keyspace(crate::keyspaces::KEYS)?;
        match crate::keys::seeds::reconcile_archive(&keys_ks_boot, &*seed_store).await {
            Ok(0) => {}
            Ok(n) => info!(rewritten = n, "seed archive reconciled at boot"),
            Err(e) => warn!(error = %e, "seed archive reconcile failed — continuing"),
        }
    }

    // TEE anti-rollback anchor (P0.2). Verify the MAC'd integrity manifest
    // (Layer 0, P0.2a) plus the external monotonic counter (P0.2b) against the
    // live store, install the runtime sealer, and fail closed on a covered
    // singleton deleted / replayed / rolled back. Gated on a KMS storage key
    // (i.e. a real TEE); a `None` key is the non-TEE path with no
    // untrusted-parent threat. Security-critical, so a failure aborts the boot.
    #[cfg(feature = "tee")]
    if let Some(mac_key) = store.derived_key(vti_common::store::KeyPurpose::IntegrityManifest)
        && let Some(kms) = config.tee.kms.as_ref()
    {
        let enc = |name: &str| -> Result<KeyspaceHandle, AppError> { store.keyspace(name) };
        // Build the external counter when configured. It is keyed by the VTA
        // DID; without an identity there is nothing to key on, so fall back to
        // manifest-only (P0.2a) with a warning.
        let anchor = crate::restore::build_anchor_counter(kms, config.vta_did.as_deref()).await?;
        // A restore applied at this boot replaced the store the manifest
        // describes, and left an instruction (in the encrypted `keys` keyspace,
        // so the parent cannot forge one) to re-baseline it — bound to the
        // anti-rollback version the restore reserved when it was committed.
        let restore_target = vta_backup::BackupTarget {
            store: &store,
            environment: vta_sdk::protocols::backup_management::types::BackupEnvironment::Tee,
        };
        if let Some(marker) = vta_backup::restore::read_rebaseline_marker(&restore_target).await? {
            let reserved = match &marker.anchor {
                Some(binding) if Some(binding.did.as_str()) == config.vta_did.as_deref() => {
                    Some(binding.version)
                }
                Some(binding) => {
                    return Err(AppError::Internal(format!(
                        "restore {} reserved the anti-rollback counter of {}, but this enclave                          runs as {} — refusing to re-baseline",
                        marker.restore_id,
                        binding.did,
                        config.vta_did.as_deref().unwrap_or("no DID")
                    )));
                }
                None => None,
            };
            let version = vti_common::integrity::rebaseline_after_restore(
                *mac_key,
                enc("keys")?,
                store.keyspace(crate::keyspaces::BOOTSTRAP)?,
                enc("acl")?,
                enc("contexts")?,
                anchor.clone(),
                reserved,
            )
            .await?;
            vta_backup::restore::clear_rebaseline_marker(&restore_target).await?;
            info!(
                restore_id = %marker.restore_id,
                version,
                "integrity manifest re-baselined over the restored store"
            );
        }
        let outcome = vti_common::integrity::boot_verify_and_install(
            *mac_key,
            enc("keys")?,
            store.keyspace(crate::keyspaces::BOOTSTRAP)?, // unencrypted, KMS-protected
            enc("acl")?,
            enc("contexts")?,
            anchor,
            kms.allow_anchor_init,
            kms.allow_unanchored,
        )
        .await?;
        info!(?outcome, "TEE anti-rollback anchor checked");
    }

    // Determine which services will actually start (feature flag AND
    // persisted runtime state, the latter set by `pnm services {kind}
    // {enable,disable}`).
    let rest_enabled = cfg!(feature = "rest") && config.services.rest;

    // `services.tsp` gets no silent `cfg!` AND like `rest_enabled` above, on
    // purpose. REST and DIDComm default to `true`, so a reduced build
    // (`--no-default-features --features rest`, which CI runs) depends on the
    // AND quietly dropping a transport it was never built with. `services.tsp`
    // defaults to `false` in a config, so `tsp = true` is always written on
    // purpose — by an operator, or by setup on a build that has the feature —
    // and on a build without it the setting was accepted and did nothing, while
    // anything that had published `#tsp` sent peers into a transport no one
    // was listening on (Keyring VTI-34). Refusing to start is the only honest
    // answer to a setting the build cannot honour.
    if let Some(reason) = tsp_configured_but_unbuilt(config.services.tsp, TSP_BUILT) {
        return Err(AppError::Config(reason.into()));
    }

    if !any_transport_enabled(&config.services) {
        return Err(AppError::Config(
            "no services enabled — enable at least one of REST, DIDComm or TSP \
             (compile-time feature flags + `pnm services {kind} enable`)"
                .into(),
        ));
    }

    // Decide where REST listens before anything binds (VTA_REST_VSOCK_PORT,
    // set by the Nitro entrypoint). A malformed or unservable setting refuses
    // the boot: falling back to TCP would leave an enclave with no reachable
    // API and no error, since nothing forwards to its loopback port.
    //
    // Either listener binds once here and persists across soft restarts: each
    // REST thread generation gets a clone. Rebinding per generation would race
    // the previous thread, which `/vta/restart` does not join, for the port
    // (EADDRINUSE would end the process). The REST thread reports back whether
    // it could adopt its clone before the boot goes on.
    #[cfg(feature = "rest")]
    let std_listener = if rest_enabled {
        let raw = std::env::var_os(REST_VSOCK_PORT_ENV).map(|v| v.to_string_lossy().into_owned());
        match rest_ingress_mode(raw.as_deref()).map_err(AppError::Config)? {
            RestIngressMode::Tcp => {
                let listener = match supplied_rest_listener {
                    Some(listener) => listener,
                    None => {
                        let addr = format!("{}:{}", config.server.host, config.server.port);
                        std::net::TcpListener::bind(&addr).map_err(AppError::Io)?
                    }
                };
                listener.set_nonblocking(true).map_err(AppError::Io)?;
                match listener.local_addr() {
                    Ok(addr) => info!("server listening addr={addr}"),
                    Err(e) => warn!(error = %e, "server listening, address unknown"),
                }
                Some(RestListener::Tcp(listener))
            }
            #[cfg(feature = "vsock-store")]
            RestIngressMode::Vsock(port) => {
                let listener =
                    vsock::VsockListener::bind_with_cid_port(vsock::VMADDR_CID_ANY, port).map_err(
                        |e| {
                            AppError::Config(format!(
                                "REST vsock listener on port {port} could not be opened: {e}"
                            ))
                        },
                    )?;
                info!(
                    port,
                    parent_cid = vti_common::store::vsock::PARENT_CID,
                    "REST listening on vsock, parent only; no TCP listener is opened"
                );
                Some(RestListener::Vsock(listener))
            }
        }
    } else {
        None
    };

    // Install the Prometheus recorder once per process (persists across
    // soft restarts, same as the TCP listener above). The global recorder
    // can only be set once — installing it inside the restart loop panics
    // the REST thread on the second iteration with FailedToSetGlobalRecorder.
    // The handle is cloned into each iteration's AppState below.
    let metrics_handle = if rest_enabled {
        Some(crate::metrics::install())
    } else {
        None
    };

    // ── Restart loop ──────────────────────────────────────────────
    // Each iteration starts all service threads, waits for shutdown
    // or restart signal, tears everything down, then either exits
    // or loops back to re-initialize with updated state.
    loop {
        // The pre-loop guard above cannot re-run — the listener and the metrics
        // recorder are bound once per process — so a reload that leaves nothing
        // enabled is reported rather than fatal. Killing a VTA that is already
        // serving, over an edited file, is the worse failure.
        if !any_transport_enabled(&config.services) {
            warn!(
                "no services enabled — this VTA is running with no transport; \
                 enable one with `pnm services {{kind}} enable`"
            );
        }

        // Keyspace handles `run()` needs directly: the storage-thread inputs
        // (un-gated, so the storage thread compiles in every feature combo) and
        // the drain set (webvh — needed for boot replay + the sweeper, which
        // are built before `AppState` exists). Every other keyspace is opened
        // by `build_app_state`, the single `AppState` constructor (P1.1).
        let sessions_ks = store.keyspace(crate::keyspaces::SESSIONS)?;
        let acl_ks = store.keyspace(crate::keyspaces::ACL)?;
        let audit_ks = store.keyspace(crate::keyspaces::AUDIT)?;
        let audit_key_ks = store.keyspace(crate::keyspaces::AUDIT_KEY)?;
        let consent_ks = store.keyspace(crate::keyspaces::CONSENT)?;
        let idempotency_ks = store.keyspace(crate::keyspaces::IDEMPOTENCY)?;
        let task_consent_ks = store.keyspace(crate::keyspaces::TASK_CONSENT)?;
        let vault_ks = store.keyspace(crate::keyspaces::VAULT)?;
        let backup_bundles_ks = store.keyspace(crate::keyspaces::BACKUP_BUNDLES)?;
        let backup_blob_dir = config.store.data_dir.join("backups");
        // Read by the DIDComm drain machinery only; a TSP-only build has no
        // drain window, so it never opens the keyspace.
        #[cfg(all(feature = "webvh", feature = "didcomm"))]
        let drains_ks = store.keyspace(crate::keyspaces::DRAINS)?;

        // Pluggable telemetry sink + multi-mediator listener registry.
        // The registry holds active/drain state and the per-mediator
        // bounded outbound buffer; spec
        // `docs/05-design-notes/didcomm-protocol-management.md`.
        let telemetry: vti_common::telemetry::SharedTelemetrySink =
            Arc::new(vti_common::telemetry::RingBufferTelemetry::new());
        #[cfg(all(feature = "webvh", feature = "didcomm"))]
        let mediator_registry = Arc::new(
            crate::messaging::registry::MediatorListenerRegistry::new(Arc::clone(&telemetry)),
        );
        // Drain sweeper: TTL-keyed `tokio::time::sleep_until` per
        // drain entry. On expiry, the sweeper signals the
        // teardown channel; the consumer task spawned below
        // translates each signal into a
        // `DIDCommService::remove_listener` call.
        #[cfg(all(feature = "webvh", feature = "didcomm"))]
        let (teardown_tx, teardown_rx) = crate::messaging::drain_sweeper::teardown_channel(
            crate::messaging::drain_sweeper::DEFAULT_TEARDOWN_CHANNEL_CAPACITY,
        );
        #[cfg(all(feature = "webvh", feature = "didcomm"))]
        let drain_sweeper = Arc::new(crate::messaging::drain_sweeper::DrainSweeper::new(
            Arc::clone(&mediator_registry),
            drains_ks.clone(),
            teardown_tx,
        ));
        // Boot replay: load any drains persisted from a previous
        // run, drop already-expired entries, register the live
        // ones with the registry, and arm the sweeper for each.
        #[cfg(all(feature = "webvh", feature = "didcomm"))]
        match mediator_registry.replay_drains(&drains_ks).await {
            Ok(live) => {
                if !live.is_empty() {
                    info!(count = live.len(), "drain set replayed from keyspace");
                }
                drain_sweeper.arm_all(&live).await;
            }
            Err(e) => {
                warn!(error = %e, "drain replay failed — starting with empty drain set");
            }
        }

        // Shutdown + restart coordination
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (restart_tx, mut restart_rx) = watch::channel(false);

        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        let didcomm_shutdown = CancellationToken::new();

        // Spawn signal handler. First signal triggers cooperative shutdown;
        // a second signal forces an immediate exit so an operator can always
        // bail out if cleanup hangs (e.g., a mediator handshake that won't
        // complete before its timeout fires).
        //
        // An embedding application passes its own token instead
        // (`RunOptions::shutdown`): it owns its signals and its exit, so nothing
        // here may call `process::exit` on its behalf.
        if let Some(token) = external_shutdown.clone() {
            let shutdown_tx = shutdown_tx.clone();
            #[cfg(any(feature = "didcomm", feature = "tsp"))]
            let didcomm_shutdown = didcomm_shutdown.clone();
            tokio::spawn(async move {
                token.cancelled().await;
                info!("shutting down — requested by the embedding application");
                let _ = shutdown_tx.send(true);
                #[cfg(any(feature = "didcomm", feature = "tsp"))]
                didcomm_shutdown.cancel();
            });
        } else {
            tokio::spawn({
                let shutdown_tx = shutdown_tx.clone();
                #[cfg(any(feature = "didcomm", feature = "tsp"))]
                let didcomm_shutdown = didcomm_shutdown.clone();
                async move {
                    shutdown_signal().await;
                    info!("shutting down — press Ctrl-C again to force exit");
                    let _ = shutdown_tx.send(true);
                    #[cfg(any(feature = "didcomm", feature = "tsp"))]
                    didcomm_shutdown.cancel();

                    shutdown_signal().await;
                    eprintln!("\nForcing exit.");
                    std::process::exit(130);
                }
            });
        }

        // Gather storage thread inputs
        let storage_store = store.clone();
        let storage_sessions_ks = sessions_ks.clone();
        let storage_audit_ks = audit_ks.clone();
        // Built once here and handed to *both* the storage thread and
        // `AppStateParts` below, so the sweepers and the request path share one
        // sink object rather than two that merely happen to agree today.
        let audit_sink: vta_audit::SharedAuditSink =
            vta_audit::shared_chained_sink(audit_ks.clone(), audit_key_ks.clone());
        let storage_audit_sink = Arc::clone(&audit_sink);
        let storage_acl_ks = acl_ks.clone();
        let storage_consent_ks = consent_ks.clone();
        let storage_idempotency_ks = idempotency_ks.clone();
        let storage_accepted_ids_ks = store.keyspace(crate::keyspaces::ACCEPTED_IDS)?;
        let storage_task_consent_ks = task_consent_ks.clone();
        let storage_vault_ks = vault_ks.clone();
        let storage_witness_sessions_ks = store.keyspace(crate::keyspaces::WITNESS_SESSIONS)?;
        let storage_dids_plans_ks = store.keyspace(crate::keyspaces::DIDS_PLANS)?;
        // The plan sweep destroys a reaped plan's pending role keys, checking
        // the custodian records kept beside the key records (key-roles step 5).
        let storage_keys_ks = store.keyspace(crate::keyspaces::KEYS)?;
        // The provisioning answer sweep spends an expired answer's nonce
        // before it drops the answer (#3387 review, L3).
        let storage_sealed_nonces_ks = store.keyspace(crate::keyspaces::SEALED_NONCES)?;
        let storage_notifications_ks = store.keyspace(crate::keyspaces::NOTIFICATIONS)?;
        let storage_notifications_retain_days = config.notifications.retain_lapsed_days;
        let storage_room_groups_ks = store.keyspace(crate::keyspaces::ROOM_GROUPS)?;
        let storage_pcs_engine_ks = store.keyspace(crate::keyspaces::PCS_ENGINE)?;
        let storage_app_state_ks = store.keyspace(crate::keyspaces::APP_STATE)?;
        let storage_app_state_retention_days = config.app_state.tombstone_retention_days;
        let storage_backup_bundles_ks = backup_bundles_ks.clone();
        let storage_backup_blob_dir = backup_blob_dir.clone();
        let storage_audit_config = config.audit.clone();
        let storage_auth_config = config.auth.clone();

        // Shared DIDComm bridge for outbound request-response messaging.
        // The service reference is set after DIDCommService::start().
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        let didcomm_bridge: Arc<DIDCommBridge> = Arc::new(DIDCommBridge::new("vta-main"));

        // Build the shared `AppState` once, via the single constructor
        // (`build_app_state`), injecting the live shared components `run()`
        // built above (telemetry sink, mediator registry, drain sweeper, the
        // real DIDComm bridge, the metrics handle). Both the REST front-end and
        // the DIDComm → trust-task dispatch bridge clone from this one owned
        // copy. `AppState` is `Clone`. (P1.1)
        #[cfg(any(feature = "rest", feature = "didcomm"))]
        let app_state = {
            let parts = AppStateParts {
                telemetry: Some(Arc::clone(&telemetry)),
                // The same sink the storage thread's sweepers hold, so an
                // operator-installed backend covers unattended removals too.
                audit_sink: Some(Arc::clone(&audit_sink)),
                #[cfg(all(feature = "webvh", feature = "didcomm"))]
                mediator_registry: Some(Arc::clone(&mediator_registry)),
                #[cfg(all(feature = "webvh", feature = "didcomm"))]
                drain_sweeper: Some(Arc::clone(&drain_sweeper)),
                #[cfg(any(feature = "didcomm", feature = "tsp"))]
                didcomm_bridge: Some(didcomm_bridge.clone()),
                endpoint_policy: None,
                metrics_handle: metrics_handle.clone(), // installed once, before the loop
            };
            build_app_state(
                config.clone(),
                &store,
                seed_store.clone(),
                tee_context.clone(),
                restart_tx.clone(),
                parts,
            )
            .await?
        };

        // Every held did:webs key-role identity's role keys bound to their
        // roles before anything is served, so its `attestation` key signs only
        // through `vta/dids/attest` (VTI-VTA-009). Mint binds them; this binds
        // those minted before it did, and one whose mint died between the
        // record and the bindings (R2.1). A key it cannot bind is refused
        // for every use; the VTA's own identity unbindable, or a store
        // failure, stops boot.
        #[cfg(feature = "webs")]
        {
            let own_did = app_state.config.read().await.vta_did.clone();
            crate::operations::did_webs::bindings::bind_held_role_keys(
                &app_state.keys_ks,
                &app_state.webs_ks,
                own_did.as_deref(),
            )
            .await?;
        }

        // What each did:webs states now is kept, for one an earlier version
        // stored. It must be in place before the first change to one.
        #[cfg(feature = "webs")]
        if let Err(e) = crate::webs_store::keep_all_ties(&app_state.webs_ks).await {
            tracing::error!(error = %e, "what the stored did:webs state could not be kept");
        }

        // Every stored did:webvh log is checked once, beside the rest of the
        // start: it stops nothing, and reports what an operator should see.
        #[cfg(feature = "webvh")]
        {
            let (webvh_ks, keys_ks) = (app_state.webvh_ks.clone(), app_state.keys_ks.clone());
            let contexts_ks = app_state.contexts_ks.clone();
            let audit = app_state.audit_sink.clone();
            let vta_did = app_state.config.read().await.vta_did.clone();
            tokio::spawn(async move {
                crate::operations::did_webvh::log_check::report_stored_logs(
                    &webvh_ks,
                    &keys_ks,
                    &contexts_ks,
                    vta_did.as_deref(),
                    &audit,
                )
                .await;
            });
        }

        // A did:webs VTA minted by setup is published here, at its first boot:
        // registered at its host on its own authority, before messaging starts
        // and its readiness gate waits for the DID to resolve.
        #[cfg(feature = "webs")]
        publish_own_webs_identity(&app_state).await;

        // Sessions a passkey raised under an earlier version end here,
        // once, before anything is served: that version took any P-256 key for a
        // passkey. A start that cannot end them does not go on to serve them.
        match crate::operations::passkey_login::end_earlier_passkey_sessions(&app_state.sessions_ks)
            .await?
        {
            0 => {}
            ended => info!(
                ended,
                "ended the sessions raised by a passkey before this version; \
                 their holders sign in again"
            ),
        }

        // Agent memory written by `vta/memory/*/0.1` before the store was
        // versioned (#2115) moves into the versioned layout before anything is
        // served, so both versions read one store from the first request.
        // Idempotent, and one empty prefix scan once nothing is left to move —
        // which also covers a restore carrying rows from an older VTA.
        match crate::operations::memory::migrate_legacy(
            &app_state.memory_ks,
            &app_state.memory_locks,
        )
        .await
        {
            Ok(0) => {}
            Ok(n) => info!(
                moved = n,
                "agent memory: moved 0.1 rows into the versioned store"
            ),
            Err(e) => {
                warn!(error = %e, "agent memory: could not finish moving 0.1 rows; retried next boot")
            }
        }

        // PIN enrolments made before the salt registry claim their salts
        // before anything is served (decision/0.3 consumer item 7): a salt
        // left for its first use could be enrolled first by another device
        // that read it from `device/list`, locking its owner's PIN out. An
        // unclaimed salt is refused at use, so a failure fails closed and is
        // retried next boot.
        match crate::operations::uv_pin::claim_enrolled_salts(&app_state.acl_ks).await {
            Ok(m) if m.claimed == 0 && m.collisions == 0 => {}
            Ok(m) => info!(
                claimed = m.claimed,
                collisions = m.collisions,
                "uv-pin: claimed the salts of PIN enrolments made before the salt registry"
            ),
            Err(e) => {
                warn!(error = %e, "uv-pin: could not claim enrolled PIN salts; those PINs are refused until a later boot claims them")
            }
        }

        // PINs set with browser plugin 0.2.0 get the form today's plugin
        // proves, before anything is served, and after their salts are
        // claimed: the salt's record says how far each one got. Runs at every
        // boot, so a restored older backup is covered.
        match crate::operations::uv_pin::convert_old_pins(&app_state.acl_ks, &app_state.audit_sink)
            .await
        {
            Ok(c) if c == Default::default() => {}
            Ok(c) => info!(
                converted = c.converted,
                undecided = c.undecided,
                unfinished = c.unfinished,
                "uv-pin: looked for PINs set with browser plugin 0.2.0 to convert"
            ),
            Err(e) => {
                warn!(error = %e, "uv-pin: could not convert the PINs set with browser plugin 0.2.0; those PINs are refused until a later boot converts them")
            }
        }

        // Key records written before owner namespaces get an owner before
        // anything is served (VTI-B084): the creator the audit log names, the
        // VTA otherwise. Idempotent and marked done; a failure is logged and
        // retried next boot, and until then such a record belongs to the VTA.
        {
            let vta_did = app_state.config.read().await.vta_did.clone();
            match crate::operations::keys::owners::migrate_legacy_owners(
                &app_state.keys_ks,
                &app_state.audit_ks,
                vta_did.as_deref(),
            )
            .await
            {
                Ok(r) if r.already_done || r.examined == 0 => {}
                Ok(r) => info!(
                    examined = r.examined,
                    to_creator = r.to_creator,
                    to_vta = r.to_vta,
                    "keys: attributed records written before owner namespaces"
                ),
                Err(e) => {
                    warn!(error = %e, "keys: could not attribute legacy key owners; retried next boot")
                }
            }
        }

        // Key records written before key purposes existed get the purpose
        // their stored id settles (VTI-KEY-021, `vta_keys::purpose`), so it
        // survives a later rename. Until then the guards read the same
        // inference, so a failure is only logged and retried next boot.
        match vta_keys::purpose::backfill_purposes(&app_state.keys_ks).await {
            Ok(r) if r.marked == 0 => {}
            Ok(r) => info!(
                unmarked = r.unmarked,
                marked = r.marked,
                "keys: recorded the purpose of key records written before purposes"
            ),
            Err(e) => {
                warn!(error = %e, "keys: could not record legacy key purposes; retried next boot")
            }
        }

        // The HCP one store before anything is served (hcp-memory-one-store.md
        // §9): half-done hard deletes finished, then source items written
        // before it become entries, so the first request reads a settled
        // store. Idempotent; a failure is logged and retried next boot.
        #[cfg(feature = "hcp")]
        crate::trust_tasks::hcp::boot_one_store(&app_state).await;

        // VTI-VTA-051: a restore is recorded in the audit trail — by the first
        // boot with a sink, since the trail is part of what the restore replaced.
        // Retried on every boot until it lands.
        #[cfg(any(feature = "rest", feature = "didcomm"))]
        if let Err(e) = crate::restore::audit_restore_once(&app_state).await {
            warn!(error = %e, "could not record the applied restore in the audit trail yet");
        }
        // The grants a restore ended get their `grant.revoked` here, the
        // first boot with a sink (hcp.md §10); retried on every boot.
        #[cfg(feature = "hcp")]
        crate::trust_tasks::hcp::record_restore_revocations(&app_state).await;

        // Key custody scan: report every derived key record whose path its
        // context does not own (a record planted through the pre-FTL-29904
        // `keys/create`, or carried in by a restore). Reports only. It never
        // revokes, and the use-time check already makes such a record
        // unusable. Spawned so the boot never waits on a keyspace walk.
        {
            let keys_ks = app_state.keys_ks.clone();
            let contexts_ks = app_state.contexts_ks.clone();
            let audit_sink = Arc::clone(&app_state.audit_sink);
            tokio::spawn(async move {
                match crate::operations::key_custody::scan_key_custody(
                    &keys_ks,
                    &contexts_ks,
                    &audit_sink,
                )
                .await
                {
                    Ok(r) if r.violations.is_empty() => {
                        info!(checked = r.checked, "key custody scan: no violations")
                    }
                    Ok(r) => tracing::error!(
                        security_alert = true,
                        checked = r.checked,
                        violations = r.violations.len(),
                        "key custody scan found key records whose derivation path \
                         their context does not own; see the `key.custody_violation` \
                         audit rows. They are refused at use, but review and revoke them"
                    ),
                    Err(e) => warn!(error = %e, "key custody scan failed"),
                }
            });
        }

        // FIDO metadata for passkey attestation: the BLOB cached in the
        // passkey-VM keyspace (excluded from backups), then a refresh on
        // `[webauthn.attestation.mds]`'s interval. Fails open — see
        // `vti_passkey::attestation`.
        {
            let mds = app_state
                .config
                .read()
                .await
                .webauthn
                .attestation
                .mds
                .clone();
            #[cfg(feature = "webvh")]
            let cache = Some(app_state.passkey_vms_ks.clone());
            #[cfg(not(feature = "webvh"))]
            let cache = None;
            let _ = vti_passkey::attestation::spawn_mds_refresh(
                app_state.attestation_trust.clone(),
                mds,
                cache,
                shutdown_rx.clone(),
            );
        }

        // A poisoned store refuses every write until it is reopened, so the
        // VTA stops with an error for its supervisor to start it again. Not
        // when embedded (stopping would only take the agent away from its
        // host), and not in an enclave: nothing restarts one from outside, and
        // its store is the parent's.
        let poison_watch = if external_shutdown.is_none() && tee_context.is_none() {
            vti_common::health::PoisonWatch::spawn(
                app_state.readiness.clone(),
                poison_exit,
                shutdown_tx.clone(),
            )?
        } else {
            vti_common::health::PoisonWatch::off()
        };

        // The did:scid version floors of every ACL subject, persisted as the
        // resolver learns them so a restart does not reset what it refuses
        // (VTI-KEY-162).
        if let Some(resolver) = app_state.did_resolver.clone() {
            crate::scid_floors::spawn(app_state.acl_ks.clone(), resolver, shutdown_rx.clone());
        }

        // A DID self-registered with a third-party host stays hosted only while
        // its account shows activity: status and renew now, renew about daily
        // (`hosting_account`). A no-op for a VTA that never self-registered.
        #[cfg(feature = "webvh")]
        crate::hosting_account::spawn(app_state.clone(), shutdown_rx.clone());

        // A rotation of this VTA's own DID left pending — held at boot, or
        // its publish unconfirmed — is completed in the background, not only
        // at the next reconnect, update or restart (#3284 third review, M2).
        #[cfg(feature = "webvh")]
        spawn_own_rotation_retry(app_state.clone(), shutdown_rx.clone());

        // A switch to this VTA's changed own key ids that failed is retried
        // in process, bounded, from the document as it then reads; `/readyz`
        // answers 503 while one is owed (#3340 review, L1).
        spawn_own_key_switch_retry(app_state.clone(), shutdown_rx.clone());

        // A raise of this VTA's own identity left in flight — its publish
        // unconfirmed, or held at boot — is settled in the background and the
        // VTA switched to the level-2 keys once the host serves it
        // (`operations::did_webvh::own_raise`, VTI-KEY-147).
        #[cfg(feature = "webvh")]
        crate::operations::did_webvh::own_raise::spawn(app_state.clone(), shutdown_rx.clone());

        // A change to a key-role identity whose request stopped while it was
        // being applied is finished by the service once the apply lease has
        // passed — its own signed entry published again, nothing signed — or
        // handed back if it signed nothing (R2.1; VTI-KEY-182: a stalled
        // change must not hold the identity indefinitely). Shortly after start,
        // then every minute (`operations::did_webvh::key_role_reconcile`).
        #[cfg(feature = "webvh")]
        crate::operations::did_webvh::key_role_reconcile::spawn(
            app_state.clone(),
            shutdown_rx.clone(),
        );

        // The DID of a DID-hosting node this VTA manages gets the services
        // wallet sign-in needs when its document lacks them: shortly after
        // start and about daily, unless `[dids] did_host_sign_in_services` is
        // off (`operations::did_webvh::sign_in_services`).
        #[cfg(feature = "webvh")]
        crate::operations::did_webvh::sign_in_services::spawn(
            app_state.clone(),
            shutdown_rx.clone(),
        );

        // A room's revocation list that a registration left `pending` at its host is
        // delivered again by one sweeper, its single retry owner (`rooms/owner/register/0.2`
        // item 4); the same sweeper carries on every room retirement that stopped part way
        // (`rooms/owner/retire/0.1`, VTI-VTA-021), first at boot. Off the startup path, and
        // ended with everything else at shutdown.
        {
            let state = app_state.clone();
            let mut stop = shutdown_rx.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = stop.changed() => {}
                    _ = crate::trust_tasks::room_list_delivery::redelivery_loop(state) => {}
                }
            });
        }

        // The HCP holds no resubmission can reach any more, forgotten with
        // their consent rows (hcp.md §5.2, §10). Off the startup path, ended at
        // shutdown.
        #[cfg(feature = "hcp")]
        {
            let state = app_state.clone();
            let mut stop = shutdown_rx.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = stop.changed() => {}
                    _ = crate::operations::hcp::sweep_loop(state) => {}
                }
            });
        }

        // Signed audit checkpoints: a commitment to the log's head and entry
        // count, signed with this VTA's own key, every
        // `[audit] checkpoint_interval_secs`. Off the startup path, ended at
        // shutdown.
        {
            let state = app_state.clone();
            let mut stop = shutdown_rx.clone();
            tokio::spawn(async move {
                let deps = crate::operations::audit_checkpoint::CheckpointDeps::of(&state).await;
                drop(state);
                tokio::select! {
                    _ = stop.changed() => {}
                    _ = crate::operations::audit_checkpoint::checkpoint_loop(deps) => {}
                }
            });
        }

        // The member's calendar: reminders each minute, community reads each fifteen
        // (VTI-CAL-010 – 013, 040 – 043) — one sweeper, each pass the one retry owner of
        // its work. Off the startup path, ended at shutdown.
        {
            let state = app_state.clone();
            let mut stop = shutdown_rx.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = stop.changed() => {}
                    _ = crate::operations::calendar::sweep_loop(state) => {}
                }
            });
        }

        // The tombstone sweeper takes a namespace's lock to reap it, so it must
        // hold the *same* map the request path writes through. Cloned from the
        // built `AppState` rather than injected through `AppStateParts`: adding
        // a public field to that struct is a semver break (it is not
        // `#[non_exhaustive]`, unlike `AppState`), and the storage thread is
        // spawned after `build_app_state` anyway, so there is nothing to inject.
        let storage_app_state_locks = app_state.app_state_locks.clone();
        let storage_memory_ks = app_state.memory_ks.clone();
        let storage_memory_locks = app_state.memory_locks.clone();
        // The persona store the request path uses, so the expiry sweep writes
        // through the same keyspace (and at-rest encryption) and blinds with
        // the same correlation key.
        let storage_persona = vta_persona::PersonaStore::new(
            app_state.persona_ks.clone(),
            app_state.persona_correlation_key,
        );
        // The wrapping-key cache reaper is a run()-path concern (build_app_state
        // just constructs the cache); arm it on the live state.
        #[cfg(any(feature = "rest", feature = "didcomm"))]
        app_state.wrapping_cache.clone().spawn_reaper();

        // Policy bootstrap reads `app_state.policy_ks`, and `app_state` itself
        // only exists when a serving surface does — `build_app_state` is what
        // constructs the policy keyspace. Carry the same gate as the binding
        // above, or a `--no-default-features` build names a value that was
        // configured out.
        #[cfg(any(feature = "rest", feature = "didcomm"))]
        {
            // Boot-install the migration-safe default PDP baseline if the operator
            // has no policy yet. Idempotent; never clobbers an operator upload.
            crate::policy::install_default_policy(
                &app_state.policy_ks,
                &vta_sdk::tt_time::now_rfc3339_offset(),
            )
            .await?;

            // Drop any `config:require-consent` row synthesized by a previous
            // release. `[[policy.require_consent]]` is retired and the config
            // loader now refuses it — but a VTA upgraded from a release that had
            // the block would otherwise keep enforcing the row it last wrote,
            // with nothing left that can explain or remove it. One-way and
            // idempotent; it never writes.
            crate::policy::remove_stale_config_consent_policy(&app_state.policy_ks).await?;

            // Seed the declarative approvals row from config the first time we
            // boot without one. Unlike the reconcile above, this runs ONCE: the
            // rules are editable at runtime (`pnm approvals`), so re-reading the
            // file every boot would silently revert an operator's change on the
            // next restart.
            {
                let cfg = app_state.config.read().await;
                crate::policy::seed_declarative_approvals(
                    &app_state.policy_ks,
                    &cfg.policy.approvals,
                    &cfg.policy.approver_sets,
                    &vta_sdk::tt_time::now_rfc3339_offset(),
                )
                .await?;
            }

            // A rule holds every version of its task, a withdrawn one's too, so
            // nothing is left ungated by a rule that names a version this VTA no
            // longer serves. It is moved to the successor all the same
            // (`vta_policy::approvals::RETIRED_TASK_TYPES`) so that `pnm
            // approvals list` names a version there is. A move that cannot be
            // made (rules for both versions) leaves the rules as they are.
            match vta_policy::approvals::migrate_retired_task_types(
                &app_state.policy_ks,
                &vta_sdk::tt_time::now_rfc3339_offset(),
            )
            .await
            {
                Ok(moved) => {
                    for (old, new) in moved {
                        tracing::warn!(
                            from = %old,
                            to = %new,
                            "approval rule moved from a retired task version to its successor"
                        );
                    }
                }
                Err(e) => tracing::warn!(
                    error = %e,
                    "approval rules name a retired task version and could not be moved; they \
                     go on holding every version of the task"
                ),
            }

            // A row whose module an earlier release synthesized would go on
            // deciding by the old guards (scoped rules matching their named
            // contexts exactly, VTI-APV-001): re-derive it from its rules.
            match vta_policy::approvals::resynthesize_stale_module(
                &app_state.policy_ks,
                &vta_sdk::tt_time::now_rfc3339_offset(),
            )
            .await
            {
                Ok(true) => tracing::warn!(
                    "approval rules' module re-derived from the stored rules: scoped rules now \
                     cover descendant contexts and yield to deeper scopes (VTI-APV-001)"
                ),
                Ok(false) => {}
                Err(e) => tracing::error!(
                    error = %e,
                    security_alert = true,
                    "the approval rules' module could not be re-derived; it decides by the guards \
                     an earlier release generated until the rules are edited"
                ),
            }

            // Enforcement is opt-in and stays off by default (flipping it would
            // turn every written-but-unintended policy into a gate on upgrade).
            // The cost is that a rule written with `pnm approvals` is stored,
            // listed and explained, then silently ignored — so say so at boot
            // (Keyring KR-22). Advisory only: a failure to read the rows must
            // not stop the VTA starting. The flag is copied out so the config
            // lock is not held across the keyspace read.
            let enforcement = app_state.config.read().await.policy.enforcement;
            if enforcement {
                match crate::trust_tasks::version_warnings(&app_state).await {
                    Ok(warnings) => {
                        for warning in warnings {
                            tracing::warn!("{warning}");
                        }
                    }
                    Err(e) => tracing::warn!(
                        error = %e,
                        "could not check which task versions the policies hold"
                    ),
                }
            } else {
                warn_if_policies_unenforced(&app_state.policy_ks).await;
            }
            crate::operations::key_authority::note_limited_administrators(&app_state).await;
        }

        // Fail-closed on missing identity (P0.9b). `init_auth` (inside
        // build_app_state) yields `jwt_keys: Some` only when the VTA has a
        // complete, usable signing identity: a configured `vta_did`, its key
        // records + seed present, and a decodable JWT signing key. With any of
        // those missing the VTA still *boots* but every authenticated endpoint
        // returns 401 — a service that looks "up" to a liveness probe while
        // being inert. Refuse to start unless the operator explicitly opted
        // into a degraded boot (e.g. to inspect or finish provisioning a
        // half-set-up instance). TEE front-ends pass `allow_degraded = true`:
        // their identity is established by KMS autogen / admin-bootstrap earlier
        // in enclave boot, and a degraded first boot there is an existing,
        // documented state.
        #[cfg(any(feature = "rest", feature = "didcomm"))]
        if app_state.jwt_keys.is_none() && !allow_degraded {
            return Err(AppError::Config(missing_identity_message(&config)));
        }

        // Whether a usable signing identity is present — drives session cleanup
        // in the storage thread (and the TEE warn below). Defined in every
        // feature combo so the un-gated storage thread compiles; a build with
        // neither transport returns at the "no services enabled" guard above
        // before this is read.
        #[cfg(any(feature = "rest", feature = "didcomm"))]
        let has_auth = app_state.jwt_keys.is_some();
        #[cfg(not(any(feature = "rest", feature = "didcomm")))]
        let has_auth = false;

        // In TEE required mode, warn if auth isn't initialized.
        #[cfg(feature = "tee")]
        if config.tee.mode == crate::config::TeeMode::Required && !has_auth {
            warn!(
                "TEE mode is 'required' but authentication is not initialized \
                 (vta_did not configured). The VTA will start but authenticated \
                 endpoints will return 401."
            );
        }

        // Spawn REST thread (conditional)
        #[cfg(feature = "rest")]
        let rest_handle = if let Some(ref listener_ref) = std_listener {
            let listener = listener_ref.try_clone().map_err(AppError::Io)?;
            let state = app_state.clone();
            let mut rest_shutdown_rx = shutdown_rx.clone();
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let handle = std::thread::Builder::new()
                .name("vta-rest".into())
                .spawn(move || run_rest_thread(listener, state, &mut rest_shutdown_rx, ready_tx))
                .map_err(|e| AppError::Internal(format!("failed to spawn REST thread: {e}")))?;
            // A listener that cannot be served fails the boot, not a thread.
            // On a soft restart this generation has already started work, so
            // it is stopped the way a normal shutdown stops it before the
            // error is returned.
            let failure = match ready_rx.await {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(AppError::Config(e)),
                Err(_) => Some(AppError::Internal(
                    "REST thread exited before its listener was ready".into(),
                )),
            };
            if let Some(err) = failure {
                let _ = shutdown_tx.send(true);
                #[cfg(any(feature = "didcomm", feature = "tsp"))]
                didcomm_shutdown.cancel();
                match tokio::task::spawn_blocking(move || handle.join()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_panic)) => error!("REST thread panicked"),
                    Err(e) => error!("failed to join REST thread: {e}"),
                }
                // What the storage thread does on shutdown; it has not started.
                if let Err(e) = store.persist().await {
                    error!("failed to persist store on shutdown: {e}");
                }
                return Err(err);
            }
            Some(handle)
        } else {
            None
        };
        #[cfg(not(feature = "rest"))]
        let rest_handle: Option<std::thread::JoinHandle<()>> = None;

        // Start the delivery-layer messaging service (conditional).
        //
        // D2 P2a: the `MessagingService` over a `DidCommTransport` (built in
        // `messaging::service::build_messaging`) replaces the framework
        // `DIDCommService`. On success it is published into the outbound
        // `DIDCommBridge` (so REST + DIDComm handlers can send) and drives the
        // protocol-routed inbound loop; the `Arc<MessagingService>` handle is
        // retained for drain teardown. `DidCommTransport::inbound()` multiplexes
        // BOTH DIDComm and TSP frames off the one mediator socket (one socket
        // per DID — a second would be evicted as `duplicate-channel`), so TSP
        // receive is always on when compiled with `tsp`; `config.services.tsp`
        // governs advertisement only.
        //
        // Self-readiness gate + persistent reconnect, both owned by the spawned
        // `MessagingConnect` supervisor.
        //
        // The supervisor first runs the self-readiness gate: it waits until the
        // VTA's own DID resolves over the network — the same operation the
        // mediator performs to fetch our sender key — so the mediator can
        // authenticate us instead of 403-storming on a cold start. It then
        // connects, and keeps reconnecting: the classic initial failure is the
        // mediator's *own* resolver still negative-caching the VTA host, which
        // clears itself on its own timer, so the VTA self-heals with no operator
        // restart. It also re-connects if an established session's inbound loop
        // ends, rather than going silently deaf for the rest of the process.
        //
        // Everything — gate included — runs in the spawned task, never on the
        // startup path. `run()` must reach the shutdown/restart select below for
        // a SIGTERM to be honoured, so awaiting a gate here (up to
        // `max_wait_secs`, default 300s) would hold the process open with no
        // listener after the REST thread had already exited.
        //
        // The live `MessagingService` handle is published into
        // `app_state.didcomm_bridge` on each successful connect; the
        // drain-teardown consumer + status read it there.
        //
        // `on_timeout = "fail"` has to fail the *process*, and the gate no longer
        // runs on this path, so it can't do that by returning `Err` from here.
        // The supervisor sets this flag and signals shutdown; `run` converts it
        // back into an `Err` after the threads are joined, so the exit status
        // still says "failed" for a systemd `Restart=on-failure` or anything else
        // that reads it.
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        let readiness_fatal = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // Either advertised transport needs the mediator socket: TSP receive
        // arrives on it (ADR 0005 — one websocket per DID) and TSP send is an
        // HTTP post through the same ATM. Gating this on DIDComm alone is what
        // made a TSP-only VTA impossible — it would have advertised `#tsp` and
        // never connected to anything.
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        if config.services.didcomm || config.services.tsp {
            match (
                &app_state.secrets_resolver,
                &config.vta_did,
                &config.messaging,
            ) {
                (Some(_), Some(vta_did), Some(messaging_config)) => {
                    // Compute the outbox keyspace here (it needs `?`), then hand
                    // the whole gate + connect + reconnect loop to the background
                    // supervisor.
                    let outbox_ks = store.keyspace(crate::keyspaces::OUTBOX)?;
                    let relationships_ks = store.keyspace(crate::keyspaces::RELATIONSHIPS)?;
                    // D8: counter the SDK gate increments on every §7.2.2 drop.
                    // Created here so build_messaging can inject it into the ATM
                    // and a startup task can sample it into telemetry.
                    let relationship_drop_counter =
                        std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
                    // D6/D9: durable-store maintenance — enumerate surviving
                    // relationships on boot, then periodically sweep idle ones.
                    // D8: sample the drop counter into the telemetry sink.
                    // Not in `build_messaging`, which re-runs on every mediator
                    // reconnect and would leak a task per reconnect. Each is
                    // scoped to this generation's shutdown token: spawning them
                    // once per process instead would leave them holding the
                    // first generation's `AppState` — and so a `DIDCommBridge`
                    // no later generation ever publishes into.
                    #[cfg(feature = "tsp")]
                    {
                        let token = didcomm_shutdown.clone();
                        let relationships = app_state.tsp_relationships.clone();
                        tokio::spawn(async move {
                            tokio::select! {
                                _ = token.cancelled() => {}
                                _ = crate::messaging::tsp_relationship_store::maintenance_loop(
                                    relationships,
                                ) => {}
                            }
                        });
                        let token = didcomm_shutdown.clone();
                        let counter = relationship_drop_counter.clone();
                        let telemetry = app_state.telemetry.clone();
                        tokio::spawn(async move {
                            tokio::select! {
                                _ = token.cancelled() => {}
                                _ = crate::messaging::tsp_relationship_store::drop_telemetry_loop(
                                    counter, telemetry,
                                ) => {}
                            }
                        });
                    }
                    // The REST push drain: one for this messaging generation
                    // (`didcomm_shutdown`), not one per session, so REST
                    // pushes go out while the VTA is off its mediator (#3284
                    // fourth review, S6) — but none signed by its own keys
                    // once its host has refused them (fifth review, L18).
                    crate::messaging::push::spawn_rest_push_drain(
                        outbox_ks.clone(),
                        app_state.trust_task_pushes_ks.clone(),
                        Some(vta_did.clone()),
                        std::sync::Arc::new(app_state.clone()),
                        didcomm_shutdown.clone(),
                    );
                    // Durable Trust Task pushes, reading the current session
                    // each pass.
                    {
                        let token = didcomm_shutdown.clone();
                        let push_state = app_state.clone();
                        tokio::spawn(async move {
                            tokio::select! {
                                _ = token.cancelled() => {}
                                _ = crate::messaging::push::sweep_loop(push_state) => {}
                            }
                        });
                    }
                    let supervisor = MessagingConnect {
                        app_state: app_state.clone(),
                        vta_did: vta_did.clone(),
                        messaging_config: messaging_config.clone(),
                        readiness: config.mediator_readiness.clone(),
                        resolver_url: config.resolver_url.clone(),
                        outbox_ks,
                        relationships_ks,
                        relationship_drop_counter,
                        flush_queues,
                        shutdown: didcomm_shutdown.clone(),
                        fatal_shutdown: shutdown_tx.clone(),
                        fatal_flag: readiness_fatal.clone(),
                    };
                    tokio::spawn(supervisor.run());
                }
                _ => {
                    info!("DIDComm not configured — service not started");
                }
            }
        }

        // The collector: the connections the VTA holds for the principal's
        // persona DIDs (VTI-NTF-080 – 098). It runs whether or not the
        // operator has suspended collection, so engaging or lifting the
        // suspension is audited at this boot, and integrations provisioned
        // before `provisioned:` records existed are recorded before anything is
        // opened.
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        let collector_handle = tokio::spawn(crate::messaging::collector::run(
            app_state.clone(),
            didcomm_shutdown.clone(),
        ));
        // The room watches' addresses (`rooms/keys/watch/0.1`): one connection per watch
        // held, and the sweep that forgets lapsed watches and those whose caller lost
        // standing.
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        let watch_addresses_handle = tokio::spawn(crate::messaging::watch_addresses::run(
            app_state.clone(),
            didcomm_shutdown.clone(),
        ));

        // TSP inbound is no longer a standalone websocket. The delivery-layer
        // `DidCommTransport` built above multiplexes TSP frames off its single
        // mediator websocket (`Inbound.message.protocol` tags DIDComm vs TSP);
        // the inbound loop routes each TSP frame to `messaging::tsp_inbound`.
        // Opening a second socket here — as the earlier `run_tsp_inbound` loop
        // did — made the mediator evict a connection as `duplicate-channel`,
        // flapping the VTA. See `messaging::tsp_inbound`.

        // Spawn the teardown channel consumer. The drain sweeper
        // sends mediator DIDs over `teardown_rx` whenever a TTL
        // fires; this task translates each signal into a
        // `DIDCommService::remove_listener` call. If DIDComm
        // isn't running, the loop still runs but every recv is a
        // no-op — drains still get cleaned up at the registry +
        // keyspace level by the sweeper.
        #[cfg(all(feature = "webvh", feature = "didcomm"))]
        let _teardown_handle = {
            // Source the live `MessagingService` from the bridge at recv time
            // rather than a captured handle: the connect now happens in the
            // background `MessagingConnect` supervisor, so the service may not be
            // published yet when this consumer is spawned (and it self-heals /
            // (re)connects later). `messaging_handle()` returns the current
            // handle once the supervisor's first successful connect sets it.
            let teardown_app_state = app_state.clone();
            let mut teardown_rx = teardown_rx;
            let mut shutdown_rx_for_teardown = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown_rx_for_teardown.changed() => {
                            if *shutdown_rx_for_teardown.borrow() {
                                break;
                            }
                        }
                        msg = teardown_rx.recv() => {
                            match msg {
                                None => break,
                                Some(mediator_did) => {
                                    // The drain window kept the OLD mediator's
                                    // transport installed (still receiving inbound
                                    // via the merged dispatcher) after promote; its
                                    // fjall drain-entry TTL has now expired, so drop
                                    // it from the delivery-layer service.
                                    if let Some(svc) =
                                        teardown_app_state.didcomm_bridge.messaging_handle()
                                    {
                                        svc.remove_transport(&mediator_did);
                                        info!(
                                            mediator = %mediator_did,
                                            "drain teardown: transport removed"
                                        );
                                    } else {
                                        debug!(
                                            mediator = %mediator_did,
                                            "drain teardown: DIDComm not connected, skipping remove_transport"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                debug!("teardown consumer task exiting");
            })
        };
        #[cfg(not(all(feature = "webvh", feature = "didcomm")))]
        let _teardown_handle: Option<tokio::task::JoinHandle<()>> = None;

        // Storage thread always runs
        let mut storage_shutdown_rx = shutdown_rx.clone();
        let storage_handle = std::thread::Builder::new()
            .name("vta-storage".into())
            .spawn(move || {
                run_storage_thread(
                    storage_store,
                    storage_sessions_ks,
                    storage_audit_ks,
                    storage_audit_sink,
                    storage_acl_ks,
                    storage_consent_ks,
                    storage_idempotency_ks,
                    storage_accepted_ids_ks,
                    storage_task_consent_ks,
                    storage_vault_ks,
                    storage_witness_sessions_ks,
                    storage_dids_plans_ks,
                    storage_keys_ks,
                    storage_sealed_nonces_ks,
                    storage_notifications_ks,
                    storage_notifications_retain_days,
                    storage_room_groups_ks,
                    storage_pcs_engine_ks,
                    storage_app_state_ks,
                    storage_app_state_locks,
                    storage_memory_ks,
                    storage_memory_locks,
                    storage_app_state_retention_days,
                    storage_persona,
                    storage_backup_bundles_ks,
                    storage_backup_blob_dir,
                    storage_audit_config,
                    storage_auth_config,
                    has_auth,
                    &mut storage_shutdown_rx,
                )
            })
            .map_err(|e| AppError::Internal(format!("failed to spawn storage thread: {e}")))?;

        // ── Wait for shutdown or restart ──────────────────────────
        let mut any_panic = false;
        let is_restart;

        if let Some(handle) = rest_handle {
            // REST thread blocks — wait for it, or for restart signal
            tokio::select! {
                result = tokio::task::spawn_blocking(move || handle.join()) => {
                    match result {
                        Ok(Ok(())) => info!("REST thread stopped"),
                        Ok(Err(_panic)) => { error!("REST thread panicked"); any_panic = true; }
                        Err(e) => { error!("failed to join REST thread: {e}"); any_panic = true; }
                    }
                    is_restart = false;
                }
                _ = restart_rx.changed() => {
                    info!("soft restart requested — shutting down services");
                    let _ = shutdown_tx.send(true);
                    is_restart = true;
                }
            }
        } else {
            // No REST thread — wait for shutdown or restart
            tokio::select! {
                _ = async {
                    let mut wait_rx = shutdown_rx.clone();
                    let _ = wait_rx.changed().await;
                } => {
                    is_restart = false;
                }
                _ = restart_rx.changed() => {
                    info!("soft restart requested — shutting down services");
                    let _ = shutdown_tx.send(true);
                    is_restart = true;
                }
            }
        }

        // The collector's connections are closed before this generation ends,
        // so a soft restart never opens a persona's socket while the last
        // generation's is still up (one socket per DID).
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        {
            didcomm_shutdown.cancel();
            if tokio::time::timeout(std::time::Duration::from_secs(30), collector_handle)
                .await
                .is_err()
            {
                warn!("the collector did not close its connections within 30s");
            }
            if tokio::time::timeout(std::time::Duration::from_secs(30), watch_addresses_handle)
                .await
                .is_err()
            {
                warn!("the room watch addresses did not close their connections within 30s");
            }
        }

        // Stop mediator messaging: cancel the inbound loop's shutdown token
        // (also stops the `MessagingConnect` reconnect supervisor between
        // attempts). The delivery-layer background tasks (dispatcher, transport
        // forwarder, outbox drain loops) are detached — as in the VTC pilot —
        // and wind down as their `Arc<MessagingService>`/transport handles drop.
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        {
            didcomm_shutdown.cancel();
            info!("mediator messaging stopped");
        }

        if any_panic {
            let _ = shutdown_tx.send(true);
        }

        // Join storage last — guarantees all writes flushed before database closes
        match storage_handle.join() {
            Ok(()) => info!("storage thread stopped"),
            Err(_panic) => {
                error!("storage thread panicked");
                any_panic = true;
            }
        }

        if any_panic {
            return Err(AppError::Internal("one or more threads panicked".into()));
        }

        // Surface a `fail`-policy readiness timeout as a non-zero exit, now that
        // the threads are joined and the store is flushed.
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        if readiness_fatal.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(AppError::Internal(
                "mediator self-readiness gate timed out with on_timeout = \"fail\"".into(),
            ));
        }

        // Before a soft restart is considered: it would keep the database open.
        poison_watch.outcome()?;

        if !is_restart {
            info!("server shut down");
            return Ok(());
        }
        // Whatever became of a staged restore, only a boot applies or discards it.
        if crate::restore::stage_is_there(&store).await {
            crate::restore::request_reboot();
        }
        if crate::restore::reboot_requested() {
            // A staged restore: a soft restart would keep this process's
            // storage key, which the restore may have changed. Return, and let
            // the binary boot again from the top (`restore::reexec`).
            info!("server stopped for a reboot to settle a staged restore");
            return Ok(());
        }

        // ── Soft restart: reload config and re-derive keys ───────
        info!("soft restart: re-initializing services");

        // Read the config the generation actually ran with — the shared copy
        // every runtime operation mutates, not `run()`'s local, which was
        // cloned into `app_state` at boot and never sees those writes. Every
        // failure path keeps the running configuration: an edited
        // `config.toml` must not be able to kill a VTA that is already up.
        match reload_config_for_restart(&app_state.config, &boot_service_state_ks).await {
            Ok(reloaded) => config = reloaded,
            Err(e) => {
                warn!(error = %e, "soft restart kept the running configuration")
            }
        }
    }
}

/// The configuration the next generation runs with, over the authoritative
/// service enablement.
///
/// Takes the **shared** handle, not an `AppConfig`: `run()` holds a detached
/// clone of the boot config, and a snapshot of it looks enough like the running
/// configuration to pass for it. `services didcomm enable` persists the
/// mediator to the shared copy, so a restart that read the local one brought
/// the next generation up with DIDComm enabled and no mediator.
///
/// Enablement comes from fjall, not the file: `pnm services {kind}
/// {enable,disable}` writes runtime state, and the `[services]` block is legacy
/// (consumed only by the first-boot migration). Mirroring exactly the two
/// services boot mirrors keeps the two paths from disagreeing about what a
/// generation starts with.
async fn reload_config_for_restart(
    current: &Arc<RwLock<AppConfig>>,
    #[cfg_attr(not(feature = "webvh"), allow(unused_variables))] service_state_ks: &KeyspaceHandle,
) -> Result<AppConfig, AppError> {
    let current = current.read().await.clone();

    #[cfg_attr(not(feature = "webvh"), allow(unused_mut))]
    let mut reloaded = current.reload_for_restart()?;

    #[cfg(feature = "webvh")]
    {
        use crate::operations::protocol::runtime_state;
        reloaded.services.rest = runtime_state::is_rest_enabled(service_state_ks).await?;
        reloaded.services.didcomm = runtime_state::is_didcomm_enabled(service_state_ks).await?;
        reloaded.services.tsp = runtime_state::is_tsp_enabled(service_state_ks).await?;
    }

    // Ask the generation being replaced, not the reload: the digest is
    // `#[serde(skip)]` and `reload_for_restart` clears it, so the reload never
    // has one. Asking it left every restarted generation unattested — and the
    // generation after that, seeing no digest, reloading without the attested
    // path at all.
    if current.effective_config_digest.is_some() {
        reloaded.capture_effective_config_attestation()?;
    }

    // Boot refuses to start on this; a restart cannot refuse without killing a
    // running VTA, so reject the reload instead and keep what works.
    if let Some(reason) = tsp_configured_but_unbuilt(reloaded.services.tsp, TSP_BUILT) {
        return Err(AppError::Config(reason.into()));
    }
    reloaded.validate()?;
    Ok(reloaded)
}

/// Storage thread: runs session cleanup loop and persists the store on shutdown.
#[allow(clippy::too_many_arguments)]
fn run_storage_thread(
    store: Store,
    sessions_ks: KeyspaceHandle,
    // `audit_ks` for `cleanup_expired_logs` — retention prunes the keyspace.
    // `audit_sink` for the sweepers' own audit rows: the *same* sink the
    // request path uses, threaded in rather than rebuilt from `audit_ks`. A
    // sweeper's `acl.expire` is exactly the kind of unattended removal an
    // operator installs a tamper-evident backend to capture, and rebuilding one
    // here would route it back to the keyspace whatever they configured.
    audit_ks: KeyspaceHandle,
    audit_sink: vta_audit::SharedAuditSink,
    acl_ks: KeyspaceHandle,
    consent_ks: KeyspaceHandle,
    idempotency_ks: KeyspaceHandle,
    accepted_ids_ks: KeyspaceHandle,
    task_consent_ks: KeyspaceHandle,
    vault_ks: KeyspaceHandle,
    witness_sessions_ks: KeyspaceHandle,
    dids_plans_ks: KeyspaceHandle,
    keys_ks: KeyspaceHandle,
    sealed_nonces_ks: KeyspaceHandle,
    notifications_ks: KeyspaceHandle,
    notifications_retain_days: u32,
    room_groups_ks: KeyspaceHandle,
    pcs_engine_ks: KeyspaceHandle,
    app_state_ks: KeyspaceHandle,
    app_state_locks: crate::operations::app_state::NamespaceLocks,
    memory_ks: KeyspaceHandle,
    memory_locks: crate::operations::app_state::NamespaceLocks,
    app_state_retention_days: u32,
    persona: vta_persona::PersonaStore,
    backup_bundles_ks_storage: KeyspaceHandle,
    backup_blob_dir_storage: std::path::PathBuf,
    audit_config: crate::config::AuditConfig,
    auth_config: AuthConfig,
    has_auth: bool,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("failed to build storage runtime");

    rt.block_on(async {
        info!("storage thread started");

        // Repair any persona projection a crash left behind its pool write
        // (VTI-B050). Once, before the sweep loop; a consistent store
        // rewrites nothing.
        match persona.reconcile_projections().await {
            Ok(n) if n > 0 => warn!(repaired = n, "persona projections were stale; repaired"),
            Ok(_) => {}
            Err(e) => warn!("persona projection reconcile error: {e}"),
        }

        if has_auth {
            let interval = Duration::from_secs(auth_config.session_cleanup_interval);
            let mut timer = tokio::time::interval(interval);
            // First tick completes immediately; skip it so cleanup doesn't run at startup
            timer.tick().await;
            // The first retention sweep logs where retention stands even when
            // it removes nothing; later ones only when they remove something.
            let mut audit_sweep_reported = false;

            loop {
                tokio::select! {
                    _ = timer.tick() => {
                        if let Err(e) = cleanup_expired_sessions(&sessions_ks, auth_config.challenge_ttl).await {
                            warn!("session cleanup error: {e}");
                        }
                        // Also clean up expired audit logs, and say so in the logs.
                        if crate::audit::sweep_expired_logged(
                            &audit_ks,
                            audit_config.retention_days,
                            !audit_sweep_reported,
                        )
                        .await
                        .is_some()
                        {
                            audit_sweep_reported = true;
                        }
                        // Prune expired AclEntry rows and PendingBootstrap rows.
                        // `audit_ks` threaded in so each deletion produces
                        // an `acl.expire` audit entry — without it, the
                        // sweeper's removals leave no trail and operators
                        // can't distinguish "entry was never created" from
                        // "entry was created then expired and pruned".
                        if let Err(e) =
                            crate::acl_sweeper::sweep_expired(&acl_ks, &audit_sink).await
                        {
                            warn!("acl sweeper error: {e}");
                        }
                        if let Err(e) =
                            crate::operations::acl_move::sweep(&acl_ks, crate::auth::session::now_epoch()).await
                        {
                            warn!("acl move sweep error: {e}");
                        }
                        // Removals of `context-secrets-release` the sweep's
                        // (or any) entry writes recorded, into the audit log
                        // (VTI-CTX-032).
                        if let Err(e) =
                            crate::operations::context_secrets_release::audit_capability_removals(
                                &acl_ks,
                                &audit_sink,
                                None,
                            )
                            .await
                        {
                            warn!("capability removal audit error: {e}");
                        }
                        // The sweep's deletes removed their entries'
                        // holder-of-record rows in the same batch; this is
                        // the backstop for any row left behind (VTI-CTX-032).
                        if let Err(e) = crate::operations::context_secrets_release::prune_holders(
                            &acl_ks,
                            &audit_sink,
                        )
                        .await
                        {
                            warn!("holder-of-record prune error: {e}");
                        }
                        // Prune expired pending consents (never answered) and
                        // lapsed grants, so the consent keyspace can't grow
                        // unbounded at inbound-message rate.
                        if let Err(e) =
                            crate::consent_sweeper::sweep_expired(&consent_ks, &audit_sink).await
                        {
                            warn!("consent sweeper error: {e}");
                        }
                        // Idempotency records are read-through-expiry, so a
                        // missed pass costs space and nothing else — that is why
                        // this one logs rather than propagating, and why it is
                        // not audited (retry bookkeeping, not a security event).
                        crate::idempotency_sweeper::sweep_expired_logged(&idempotency_ks).await;
                        // The accepted-document-id record, the same way: a claim
                        // treats an expired row as absent, so a missed pass costs
                        // space only. Its rows live minutes, so one tick's worth
                        // is the steady-state size.
                        match vti_trust_task_server::accepted_store::sweep_expired(
                            &accepted_ids_ks,
                            crate::clock::now(),
                        )
                        .await
                        {
                            Ok(n) if n > 0 => debug!("accepted-id sweeper pruned {n} rows"),
                            Ok(_) => {}
                            Err(e) => warn!("accepted-id sweeper error: {e}"),
                        }
                        // Same for task-execution consent: an unanswered pending
                        // would otherwise sit in the keyspace forever, since the
                        // gate only expires one lazily when its digest is re-read.
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        match crate::policy::consent::sweep_expired(&task_consent_ks, now).await {
                            Ok(n) if n > 0 => debug!("task-consent sweeper pruned {n} rows"),
                            Ok(_) => {}
                            Err(e) => warn!("task-consent sweeper error: {e}"),
                        }
                        // Spent user-verification decisions
                        // (`vault/sign-trust-task/0.4` item 7a), once each
                        // decision's acceptance window has passed and it
                        // would be refused as stale anyway.
                        match crate::operations::vault::user_verification::sweep_spent(
                            &task_consent_ks,
                            crate::clock::now(),
                        )
                        .await
                        {
                            Ok(n) if n > 0 => debug!("spent user-verification sweeper pruned {n} rows"),
                            Ok(_) => {}
                            Err(e) => warn!("spent user-verification sweeper error: {e}"),
                        }
                        // Expire & retention-prune in-flight backup
                        // bundles (descriptor-pattern slice). TTL
                        // pass transitions stale non-terminal records
                        // to Expired; retention pass deletes terminal
                        // records older than the 24h audit window.
                        if let Err(e) = crate::backup_bundle_sweeper::sweep_bundles(
                            &backup_bundles_ks_storage,
                            &backup_blob_dir_storage,
                        )
                        .await
                        {
                            warn!("backup bundle sweeper error: {e}");
                        }
                        // Reclaim deferred-presentation records that are
                        // terminal or stale (P0.12). Without this the
                        // `pending-present:` namespace grows unbounded at
                        // DIDComm message rate — every untrusted-verifier
                        // query writes one.
                        match crate::operations::credential_exchange::pending::sweep(
                            &vault_ks,
                            crate::clock::now(),
                        )
                        .await
                        {
                            Ok(n) if n > 0 => {
                                info!(reclaimed = n, "pending-present sweeper")
                            }
                            Ok(_) => {}
                            Err(e) => warn!("pending-present sweeper error: {e}"),
                        }
                        // End every persona binding whose `until` has passed, and
                        // retire each face that leaves worn nowhere. Reads already
                        // treat a lapsed binding as cleared; this makes it durable
                        // and does the retiring (persona/binding/set, `until`).
                        match persona.expire_bindings(std::time::SystemTime::now()).await {
                            Ok(lapsed) if !lapsed.is_empty() => {
                                for l in &lapsed {
                                    let detail = format!(
                                        "binding of persona {} in context {} to face {} ended at \
                                         its until{}",
                                        l.persona_did,
                                        l.context_id,
                                        l.profile_id,
                                        if l.retired { "; the face, worn nowhere else, was retired" } else { "" },
                                    );
                                    if let Err(e) = crate::audit::record_with_detail(
                                        &audit_sink,
                                        "persona.binding.expire",
                                        "system:sweeper",
                                        Some(&l.persona_did),
                                        "success",
                                        None,
                                        Some(&l.context_id),
                                        Some(&detail),
                                    )
                                    .await
                                    {
                                        warn!("persona expiry audit error: {e}");
                                    }
                                }
                                info!(ended = lapsed.len(), "persona binding expiry sweeper");
                            }
                            Ok(_) => {}
                            Err(e) => warn!("persona binding expiry sweeper error: {e}"),
                        }
                        // Hard-purge grace-expired vault + credential tombstones
                        // (soft-deleted entries past their recovery window), so
                        // the trash can't linger forever. Audits each purge.
                        if let Err(e) =
                            crate::vault_sweeper::sweep_expired(&vault_ks, &audit_sink).await
                        {
                            warn!("vault sweeper error: {e}");
                        }
                        // Delete witnessed-session records past their expiry
                        // (`vta/_shared/0.6/CONVENTIONS.md` §3 item 4). Reads
                        // already treat an expired record as unknown; this keeps
                        // the keyspace from holding abandoned sessions — their
                        // session documents name both relationship DIDs.
                        match crate::operations::witness::sweep_expired(
                            &witness_sessions_ks,
                            crate::clock::now(),
                        )
                        .await
                        {
                            Ok(n) if n > 0 => debug!(removed = n, "witness session sweeper"),
                            Ok(_) => {}
                            Err(e) => warn!("witness session sweeper error: {e}"),
                        }
                        // Reap preview plans that lapsed or were replaced,
                        // destroying their pending keys first (CONVENTIONS
                        // §6.1); a lapsed one is audited `did.keys.expired`
                        // (§12).
                        match crate::operations::dids::plans::sweep(
                            &dids_plans_ks,
                            &keys_ks,
                            &audit_sink,
                            crate::clock::now_secs(),
                        )
                        .await
                        {
                            Ok(report) => {
                                for (preview_id, lapsed) in &report.reaped {
                                    if *lapsed {
                                        vta_audit::record_best_effort(
                                            &audit_sink,
                                            "did.keys.expired",
                                            "system:dids-plan-sweeper",
                                            Some(preview_id),
                                            "expired",
                                            None,
                                            None,
                                        )
                                        .await;
                                    }
                                }
                                for preview_id in &report.stuck_applying {
                                    warn!(
                                        security_alert = true,
                                        preview_id = %preview_id,
                                        "a plan is still claimed by an apply past its lapse"
                                    );
                                }
                            }
                            Err(e) => warn!("dids plan sweeper error: {e}"),
                        }
                        // Drop key-role provisioning answers kept past their
                        // expiry (#3378 re-review, L-A), each nonce spent
                        // first (#3387 review, L3); a creation not yet sealed
                        // is left for its request to resume.
                        #[cfg(feature = "webvh")]
                        match crate::operations::did_webvh::key_roles::sweep_sealed_provisions(
                            &dids_plans_ks,
                            &sealed_nonces_ks,
                            crate::clock::now_secs(),
                        )
                        .await
                        {
                            Ok(n) if n > 0 => {
                                debug!(removed = n, "provisioning answer sweeper")
                            }
                            Ok(_) => {}
                            Err(e) => warn!("provisioning answer sweeper error: {e}"),
                        }
                        // Drop `vta/contexts/secrets/2.0` sealing-key records, and
                        // the nonce rows of the bundles sealed to them, once their
                        // document can no longer be accepted.
                        match crate::trust_tasks::sweep_sealing_keys(
                            &sealed_nonces_ks,
                            crate::clock::now_secs(),
                        )
                        .await
                        {
                            Ok(n) if n > 0 => debug!(removed = n, "sealing-key sweeper"),
                            Ok(_) => {}
                            Err(e) => warn!("sealing-key sweeper error: {e}"),
                        }
                        // Discard held notifications that lapsed or were withdrawn
                        // longer ago than `[notifications] retain_lapsed_days`
                        // (VTI-NTF-052).
                        match crate::operations::notifications::sweep_lapsed(
                            &notifications_ks,
                            notifications_retain_days,
                            crate::clock::now(),
                        )
                        .await
                        {
                            Ok(n) if n > 0 => debug!(removed = n, "notification sweeper"),
                            Ok(_) => {}
                            Err(e) => warn!("notification sweeper error: {e}"),
                        }
                        // Discard every retained admission past its 24 hours
                        // (`rooms/owner/group/add/0.3` item 8). Reads already refuse
                        // to serve one late; this takes its Welcome off the disk
                        // when nobody asks again.
                        match crate::operations::room_groups::sweep_retained_admissions(
                            &room_groups_ks,
                            u64::try_from(crate::clock::now_secs()).unwrap_or(0),
                        )
                        .await
                        {
                            Ok(n) if n > 0 => debug!(removed = n, "retained admission sweeper"),
                            Ok(_) => {}
                            Err(e) => warn!("retained admission sweeper error: {e}"),
                        }
                        // Discard each voter's ticket once its election's voting
                        // closes, and the rest of its record the retention later
                        // (`voting/_shared/0.1` CONVENTIONS §5 item 3).
                        match crate::operations::pcs_voter::sweep(
                            &pcs_engine_ks,
                            crate::clock::now(),
                        )
                        .await
                        {
                            Ok(n) if n > 0 => debug!(removed = n, "voter record sweeper"),
                            Ok(_) => {}
                            Err(e) => warn!("voter record sweeper error: {e}"),
                        }
                        // Reap application-state tombstones past their retention
                        // window. This is what makes the window real rather than
                        // advertised — and what makes `watermarkTooOld`
                        // reachable, so a consumer resuming from a watermark
                        // whose deletions have been discarded is told to rebuild
                        // instead of being served a feed that silently omits
                        // them.
                        // `0` days disables reaping outright: tombstones are
                        // kept forever, no watermark ever expires, and the
                        // keyspace grows unbounded. That is a legitimate choice
                        // for a deployment that would rather spend disk than
                        // ever force a consumer to rebuild — so it is a skip
                        // here rather than a zero cutoff, which would mean the
                        // opposite and reap everything.
                        if app_state_retention_days > 0 {
                            match crate::operations::app_state::sweep_expired_tombstones(
                                &app_state_ks,
                                &app_state_locks,
                                &audit_sink,
                                u64::from(app_state_retention_days) * 24 * 60 * 60,
                            )
                            .await
                            {
                                Ok(n) if n > 0 => {
                                    info!(reaped = n, "app-state tombstone sweeper")
                                }
                                Ok(_) => {}
                                Err(e) => warn!("app-state tombstone sweeper error: {e}"),
                            }
                            // Agent memory's tombstones, on the same window: the
                            // memory store is the same layout in its own
                            // keyspace, and `vta/memory/list/0.2` reports this
                            // retention to its change-feed callers.
                            match crate::operations::app_state::sweep_expired_tombstones(
                                &memory_ks,
                                &memory_locks,
                                &audit_sink,
                                u64::from(app_state_retention_days) * 24 * 60 * 60,
                            )
                            .await
                            {
                                Ok(n) if n > 0 => {
                                    info!(reaped = n, "agent-memory tombstone sweeper")
                                }
                                Ok(_) => {}
                                Err(e) => warn!("agent-memory tombstone sweeper error: {e}"),
                            }
                        }
                    }
                    _ = shutdown_rx.changed() => {
                        info!("storage thread shutting down");
                        break;
                    }
                }
            }
        } else {
            // No auth — just wait for shutdown
            let _ = shutdown_rx.changed().await;
            info!("storage thread shutting down");
        }

        // Persist store before closing
        if let Err(e) = store.persist().await {
            error!("failed to persist store on shutdown: {e}");
        } else {
            info!("store persisted");
        }
    });
}

/// Environment variable the Nitro entrypoint sets to make the VTA serve REST
/// on vsock itself, instead of behind a per-connection `socat`.
#[cfg(feature = "rest")]
const REST_VSOCK_PORT_ENV: &str = "VTA_REST_VSOCK_PORT";

/// Where the REST server listens, decided once at boot.
#[cfg(feature = "rest")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestIngressMode {
    Tcp,
    #[cfg(feature = "vsock-store")]
    Vsock(u32),
}

/// Read [`REST_VSOCK_PORT_ENV`] (`None` when unset). Fails closed: a value
/// that is not a usable vsock port, or any value in a build that cannot serve
/// vsock, is an error, never a silent fallback to TCP — in an enclave nothing
/// forwards to the TCP port any more, so a fallback is an unreachable API.
#[cfg(feature = "rest")]
fn rest_ingress_mode(raw: Option<&str>) -> Result<RestIngressMode, String> {
    let Some(raw) = raw else {
        return Ok(RestIngressMode::Tcp);
    };
    #[cfg(feature = "vsock-store")]
    {
        match raw.parse::<u32>() {
            // 0 and u32::MAX (VMADDR_PORT_ANY) are not ports a listener can be
            // reached on.
            Ok(port) if port != 0 && port != u32::MAX => Ok(RestIngressMode::Vsock(port)),
            _ => Err(format!(
                "{REST_VSOCK_PORT_ENV}={raw:?} is not a vsock port (1 to {}). Fix or \
                 unset it; the VTA does not fall back to TCP, which nothing \
                 forwards to in an enclave.",
                u32::MAX - 1
            )),
        }
    }
    #[cfg(not(feature = "vsock-store"))]
    {
        Err(format!(
            "{REST_VSOCK_PORT_ENV}={raw:?} is set, but this binary was built \
             without vsock support (the `vsock-store` feature) and cannot serve \
             REST on vsock. Use an enclave build, or unset it to serve on TCP."
        ))
    }
}

/// The REST listener, bound once at boot. Each REST thread generation (one
/// per soft restart) gets a [`RestListener::try_clone`]: a second descriptor
/// for the same listening socket, so a restart never rebinds the port.
#[cfg(feature = "rest")]
enum RestListener {
    Tcp(std::net::TcpListener),
    /// The blocking listener; the REST thread adopts its clone into its own
    /// runtime ([`adopt_vsock_listener`]).
    #[cfg(feature = "vsock-store")]
    Vsock(vsock::VsockListener),
}

#[cfg(feature = "rest")]
impl RestListener {
    fn try_clone(&self) -> std::io::Result<Self> {
        match self {
            Self::Tcp(l) => Ok(Self::Tcp(l.try_clone()?)),
            #[cfg(feature = "vsock-store")]
            Self::Vsock(l) => Ok(Self::Vsock(l.try_clone()?)),
        }
    }
}

/// A vsock listener for `axum::serve`, for enclave builds.
///
/// Accepts the parent only, and reports it as
/// [`vti_common::rate_limit::VSOCK_PARENT_PEER`] (`0.0.0.3`) — an address no
/// TCP connection can carry, which `trust_xff_cidrs` can then trust as exactly
/// the parent's proxy. Through `socat` the peer was `127.0.0.1`, which
/// anything inside the enclave could also be.
///
/// Built on the blocking `vsock` listener (bound once at boot, cloned per REST
/// generation) wrapped in this runtime's [`AsyncFd`](tokio::io::unix::AsyncFd),
/// rather than tokio-vsock's listener, whose only way to adopt an existing
/// socket (`FromRawFd`) panics on failure.
#[cfg(all(feature = "rest", feature = "vsock-store"))]
struct VsockRestListener {
    inner: tokio::io::unix::AsyncFd<vsock::VsockListener>,
    backoff: AcceptBackoff,
}

#[cfg(all(feature = "rest", feature = "vsock-store"))]
impl VsockRestListener {
    /// Register this generation's clone of the boot listener with the calling
    /// runtime. Fallible end to end, so a real OS error (EMFILE, a runtime
    /// shutting down) reaches the boot through the REST thread's `ready`
    /// channel instead of panicking the thread.
    fn adopt(listener: vsock::VsockListener) -> std::io::Result<Self> {
        listener.set_nonblocking(true)?;
        // SAFETY: `VsockListener` owns its socket — the descriptor is open from
        // `bind`/`try_clone` until the listener drops, and `as_raw_fd` always
        // returns that one descriptor. Moving it in makes the `AsyncFd` its sole
        // owner for as long as it is registered.
        #[allow(unsafe_code)]
        let inner = unsafe { tokio::io::unix::AsyncFd::register(listener) }
            .map_err(|e| e.into_parts().1)?;
        Ok(Self {
            inner,
            backoff: AcceptBackoff::default(),
        })
    }

    async fn accept_one(&self) -> std::io::Result<(vsock::VsockStream, vsock::VsockAddr)> {
        loop {
            let mut guard = self.inner.readable().await?;
            match guard.try_io(|inner| inner.get_ref().accept()) {
                Ok(Ok(accepted)) => return Ok(accepted),
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }
}

#[cfg(all(feature = "rest", feature = "vsock-store"))]
impl axum::serve::Listener for VsockRestListener {
    type Io = tokio_vsock::VsockStream;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let error = match self.accept_one().await {
                Ok((stream, peer)) if peer.cid() == vti_common::store::vsock::PARENT_CID => {
                    match tokio_vsock::VsockStream::new(stream) {
                        Ok(stream) => {
                            if let Some(failures) = self.backoff.succeeded() {
                                info!(failures, "REST vsock accept recovered");
                            }
                            return (stream, vti_common::rate_limit::VSOCK_PARENT_PEER);
                        }
                        Err(e) => e,
                    }
                }
                Ok((stream, peer)) => {
                    tracing::warn!(
                        cid = peer.cid(),
                        port = peer.port(),
                        security_alert = true,
                        "REST vsock connection from a peer other than the parent; dropped"
                    );
                    drop(stream);
                    continue;
                }
                Err(e) => e,
            };
            let (delay, report) = self.backoff.failed(std::time::Instant::now());
            match report {
                Some(AcceptFailureReport::First) => {
                    tracing::warn!(error = %error, "REST vsock accept failed; backing off")
                }
                Some(AcceptFailureReport::Since { failures }) => tracing::warn!(
                    error = %error,
                    failures,
                    "REST vsock accept still failing"
                ),
                None => {}
            }
            tokio::time::sleep(delay).await;
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(vti_common::rate_limit::VSOCK_PARENT_PEER)
    }
}

/// Backoff and log rate for failing `accept`s. A persistent error (EMFILE)
/// retried every 10 ms with a warning each time is ~100 lines a second, which
/// fills the enclave's log queue; this doubles the delay from 10 ms to 1 s,
/// warns on the first failure, then at most one summary per
/// [`AcceptBackoff::REPORT_EVERY`], and resets on the next success.
#[cfg(all(feature = "rest", feature = "vsock-store"))]
#[derive(Debug)]
struct AcceptBackoff {
    delay: std::time::Duration,
    /// Failures since the last success.
    failures: u64,
    last_report: Option<std::time::Instant>,
}

#[cfg(all(feature = "rest", feature = "vsock-store"))]
#[derive(Debug, PartialEq, Eq)]
enum AcceptFailureReport {
    /// The first failure since a success.
    First,
    /// A periodic summary: failures since the last success.
    Since { failures: u64 },
}

#[cfg(all(feature = "rest", feature = "vsock-store"))]
impl Default for AcceptBackoff {
    fn default() -> Self {
        Self {
            delay: Self::MIN,
            failures: 0,
            last_report: None,
        }
    }
}

#[cfg(all(feature = "rest", feature = "vsock-store"))]
impl AcceptBackoff {
    const MIN: std::time::Duration = std::time::Duration::from_millis(10);
    const MAX: std::time::Duration = std::time::Duration::from_secs(1);
    const REPORT_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

    /// Record a failure: how long to wait, and whether to log now.
    fn failed(
        &mut self,
        now: std::time::Instant,
    ) -> (std::time::Duration, Option<AcceptFailureReport>) {
        self.failures += 1;
        let delay = self.delay;
        self.delay = (self.delay * 2).min(Self::MAX);
        let report = match self.last_report {
            None => Some(AcceptFailureReport::First),
            Some(at) if now.duration_since(at) >= Self::REPORT_EVERY => {
                Some(AcceptFailureReport::Since {
                    failures: self.failures,
                })
            }
            Some(_) => None,
        };
        if report.is_some() {
            self.last_report = Some(now);
        }
        (delay, report)
    }

    /// Record a success; the failure count it ends, if any.
    fn succeeded(&mut self) -> Option<u64> {
        let failures = std::mem::take(&mut self.failures);
        self.delay = Self::MIN;
        self.last_report = None;
        (failures > 0).then_some(failures)
    }
}

/// What the REST router trusts, and what to say about it at boot.
#[cfg(feature = "rest")]
#[derive(Debug, PartialEq, Eq)]
struct XffTrust {
    cidrs: Vec<ipnetwork::IpNetwork>,
    /// Logged once at info: a legacy entry honoured for the parent.
    note: Option<String>,
    /// Logged at warn: a list that trusts proxies but cannot reach the parent.
    warning: Option<String>,
}

/// `trust_xff_cidrs` as the REST router applies it.
///
/// Over TCP, exactly as configured. On vsock the parent arrives as
/// `0.0.0.3`, so:
///
/// - **A trusted `127.0.0.1` also trusts the parent.** On vsock the VTA binds
///   no TCP, so no peer is ever `127.0.0.1`; in a VTA config that entry can
///   only ever have meant the socat hop from the parent. Honouring it keeps an
///   upgraded config (`["127.0.0.1/32"]`) from collapsing every client into
///   one rate-limit bucket. It is safe for the same reason trusting the parent
///   is: a non-empty list implies the Rust `enclave-proxy`, which sets
///   `X-Forwarded-For` itself, because `parent-proxy.sh` (a byte bridge)
///   refuses to start whenever `trust_xff_cidrs` is set.
/// - **A non-empty list naming neither** reads no header; that is warned.
/// - **An empty list** trusts nothing, as a byte-bridging parent requires.
#[cfg(feature = "rest")]
fn effective_trust_xff_cidrs(configured: &[ipnetwork::IpNetwork], vsock: bool) -> XffTrust {
    let parent = vti_common::rate_limit::VSOCK_PARENT_PEER.ip();
    let loopback = std::net::IpAddr::from([127, 0, 0, 1]);
    let has = |ip| configured.iter().any(|c| c.contains(ip));
    let mut trust = XffTrust {
        cidrs: configured.to_vec(),
        note: None,
        warning: None,
    };
    if !vsock || configured.is_empty() || has(parent) {
        return trust;
    }
    if has(loopback) {
        trust
            .cidrs
            .push(ipnetwork::IpNetwork::new(parent, 32).expect("a /32 is valid"));
        trust.note = Some(
            "[server] trust_xff_cidrs trusts 127.0.0.1, which on vsock can only mean \
             the parent's proxy: trusting it as 0.0.0.3 (the parent over vsock). Add \
             \"0.0.0.3/32\" to make that explicit"
                .into(),
        );
    } else {
        trust.warning = Some(format!(
            "[server] trust_xff_cidrs = {:?} names neither 0.0.0.3/32 nor \
             127.0.0.1/32. REST is served on vsock and the parent arrives as \
             0.0.0.3, so X-Forwarded-For is never read and every client shares one \
             rate-limit bucket. If the parent runs deploy/nitro/enclave-proxy, add \
             \"0.0.0.3/32\"",
            configured
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        ));
    }
    trust
}

/// A listener ready to serve, inside the REST thread's runtime./// A listener ready to serve, inside the REST thread's runtime.
#[cfg(feature = "rest")]
enum Serving {
    Tcp(tokio::net::TcpListener),
    #[cfg(feature = "vsock-store")]
    Vsock(VsockRestListener),
}

/// Log every request `router` answers, at info, under its route.
#[cfg(feature = "rest")]
fn with_request_log(router: axum::Router) -> axum::Router {
    router.layer(
        TraceLayer::new_for_http()
            .make_span_with(|request: &axum::extract::Request| {
                vti_common::request_log::request_span(request, Level::INFO)
            })
            .on_request(DefaultOnRequest::new().level(Level::INFO))
            .on_response(DefaultOnResponse::new().level(Level::INFO)),
    )
}

/// REST thread: serves the Axum HTTP server.
#[cfg(feature = "rest")]
fn run_rest_thread(
    listener: RestListener,
    state: AppState,
    shutdown_rx: &mut watch::Receiver<bool>,
    ready: tokio::sync::oneshot::Sender<Result<(), String>>,
) {
    // One worker per CPU when there is more than one. On a single thread the
    // REST server can use at most one CPU however many the host has; with
    // one CPU a current-thread runtime is cheaper (measured in an enclave).
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    let mut builder = if cpus > 1 {
        let mut b = tokio::runtime::Builder::new_multi_thread();
        b.worker_threads(cpus).thread_name("vta-rest-worker");
        b
    } else {
        tokio::runtime::Builder::new_current_thread()
    };
    let rt = match builder.enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            let _ = ready.send(Err(format!("REST runtime could not be built: {e}")));
            return;
        }
    };

    rt.block_on(async {
        info!("REST thread started");

        // The Prometheus recorder is installed once per process (before the
        // restart loop in `run`); `state.metrics_handle` already carries the
        // handle. Installing here would panic on every soft restart.

        // Adopt this generation's clone of the boot listener into the runtime
        // first, and tell the boot whether it worked: a REST server that
        // cannot listen fails the boot.
        let serving = match listener {
            RestListener::Tcp(std_listener) => {
                tokio::net::TcpListener::from_std(std_listener).map(Serving::Tcp)
            }
            #[cfg(feature = "vsock-store")]
            RestListener::Vsock(listener) => VsockRestListener::adopt(listener).map(Serving::Vsock),
        };
        let serving = match serving {
            Ok(s) => {
                let _ = ready.send(Ok(()));
                s
            }
            Err(e) => {
                let _ = ready.send(Err(format!("REST listener could not be opened: {e}")));
                return;
            }
        };

        // Snapshot the CORS origins for the router build. The config
        // is reloadable, but a router rebuild requires a full
        // service restart (which the operator triggers via
        // /vta/restart after editing the file), so reading the
        // current values here is correct.
        //
        // The rate-limit *quotas* are the exception: the limiters read them
        // from the shared config on every request (`QuotaSource::Live`), so a
        // runtime `config/patch` applies without a rebuild. `trust_xff_cidrs`
        // picks the key extractor here and stays restart-only.
        let (cors_origins, trust_xff_cidrs) = {
            let cfg = state.config.read().await;
            (
                cfg.server.cors_origins.clone(),
                cfg.server.trust_xff_cidrs.clone(),
            )
        };
        #[cfg(feature = "vsock-store")]
        let on_vsock = matches!(serving, Serving::Vsock(_));
        #[cfg(not(feature = "vsock-store"))]
        let on_vsock = false;
        let trust = effective_trust_xff_cidrs(&trust_xff_cidrs, on_vsock);
        if let Some(note) = &trust.note {
            // Once per process, not once per soft restart.
            static NOTED: std::sync::Once = std::sync::Once::new();
            NOTED.call_once(|| info!("{note}"));
        }
        if let Some(warning) = &trust.warning {
            warn!("{warning}");
        }

        if let Some(handle) = state.metrics_handle.clone() {
            // Ends with this runtime, which a soft restart replaces.
            tokio::spawn(crate::metrics::keep_up(handle));
        }

        let traced_routes = with_request_log(
            routes::router_with_cors(
                &cors_origins,
                &trust.cidrs,
                routes::QuotaSource::Live(state.config.clone()),
            )
            .with_state(state.clone())
            .layer(axum::middleware::from_fn(crate::metrics::track_metrics)),
        );

        // `/health` stays out of the trace + metrics layers (it's a
        // high-frequency probe), but still needs the API's CORS policy
        // so browser tools can run their cross-origin connectivity
        // check against it.
        let app =
            traced_routes.merge(routes::health_router_with_cors(&cors_origins).with_state(state));

        let shutdown_rx = shutdown_rx.clone();
        let shutdown = async move {
            let mut rx = shutdown_rx;
            let _ = rx.changed().await;
        };
        let make_service = app.into_make_service_with_connect_info::<std::net::SocketAddr>();

        match serving {
            Serving::Tcp(listener) => axum::serve(listener, make_service)
                .with_graceful_shutdown(shutdown)
                .await
                .expect("axum serve failed"),
            // `tap_io` only to get axum's `Connected` impl for `L::Addr`.
            #[cfg(feature = "vsock-store")]
            Serving::Vsock(vsock) => axum::serve(
                axum::serve::ListenerExt::tap_io(vsock, |_| {}),
                make_service,
            )
            .with_graceful_shutdown(shutdown)
            .await
            .expect("axum serve failed"),
        }

        info!("REST thread shutting down");
    });
}

/// Initialize DID resolver, secrets resolver, and JWT keys for authentication.
///
/// Returns `None` values if the VTA DID is not configured (server still starts
/// so the setup wizard can be run first).
/// Result of auth initialization, bundling all outputs including the
/// verification-method IDs that were inserted into the secrets resolver.
struct AuthInit {
    did_resolver: Option<DIDCacheClient>,
    secrets_resolver: Option<Arc<ThreadedSecretsResolver>>,
    jwt_keys: Option<Arc<JwtKeys>>,
    atm: Option<ATM>,
    /// Signing verification method ID (e.g. `{did}#key-0` or `{did}#{ed_pub_mb}`).
    signing_vm_id: Option<String>,
    /// Key-agreement verification method ID (e.g. `{did}#key-1` or `{did}#{x_pub_mb}`).
    ka_vm_id: Option<String>,
    /// Every id an own secret was inserted under (`OwnKeyIds::held`).
    held_ids: Vec<String>,
    /// What replies' post-quantum proof is read from (`OwnKeyIds::reply_pq`).
    reply_pq: crate::operations::own_identity::ReplyPqKey,
}

impl AuthInit {
    fn empty() -> Self {
        Self {
            did_resolver: None,
            secrets_resolver: None,
            jwt_keys: None,
            atm: None,
            signing_vm_id: None,
            ka_vm_id: None,
            held_ids: Vec::new(),
            reply_pq: Default::default(),
        }
    }
}

/// Warn at boot when operator-written policy exists but `policy.enforcement`
/// is off, so nothing consults it (Keyring KR-22).
///
/// Advisory only: a failure to read the policy rows is itself logged and the
/// VTA carries on starting — this must never be the reason a VTA will not boot.
#[cfg(any(feature = "rest", feature = "didcomm"))]
async fn warn_if_policies_unenforced(policy_ks: &KeyspaceHandle) {
    match vta_policy::unenforced_policies(policy_ks).await {
        Ok(found) if found.is_empty() => {}
        Ok(found) => tracing::warn!(
            approval_rules = found.approval_rules,
            operator_policies = ?found.operator_policies,
            "{}",
            unenforced_policies_message(&found)
        ),
        Err(e) => tracing::warn!(
            error = %e,
            "could not check the policy keyspace for rules that enforcement would apply"
        ),
    }
}

/// The operator-facing text for [`warn_if_policies_unenforced`]: what is being
/// ignored, and the exact change that turns it on.
#[cfg(any(feature = "rest", feature = "didcomm"))]
fn unenforced_policies_message(found: &vta_policy::UnenforcedPolicies) -> String {
    let mut what = Vec::new();
    if found.approval_rules > 0 {
        what.push(format!(
            "{} approval rule{} (`pnm approvals list`)",
            found.approval_rules,
            if found.approval_rules == 1 { "" } else { "s" }
        ));
    }
    if !found.operator_policies.is_empty() {
        what.push(format!(
            "hand-authored polic{} {} (`pnm policy list`)",
            if found.operator_policies.len() == 1 {
                "y"
            } else {
                "ies"
            },
            found.operator_policies.join(", ")
        ));
    }
    format!(
        "policy.enforcement is off, so {} {} stored but NOT enforced — every task runs on the \
         caller's own authority. Enforcement is opt-in: set `enforcement = true` under \
         `[policy]` in config.toml and restart the VTA to apply it. See \
         docs/02-vta/approvals.md#enforcement.",
        what.join(" and "),
        if found.approval_rules + found.operator_policies.len() == 1 {
            "is"
        } else {
            "are"
        }
    )
}

/// Build the operator-facing boot-refusal message for the missing-identity
/// gate (P0.9b). Names the specific gap so the fix is obvious, and always
/// points at the `--allow-degraded` escape hatch (mirrors CLAUDE.md's
/// "operator errors should suggest the fix").
fn missing_identity_message(config: &AppConfig) -> String {
    let cause = if config.vta_did.is_none() {
        "vta_did is not configured — this VTA has no identity. Run `vta setup` \
         to provision one"
            .to_string()
    } else if config.auth.jwt_signing_key.is_none() {
        "auth.jwt_signing_key is not configured — the VTA can't issue access \
         tokens. Run `vta setup`, or restore the key to config.toml"
            .to_string()
    } else {
        format!(
            "vta_did is set ({}) but its signing identity could not be loaded — \
             the VTA key records may be missing from the store or the seed \
             backend may be unreachable. Check the store data_dir and the \
             secrets backend",
            config.vta_did.as_deref().unwrap_or_default()
        )
    };
    format!(
        "refusing to start: {cause}. A VTA without a usable signing identity \
         boots but answers every authenticated request with 401. To start \
         anyway (e.g. to inspect or finish provisioning a half-set-up \
         instance), pass `--allow-degraded`."
    )
}

async fn init_auth(
    config: &AppConfig,
    engine: &crate::keys::engine::KeyEngine,
    keys_ks: &KeyspaceHandle,
    // The VTA's own keys load through key custody like any other record's: its
    // context's base read from here, a refusal audited to `audit_sink`.
    contexts_ks: &KeyspaceHandle,
    audit_sink: &vta_audit::SharedAuditSink,
    // Local `did.jsonl` source for the self-DID resolver preload (webvh only).
    // Always present in the signature; the caller passes `None` when the
    // `webvh` feature is off. Keeps the signature identical across feature sets.
    webvh_ks: Option<&KeyspaceHandle>,
    // The `did:webs` records this VTA holds, for an identity that is one:
    // `None` when the `webs` feature is off.
    webs_ks: Option<&KeyspaceHandle>,
) -> AuthInit {
    let vta_did = match &config.vta_did {
        Some(did) => did.clone(),
        None => {
            warn!("vta_did not configured — auth endpoints will not work (run setup first)");
            return AuthInit::empty();
        }
    };

    // Which keys are which, read from this VTA's own document: by role, not by
    // an assumed `#key-0` / `#key-1` (VTI-KEY-150). Records are named under the
    // DID they were minted for — its own, or for a VTA presented as its did:scid
    // the did:webvh log that verifies it — and the secrets below are registered
    // under the identity's own (VTI-KEY-161).
    let self_keys = crate::self_keys::self_keys(&vta_did, webvh_ks, webs_ks).await;

    // The VTA's own key records: its authentication key, and (for any method
    // but did:key) its key-agreement key.
    let (signing_record, ka_record) = match find_vta_key_records(&self_keys, keys_ks).await {
        Ok(records) => records,
        Err(e) => {
            warn!(
                "failed to find VTA key records: {e} — auth endpoints will not work (run setup first)"
            );
            return AuthInit::empty();
        }
    };

    // Each key through key custody's record door, under the seed generation its
    // own record names: never a path derived outside it.
    let own_key = |record: KeyRecord| async move {
        crate::operations::key_custody::derive_record_key(
            contexts_ks,
            keys_ks,
            engine,
            audit_sink,
            VTA_IDENTITY_ACTOR,
            &record,
            "boot",
        )
        .await
    };
    let signing_key_material = match own_key(signing_record).await {
        Ok(k) => k,
        Err(e) => {
            error!(
                security_alert = matches!(e, AppError::Forbidden(_)),
                "VTA signing key refused or underivable: {e} — auth endpoints will not work"
            );
            return AuthInit::empty();
        }
    };
    let ka_key_material = match ka_record {
        Some(record) => match own_key(record).await {
            Ok(k) => Some(k),
            Err(e) => {
                error!(
                    security_alert = matches!(e, AppError::Forbidden(_)),
                    "VTA key-agreement key refused or underivable: {e} — auth endpoints will \
                     not work"
                );
                return AuthInit::empty();
            }
        },
        None => None,
    };

    // 1. DID resolver (network mode if resolver_url is set, local mode otherwise)
    //
    // The cache TTL is explicit and bounded (`[did_cache]`, default 60 s, at
    // most 300 s): it is how long a key revoked from a peer's document keeps
    // verifying here. A proof that fails against a cached document re-resolves
    // it once before it is refused (`vta_sdk::trust_task_proof`), so a
    // rotation does not wait for the TTL.
    let resolver_config = {
        if let Some(ref url) = config.resolver_url {
            // The remote keeps its own cache, which this node can neither read
            // nor evict: a revoked key keeps verifying for up to our TTL plus
            // the remote's (`DidCacheConfig::ttl_secs`).
            info!(
                url = %url,
                "DID resolver using network mode (remote resolver); a revoked key may keep \
                 verifying for did_cache.ttl_secs plus the remote resolver's own cache expiry"
            );
        } else {
            info!("DID resolver using local mode");
        }
        info!(
            ttl_secs = config.did_cache.ttl_secs,
            capacity = config.did_cache.capacity,
            "DID document cache bounds"
        );
        vta_sdk::resolver::build_verifier_did_cache_config(
            config.resolver_url.as_deref(),
            config.did_cache.ttl_secs,
            config.did_cache.capacity,
        )
    };
    let mut did_resolver = match DIDCacheClient::new(resolver_config).await {
        Ok(r) => r,
        Err(e) => {
            warn!("failed to create DID resolver: {e} — auth endpoints will not work");
            return AuthInit::empty();
        }
    };

    // 1.2. Preload the VTA's DID document into the resolver so that DIDComm consumers
    // can resolve it without a network round-trip.
    preload_self_did_document(
        &mut did_resolver,
        &vta_did,
        webvh_ks,
        webs_ks,
        Some((keys_ks, contexts_ks)),
    )
    .await;

    // 2. Secrets resolver with VTA's Ed25519 + X25519 secrets
    let (secrets_resolver, _handle) = ThreadedSecretsResolver::new(None).await;

    // Track verification-method IDs so DIDComm consumers use the right fragment.
    let mut signing_vm_id: Option<String> = None;
    let mut ka_vm_id: Option<String> = None;
    // Every id an own secret is inserted under, for the live ids a switch
    // later retires (`own_identity::OwnKeyIds::held`).
    let mut held_ids: Vec<String> = Vec::new();
    let mut reply_pq = crate::operations::own_identity::ReplyPqKey::None;

    if vta_did.starts_with("did:key:") {
        // did:key uses fragment IDs like {did}#{ed_pub_mb} and {did}#{x_pub_mb},
        // and the X25519 key is derived FROM the Ed25519 key (not independently).
        // Use the SDK helper which handles both correctly.
        match signing_key_material.ed25519_signing_key_bytes() {
            Ok(derived) => {
                let seed_bytes: &[u8; 32] = &derived;
                match vta_sdk::did_key::secrets_from_did_key(&vta_did, seed_bytes) {
                    Ok(secrets) => {
                        signing_vm_id = Some(secrets.signing.id.clone());
                        ka_vm_id = Some(secrets.key_agreement.id.clone());
                        info!(signing_id = %secrets.signing.id, ka_id = %secrets.key_agreement.id, "did:key secrets loaded");
                        secrets_resolver.insert(secrets.signing).await;
                        secrets_resolver.insert(secrets.key_agreement).await;
                    }
                    Err(e) => {
                        warn!("failed to build did:key secrets: {e} — auth will not work");
                        return AuthInit {
                            did_resolver: Some(did_resolver),
                            ..AuthInit::empty()
                        };
                    }
                }
            }
            Err(e) => warn!("failed to derive VTA signing key: {e}"),
        }
    } else {
        // did:webvh, did:webs and other methods: independently derived Ed25519
        // + X25519 keys, under the ids this VTA's own document gives them.
        let ka_key_material = match ka_key_material {
            Some(k) => k,
            None => {
                warn!(
                    "VTA key-agreement record missing — auth endpoints will not work (run setup first)"
                );
                return AuthInit {
                    did_resolver: Some(did_resolver),
                    ..AuthInit::empty()
                };
            }
        };

        let Some(ka_key) = self_keys.key_agreement.clone() else {
            warn!(
                "this VTA's DID document lists no key-agreement key (a key-role identity: no \
                 `messaging` key) — auth endpoints will not work"
            );
            return AuthInit {
                did_resolver: Some(did_resolver),
                ..AuthInit::empty()
            };
        };
        // The authentication key: see `find_vta_key_records`.
        let signing_key = self_keys.authentication.clone();
        signing_vm_id = Some(signing_key.vm_id.clone());
        ka_vm_id = Some(ka_key.vm_id.clone());

        // Load stored key records for validation
        let stored_signing: Option<KeyRecord> = keys_ks
            .get(crate::keys::store_key(&signing_key.record_id))
            .await
            .ok()
            .flatten();
        let stored_ka: Option<KeyRecord> = keys_ks
            .get(crate::keys::store_key(&ka_key.record_id))
            .await
            .ok()
            .flatten();

        // Derive and insert VTA signing secret (Ed25519)
        match signing_key_material.ed25519_secret() {
            Ok(signing_secret) => {
                if let Some(ref record) = stored_signing {
                    match signing_secret.get_public_keymultibase() {
                        Ok(runtime_pub) if runtime_pub != record.public_key => {
                            error!(
                                key_id = %signing_key.vm_id,
                                stored = %record.public_key,
                                runtime = %runtime_pub,
                                "SIGNING KEY MISMATCH: runtime-derived Ed25519 public key does not match \
                                 the key stored in the key record (and published in the DID document). \
                                 DIDComm message signing/verification will fail. \
                                 This likely means the DID was created with different code or seed."
                            );
                        }
                        Ok(runtime_pub) => {
                            info!(key_id = %signing_key.vm_id, pub_key = %runtime_pub, "signing key validated");
                        }
                        Err(e) => warn!("could not extract signing public key for validation: {e}"),
                    }
                }
                for id in crate::operations::own_identity::self_secret_ids(
                    &vta_did,
                    signing_key.fragment(),
                ) {
                    let mut secret = signing_secret.clone();
                    held_ids.push(id.clone());
                    secret.id = id;
                    secrets_resolver.insert(secret).await;
                }
            }
            Err(e) => warn!("failed to derive VTA signing key: {e}"),
        }

        // Derive and insert VTA key-agreement secret (X25519)
        match ka_key_material.x25519_secret() {
            Ok(ka_secret) => {
                if let Some(ref record) = stored_ka {
                    match ka_secret.get_public_keymultibase() {
                        Ok(runtime_pub) if runtime_pub != record.public_key => {
                            error!(
                                key_id = %ka_key.vm_id,
                                stored = %record.public_key,
                                runtime = %runtime_pub,
                                "KEY-AGREEMENT KEY MISMATCH: runtime-derived X25519 public key does not match \
                                 the key stored in the key record (and published in the DID document). \
                                 DIDComm encryption/decryption will fail. Others will encrypt to the DID \
                                 document key but this VTA holds a different private key. \
                                 The DID document must be updated or the VTA identity must be regenerated."
                            );
                        }
                        Ok(runtime_pub) => {
                            info!(key_id = %ka_key.vm_id, pub_key = %runtime_pub, "key-agreement key validated");
                        }
                        Err(e) => warn!("could not extract KA public key for validation: {e}"),
                    }
                }
                for id in
                    crate::operations::own_identity::self_secret_ids(&vta_did, ka_key.fragment())
                {
                    let mut secret = ka_secret.clone();
                    held_ids.push(id.clone());
                    secret.id = id;
                    secrets_resolver.insert(secret).await;
                }
            }
            Err(e) => warn!("failed to derive VTA key-agreement key: {e}"),
        }

        // ML-KEM-1024 key-agreement keys, which open the hybrid post-quantum
        // envelope a sender uses once the document also advertises
        // `didcomm/v2;env=pq-hybrid` (post-quantum design note §6.4). Optional:
        // one that fails to load leaves the classical path as it is, and the
        // profile is only advertised while the key is held
        // (`did_webvh::pq_accept`).
        for secret in load_own_ml_kem_secrets(
            &vta_did,
            &crate::self_keys::ml_kem_keys(&vta_did, webvh_ks, webs_ks).await,
            contexts_ks,
            keys_ks,
            engine,
            audit_sink,
            "boot",
        )
        .await
        {
            held_ids.push(secret.id.clone());
            secrets_resolver.insert(secret).await;
        }
        // `[crypto] pq_signed_didcomm` signs DIDComm replies with the own
        // ML-DSA-65 authentication key and sends none without it
        // (VTI-KEY-152): say so now rather than at the first reply.
        if config.crypto.pq_signed_didcomm
            && crate::self_keys::pq_authentication_key(&vta_did, webvh_ks, webs_ks)
                .await
                .is_none()
        {
            warn!(
                security_alert = true,
                "[crypto] pq_signed_didcomm is on but this VTA's DID lists no ML-DSA-65 \
                 authentication key: no DIDComm reply will be sent until it does (set the own \
                 DID's posture to hybrid, or turn the setting off)"
            );
        }
        // The post-quantum TSP keys (ML-DSA-65, `mlkem768x25519`) of a hybrid
        // or pq own identity: optional in the same way, and read by the
        // messaging SDK only where the document lists them.
        for secret in load_own_pq_tsp_secrets(
            &vta_did,
            &crate::self_keys::pq_tsp_keys(&vta_did, webvh_ks, webs_ks).await,
            contexts_ks,
            keys_ks,
            engine,
            audit_sink,
            "boot",
        )
        .await
        {
            held_ids.push(secret.id.clone());
            secrets_resolver.insert(secret).await;
        }
        // Whether replies carry an ML-DSA proof beside the operational key's,
        // read with the ids so no reply reads the store (2.0 Conformance
        // item 10). An unreadable key-role document withholds successes
        // rather than signing them classical-only.
        reply_pq = crate::self_keys::reply_pq_key(&vta_did, webvh_ks, webs_ks).await;
    }

    // 3. The session-token key (random, not BIP-32 derived), read here from
    //    the encrypted `KEYS` row the hardened boot established — never
    //    carried through config (post-quantum design note §5.8.4). Config is
    //    the source only where no row exists: a TEE enclave, whose key is
    //    sealed under KMS and injected at boot (deferred, D10).
    let session_key = match keys_ks
        .get_raw(crate::hardened_bootstrap::HARDENED_JWT_KEY)
        .await
    {
        Ok(Some(bytes)) => Some(SessionTokenKey::from_bytes(&zeroize::Zeroizing::new(bytes))),
        Ok(None) => config
            .auth
            .jwt_signing_key
            .as_deref()
            .map(SessionTokenKey::from_base64),
        Err(e) => Some(Err(e)),
    };
    let jwt_keys = match session_key {
        Some(key) => match key.and_then(|k| JwtKeys::from_session_key(&k, "VTA")) {
            Ok(k) => k,
            Err(e) => {
                warn!("failed to load JWT signing key: {e} — auth endpoints will not work");
                return AuthInit {
                    did_resolver: Some(did_resolver),
                    secrets_resolver: Some(Arc::new(secrets_resolver)),
                    signing_vm_id,
                    ka_vm_id,
                    held_ids,
                    reply_pq,
                    ..AuthInit::empty()
                };
            }
        },
        None => {
            warn!(
                "no session-token key (the KEYS row, or auth.jwt_signing_key) — auth endpoints will not work (run setup first)"
            );
            return AuthInit {
                did_resolver: Some(did_resolver),
                secrets_resolver: Some(Arc::new(secrets_resolver)),
                signing_vm_id,
                ka_vm_id,
                held_ids,
                reply_pq,
                ..AuthInit::empty()
            };
        }
    };

    // 4. Build ATM for DIDComm message unpacking (used by auth endpoints)
    let secrets_resolver = Arc::new(secrets_resolver);
    let atm = {
        // Through the refusal gate: the SDK reads own keys inside its own
        // code (unpack, authcrypt pack, mediator authentication), where
        // `own_secret` never sees the read (#3298 review, M1). An unexpected
        // end of the gate's task is audited (#3298 review, low 2).
        let sdk_resolver = crate::operations::own_identity::gated_sdk_resolver_audited(
            (*secrets_resolver).clone(),
            Some(audit_sink.clone()),
        )
        .await;
        let tdk_config = TDKConfig::builder()
            .with_did_resolver(did_resolver.clone())
            .with_secrets_resolver(sdk_resolver)
            .with_load_environment(false)
            .build();
        match tdk_config {
            Ok(cfg) => match TDKSharedState::new(cfg).await {
                Ok(tdk) => {
                    match ATM::new(ATMConfig::builder().build().unwrap(), Arc::new(tdk)).await {
                        Ok(a) => Some(a),
                        Err(e) => {
                            warn!("failed to create ATM for auth unpack: {e}");
                            None
                        }
                    }
                }
                Err(e) => {
                    warn!("failed to create TDK shared state: {e}");
                    None
                }
            },
            Err(e) => {
                warn!("failed to build TDK config: {e}");
                None
            }
        }
    };

    // No TSP profile is built here, and that absence is deliberate.
    //
    // There used to be one: `ATMProfile::new(atm, "VTA", vta_did, None)` — no
    // mediator — on the reasoning that unpacking reads the decryption key from
    // the ATM's secrets resolver and so needs no route. That reasoning is
    // wrong, and wrong in a way nothing here could show. Every TSP entry point
    // in the messaging SDK goes through `ATMProfile::dids()`, which *errors*
    // without a mediator: `unpack_bytes` calls it to check the envelope's
    // receiver, `pack` to name the sender, and `send_raw` also needs
    // `get_mediator_rest_endpoint()`. So that profile could neither send nor
    // unseal, and answered every attempt with `ConfigError("No Mediator is
    // configured for this Profile")` before touching the network — which reads
    // as an internal error rather than as missing wiring.
    //
    // The profile that works is the one `messaging::service::build_messaging`
    // registers against the mediator, and it is published on the bridge. Read
    // it via `AppState::tsp_transport`.

    info!("auth initialized for DID {vta_did}");

    AuthInit {
        did_resolver: Some(did_resolver),
        secrets_resolver: Some(secrets_resolver),
        jwt_keys: Some(Arc::new(jwt_keys)),
        atm,
        signing_vm_id,
        ka_vm_id,
        held_ids,
        reply_pq,
    }
}

/// Seed the resolver with this VTA's own `did:webvh` document so it can
/// pack/unpack DIDComm messages without a network round-trip. `did:webvh`
/// self-resolution normally needs HTTPS to the VTA's own public domain, which
/// may be unreachable from inside the VTA's network (e.g. VPC-internal); the
/// locally stored `did.jsonl` (WEBVH keyspace) is the authoritative source, so
/// we seed the cache from it instead.
///
/// Scope: **`did:webvh` only** — the preload reads the local webvh log.
/// `did:web` and other network-resolved methods have no local log to seed from,
/// so they are left to normal resolver behaviour.
///
/// Staleness: this runs once at init, and the seeded resolver is now reused by
/// the DIDComm listener path (so auth + listener share one cache view). Every
/// runtime DID-log mutation — the did-webvh lifecycle (`create` / `update`) and
/// all protocol `services {…}` ops, which funnel through `update_did_webvh` —
/// reseeds this shared entry via `refresh_resolver_doc_from_log` right after the
/// new log is persisted, so service-advertisement changes stay in sync in the
/// VTA's in-process self-view.
///
/// Best-effort and fail-safe: if local state is missing or malformed we warn and
/// keep the last-known-good cache entry (never evict, never poison), falling back
/// to normal resolver behaviour where none exists.
pub(crate) async fn preload_self_did_document(
    did_resolver: &mut DIDCacheClient,
    vta_did: &str,
    webvh_ks: Option<&KeyspaceHandle>,
    webs_ks: Option<&KeyspaceHandle>,
    // The keys this VTA keeps and the contexts they are of, for what a stored
    // log is judged by (`did_webvh::log_check`).
    kept: Option<(&KeyspaceHandle, &KeyspaceHandle)>,
) {
    // A did:webs VTA: its document is derived from the key event log it
    // stores, exactly as its host serves it (design note did-webs-in-the-vta
    // §4, S6), so the VTA resolves itself before — and without — the host.
    if vta_did.starts_with("did:webs:") {
        match crate::self_keys::own_document(vta_did, webvh_ks, webs_ks).await {
            Some(value) => match serde_json::from_value(value) {
                Ok(doc) => {
                    did_resolver.add_did_document(vta_did, doc).await;
                    info!(did = %vta_did, "preloaded VTA DID into resolver cache from its key event log");
                }
                Err(e) => {
                    warn!(did = %vta_did, error = %e, "failed to decode DID document for resolver preload");
                }
            },
            None => warn!(did = %vta_did, "no local key event log found for resolver preload"),
        }
        return;
    }
    let _ = webs_ks;

    #[cfg(not(feature = "webvh"))]
    {
        // Without the `webvh` feature there is no local webvh log to seed from;
        // nothing to preload. Consume the params so the non-webvh build is
        // warning-clean under `-D warnings`.
        let _ = (&did_resolver, vta_did, webvh_ks, kept);
    }

    #[cfg(feature = "webvh")]
    {
        let Some(webvh_ks) = webvh_ks else {
            if vta_sdk::did_scid::is_durable(vta_did) {
                warn!(
                    did = %vta_did,
                    "webvh keyspace not available; self DID preload skipped"
                );
            }
            return;
        };
        use crate::operations::did_webvh::log_check;
        let held = match kept {
            Some((keys_ks, _)) => log_check::Held::load(keys_ks)
                .await
                .inspect_err(|e| warn!(error = %e, "the keys kept here could not be read"))
                .ok(),
            None => None,
        };
        let kept = kept
            .zip(held.as_ref())
            .map(|((keys_ks, contexts_ks), held)| log_check::Kept {
                keys_ks,
                contexts_ks,
                held,
            });
        // Every did:scid identity this VTA holds resolves here by its bare DID
        // after a restart: its own document and its source, from the local log
        // (VTI-KEY-161, VTI-KEY-162). A serverless one is reachable no other way.
        match crate::webvh_store::list_scid_identities(webvh_ks).await {
            Ok(identities) => {
                for identity in identities {
                    if let Ok(Some(log)) =
                        crate::webvh_store::get_did_log(webvh_ks, &identity.webvh_did).await
                    {
                        // Only with keys this VTA holds itself; any other
                        // resolves from its source, added below.
                        let own = vta_did == identity.webvh_did
                            || vta_sdk::did_scid::identity(vta_did) == identity.scid_did;
                        if log_check::may_preload(
                            webvh_ks,
                            kept.as_ref(),
                            &identity.webvh_did,
                            &log,
                            own,
                        )
                        .await
                        {
                            crate::operations::did_webvh::refresh_resolver_doc_from_log(
                                did_resolver,
                                &identity.webvh_did,
                                &log,
                                "boot",
                            )
                            .await;
                        }
                    }
                    did_resolver.scid_sources().add_source(&identity.did_url());
                }
            }
            Err(e) => warn!(error = %e, "failed to list did:scid identities for resolver preload"),
        }
        if vta_sdk::did_scid::is_scid(vta_did) {
            // Preloaded above, under its bare DID.
            return;
        }
        if !vta_did.starts_with("did:webvh:") {
            return;
        }
        let Some(did_log) = (match crate::webvh_store::get_did_log(webvh_ks, vta_did).await {
            Ok(log) => log,
            Err(e) => {
                warn!(did = %vta_did, error = %e, "failed to read local did.jsonl for resolver preload");
                return;
            }
        }) else {
            warn!(did = %vta_did, "no local did.jsonl found for resolver preload");
            return;
        };

        if !log_check::may_preload(webvh_ks, kept.as_ref(), vta_did, &did_log, true).await {
            return;
        }

        let doc_value = match crate::operations::protocol::document::current_document_from_log(
            &did_log,
        ) {
            Ok(doc) => doc,
            Err(e) => {
                warn!(did = %vta_did, error = %e, "failed to parse local did.jsonl for resolver preload");
                return;
            }
        };

        let doc = match serde_json::from_value(doc_value) {
            Ok(doc) => doc,
            Err(e) => {
                warn!(did = %vta_did, error = %e, "failed to decode DID document for resolver preload");
                return;
            }
        };

        did_resolver.add_did_document(vta_did, doc).await;
        info!(did = %vta_did, "preloaded VTA DID into resolver cache from local did.jsonl");
    }
}

/// Publish this VTA's own did:webs if setup left it unpublished
/// (`operations::did_webs::publish_own_identity`). Over the host's Trust Task
/// HTTPS endpoint, since no mediator session exists yet, signed by the key the
/// DID's own key event log establishes. A failure is logged and boot goes on:
/// the readiness gate then reports the DID unresolved, and the next boot
/// tries again.
#[cfg(feature = "webs")]
async fn publish_own_webs_identity(state: &AppState) {
    let Some(vta_did) = state.config.read().await.vta_did.clone() else {
        return;
    };
    if !vta_did.starts_with("did:webs:") {
        return;
    }
    let record = match crate::webs_store::get(&state.webs_ks, &vta_did).await {
        Ok(Some(record)) if !record.published => record,
        Ok(_) => return,
        Err(e) => {
            warn!(did = %vta_did, error = %e, "could not read this VTA's did:webs record");
            return;
        }
    };
    let Some(resolver) = state.did_resolver.as_ref() else {
        warn!(did = %vta_did, "no DID resolver; this VTA's did:webs cannot be published yet");
        return;
    };
    let server = match crate::webvh_store::get_server(&state.webvh_ks, &record.server_id).await {
        Ok(Some(server)) => server,
        Ok(None) => {
            error!(
                did = %vta_did,
                server_id = %record.server_id,
                "this VTA's did:webs names a hosting server that is not registered; register it \
                 (`pnm did-mgmt servers add`) and restart"
            );
            return;
        }
        Err(e) => {
            warn!(did = %vta_did, error = %e, "could not read this VTA's hosting server");
            return;
        }
    };
    let deps = crate::operations::did_webvh::WebvhDeps::from_app_state(state, resolver);
    let host = match crate::operations::did_webvh::host::host_client(&deps, &vta_did, &server).await
    {
        Ok(host) => host,
        Err(e) => {
            error!(did = %vta_did, error = %e, "cannot reach this VTA's did:webs host");
            return;
        }
    };
    match crate::operations::did_webs::publish_own_identity(&state.webs_ks, &vta_did, &host).await {
        Ok(true) => info!(did = %vta_did, "published this VTA's did:webs at its host"),
        Ok(false) => {}
        // After this boot committed a staged role-key rotation
        // (`commit_own_staged_role_rotation`), the identity is registered
        // already: what failed is the republish, not a self-registration.
        Err(e) if crate::operations::did_webs::own_rotation_republish() => error!(
            security_alert = true,
            did = %vta_did,
            server = %server.did,
            error = %e,
            "could not publish this VTA's committed did:webs key event stream again; the host \
             is unreachable or refused it, so it may still serve the stream before the rotation, \
             whose replaced keys this VTA no longer uses. Retried at the next boot"
        ),
        Err(e) => error!(
            did = %vta_did,
            server = %server.did,
            error = %e,
            "could not publish this VTA's did:webs; the host must allow self-registration on \
             its domain (`[[hosting.webs_self_register]]`). Retried at the next boot"
        ),
    }
}

/// Look up VTA signing and key-agreement derivation paths from stored key records.
///
/// `did:webvh` (and other methods with independently-derived X25519) stores
/// records at both `#key-0` and `#key-1`. `did:key` stores only `#key-0`
/// because its X25519 key is curve-converted from Ed25519 at runtime, not
/// independently derived — there is no separate path to record.
///
/// Returns `(signing_path, ka_path, seed_id)` where `ka_path` is `None` for
/// `did:key` and `seed_id` comes from the signing key record.
pub(crate) async fn find_vta_key_records(
    self_keys: &crate::self_keys::SelfKeys,
    keys_ks: &KeyspaceHandle,
) -> Result<(KeyRecord, Option<KeyRecord>), AppError> {
    // The resident key is the one this VTA authenticates with — its requests,
    // responses and DIDComm sender all carry `proofPurpose: authentication` —
    // which is a key-role identity's `operational` key and a webvh VTA's
    // `#key-0` (VTI-KEY-072). Attestation artefacts load their key per use.
    let signing: KeyRecord = keys_ks
        .get(crate::keys::store_key(&self_keys.authentication.record_id))
        .await?
        .ok_or_else(|| AppError::NotFound("VTA signing key not found".into()))?;
    require_active(&signing)?;

    let ka = if self_keys.authentication.vm_id.starts_with("did:key:") {
        None
    } else {
        let ka_key_id = self_keys
            .key_agreement
            .as_ref()
            .map(|k| k.record_id.clone())
            .ok_or_else(|| {
                AppError::NotFound(
                    "VTA key-agreement key not listed (a key-role identity: no `messaging` key)"
                        .into(),
                )
            })?;
        let ka: KeyRecord = keys_ks
            .get(crate::keys::store_key(&ka_key_id))
            .await?
            .ok_or_else(|| AppError::NotFound("VTA key-agreement key not found".into()))?;
        require_active(&ka)?;
        Some(ka)
    };

    debug!(
        signing_path = %signing.derivation_path,
        ka_path = ?ka.as_ref().map(|k| &k.derivation_path),
        "VTA key records resolved"
    );
    Ok((signing, ka))
}

/// Complete a rotation of this VTA's own hosted DID that waits for its entry
/// to be confirmed published (`own_rotation_pending`): ask the host, publish
/// again with the keys held if it lacks it, then swap the successors in. A
/// failure leaves the replaced keys held, and is retried before the next
/// connect attempt and by the background retry (#3284 re-review, M1; third
/// review, M2).
///
/// Returns what is known of the keys held when the rotation is still pending
/// (`None` when nothing is pending or it completed): a session may be opened
/// with them only when the host answered `did/info` — verified against the
/// document it serves — with the version before the rotation
/// ([`HeldKeys::Served`]; S3). A refusal has also ended every live session
/// they authenticated (S5). Failures log a warning; the background retry is
/// the one alert, once a rotation has been pending past its bound (#3284
/// fourth review, L14).
///
/// [`HeldKeys::Served`]: crate::operations::did_webvh::HeldKeys::Served
#[cfg(feature = "webvh")]
pub(crate) async fn complete_pending_own_rotation(
    state: &AppState,
) -> Option<crate::operations::did_webvh::HeldKeys> {
    use crate::operations::did_webvh::HeldKeys;
    let vta_did = state.config.read().await.vta_did.clone()?;
    if !crate::operations::did_webvh::own_rotation_pending(&vta_did) {
        return None;
    }
    let Some(resolver) = state.did_resolver.as_ref() else {
        warn!(
            "a rotation of this VTA's own DID is pending and there is no DID resolver to \
             complete it with; restart the VTA"
        );
        return Some(HeldKeys::Unknown);
    };
    let deps = crate::operations::did_webvh::WebvhDeps::from_app_state(state, resolver);
    match crate::operations::did_webvh::complete_own_rotation_checked(&deps, &vta_did, state, false)
        .await
    {
        Ok(promoted) => {
            if !promoted.is_empty() {
                warn!(?promoted, "completed a held rotation of this VTA's own DID");
            }
            None
        }
        Err(f) => {
            match f.held {
                HeldKeys::Served => warn!(
                    error = %f.error,
                    "a rotation of this VTA's own DID is still not published; its host serves \
                     the keys this VTA holds, which stay current until it is"
                ),
                HeldKeys::Refused | HeldKeys::Unknown => warn!(
                    error = %f.error,
                    held = ?f.held,
                    "a rotation of this VTA's own DID is not confirmed published, and its host \
                     may already have retired the keys this VTA holds: no session is opened \
                     with them until the rotation completes"
                ),
            }
            Some(f.held)
        }
    }
}

/// The background retry of a pending rotation of this VTA's own DID
/// (#3284 third review, M2): runs for the life of the process, idle unless
/// [`any_own_rotation_pending`](crate::operations::did_webvh::any_own_rotation_pending)
/// holds.
#[cfg(feature = "webvh")]
fn spawn_own_rotation_retry(state: AppState, mut stop: watch::Receiver<bool>) {
    tokio::spawn(async move {
        tokio::select! {
            _ = stop.changed() => {}
            _ = crate::operations::did_webvh::retry_pending_own_rotation(
                crate::operations::did_webvh::OwnRotationRetry::DAEMON,
                CancellationToken::new(),
                // While a switch to the ids a completion published is owed,
                // its own retry is the one owner; the rotation completes
                // (and its pending mark clears) once it has switched.
                || {
                    crate::operations::did_webvh::any_own_rotation_pending()
                        && !crate::operations::own_key_switch::any_switch_owed()
                },
                || async { complete_pending_own_rotation(&state).await },
            ) => {}
        }
    });
}

/// The background retry of a failed switch to this VTA's changed own key ids
/// (#3340 review, L1): idle unless
/// [`any_switch_owed`](crate::operations::own_key_switch::any_switch_owed).
fn spawn_own_key_switch_retry(state: AppState, mut stop: watch::Receiver<bool>) {
    tokio::spawn(async move {
        tokio::select! {
            _ = stop.changed() => {}
            _ = crate::operations::own_key_switch::retry_owed_switch(
                crate::operations::own_key_switch::SwitchRetry::DAEMON,
                CancellationToken::new(),
                || async { state.config.read().await.vta_did.clone() },
                |did| {
                    let state = state.clone();
                    async move { retry_own_key_switch(&state, &did).await }
                },
            ) => {}
        }
    });
}

/// One retry of an owed switch of `did`, this VTA's own.
///
/// A rotation of it whose entry its host serves, but whose records were not
/// promoted, is completed first: the switch loads keys by those records, so it
/// could not succeed before, and the rotation's own retry waits while a switch
/// is owed ([`spawn_own_rotation_retry`]). Nothing is asked of the host: one
/// whose entry is not confirmed is left to that retry and to the supervisor.
pub(crate) async fn retry_own_key_switch(
    state: &AppState,
    did: &str,
) -> Result<Option<crate::operations::own_identity::SwitchedOwnKeys>, String> {
    #[cfg(feature = "webvh")]
    if crate::operations::did_webvh::own_rotation_pending(did) {
        let store_did = crate::self_keys::key_record_did_for(did, Some(&state.webvh_ks)).await;
        if !crate::operations::did_webvh::own_head_unconfirmed(&state.webvh_ks, &store_did).await {
            complete_pending_own_rotation(state).await;
        }
    }
    crate::operations::own_key_switch::switch_to_own_document(
        did,
        &own_key_stores(state),
        state,
        "own-key-switch-retry",
    )
    .await
}

/// Where the running VTA's own keys are read from, for a switch to changed
/// own key ids (`own_key_switch`).
pub(crate) fn own_key_stores(
    state: &AppState,
) -> crate::operations::own_key_switch::OwnKeyStores<'_> {
    #[cfg(feature = "webvh")]
    let webvh_ks = Some(&state.webvh_ks);
    #[cfg(not(feature = "webvh"))]
    let webvh_ks = None;
    crate::operations::own_key_switch::OwnKeyStores {
        keys_ks: &state.keys_ks,
        contexts_ks: &state.contexts_ks,
        webvh_ks,
        webs_ks: Some(&state.webs_ks),
        engine: &state.key_engine,
        audit: &state.audit_sink,
    }
}

/// How often the mediator supervisor re-checks a connect held off by a
/// pending rotation of this VTA's own DID (#3284 fourth review, L15).
#[cfg(any(feature = "didcomm", feature = "tsp"))]
const OWN_ROTATION_GATE_RECHECK: std::time::Duration = std::time::Duration::from_secs(15);

/// Who a custody refusal of the VTA's own identity keys is audited against.
pub(crate) const VTA_IDENTITY_ACTOR: &str = "internal:vta-identity";

/// The secrets of this VTA's own ML-KEM-1024 key-agreement keys (`keys`, from
/// `self_keys::ml_kem_keys`), each derived through key custody's record door
/// under the ids its other own secrets take (`own_identity::self_secret_ids`).
/// A key that is missing, inactive, of another type or refused is left out
/// with a warning: the VTA then does not hold it, and does not advertise the
/// hybrid profile for it.
///
/// The one place an own ML-KEM-1024 secret is loaded: at boot, when a
/// `keys/add` applies, and when the completion of an own-DID entry promotes
/// one (`vta/webvh/dids/update/1.4`'s minted key, or a rotation's successor —
/// `rotate::try_complete_own_rotation`). `channel` names the caller in the
/// custody audit row.
pub(crate) async fn load_own_ml_kem_secrets(
    vta_did: &str,
    keys: &[crate::self_keys::SelfKey],
    contexts_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit_sink: &vta_audit::SharedAuditSink,
    channel: &str,
) -> Vec<affinidi_tdk::secrets_resolver::secrets::Secret> {
    let mut out = Vec::new();
    for key in keys {
        let record: Option<KeyRecord> = keys_ks
            .get(crate::keys::store_key(&key.record_id))
            .await
            .ok()
            .flatten();
        let Some(record) = record else {
            warn!(key_id = %key.record_id, "VTA ML-KEM-1024 key record not found; not loaded");
            continue;
        };
        if record.key_type != vta_sdk::keys::KeyType::MlKem1024 {
            warn!(key_id = %key.record_id, "VTA key-agreement record is not ML-KEM-1024; not loaded");
            continue;
        }
        if let Err(e) = require_active(&record) {
            warn!(key_id = %key.record_id, "{e}");
            continue;
        }
        let secret = match crate::operations::key_custody::derive_record_key(
            contexts_ks,
            keys_ks,
            engine,
            audit_sink,
            VTA_IDENTITY_ACTOR,
            &record,
            channel,
        )
        .await
        .and_then(|k| k.ml_kem_1024_secret())
        {
            Ok(secret) => secret,
            Err(e) => {
                error!(
                    security_alert = matches!(e, AppError::Forbidden(_)),
                    key_id = %key.record_id,
                    "VTA ML-KEM-1024 key refused or underivable: {e}; not loaded"
                );
                continue;
            }
        };
        match secret.get_public_keymultibase() {
            Ok(runtime_pub) if runtime_pub == record.public_key => {}
            _ => {
                error!(
                    key_id = %key.vm_id,
                    "ML-KEM-1024 KEY MISMATCH: the runtime-derived key does not match the one \
                     published; not loaded"
                );
                continue;
            }
        }
        for id in crate::operations::own_identity::self_secret_ids(vta_did, key.fragment()) {
            let mut s = secret.clone();
            s.id = id;
            out.push(s);
        }
        info!(key_id = %key.vm_id, "ML-KEM-1024 key-agreement key loaded");
    }
    out
}

/// The secrets of this VTA's own post-quantum TSP keys (`keys`, from
/// `self_keys::pq_tsp_keys`): ML-DSA-65 (`authentication`, signs TSP) and
/// `mlkem768x25519` (`keyAgreement`, opens hybrid TSP), each derived through
/// key custody's record door, checked against the public key its record
/// publishes, and held under the ids its other own secrets take
/// (`own_identity::self_secret_ids`). The private half is built the way a
/// released bundle entry is (`vta_sdk::did_key::secret_from_entry`), so the
/// TSP seed is read by its key type, never by a prefix (§10.4). A key that is
/// missing, inactive, of another type or refused is left out with a warning:
/// the messaging SDK then signs and opens TSP classically, as before.
///
/// Loaded wherever the ML-KEM-1024 keys are: at boot, into the messaging
/// session, at a switch to the stored document, and when a posture change of
/// the own identity applies. `channel` names the caller in the custody audit
/// row.
pub(crate) async fn load_own_pq_tsp_secrets(
    vta_did: &str,
    keys: &[crate::self_keys::SelfKey],
    contexts_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit_sink: &vta_audit::SharedAuditSink,
    channel: &str,
) -> Vec<affinidi_tdk::secrets_resolver::secrets::Secret> {
    load_pq_tsp(
        vta_did,
        keys,
        contexts_ks,
        keys_ks,
        engine,
        audit_sink,
        channel,
        false,
    )
    .await
    .unwrap_or_default()
}

/// [`load_own_pq_tsp_secrets`] for a switch, or a load that holds a key its
/// replies need: a key the document lists that cannot be loaded — its record
/// unreadable or missing, of another type or inactive, underivable, or not
/// the key it publishes — is an error, never left out, so the caller does not
/// go on as if the document did not list it. Only material this VTA refuses
/// on purpose (retired, withdrawn, or refused while a rotation is pending:
/// `own_identity::own_material_refused`) is left out, as every door leaves it.
pub(crate) async fn load_own_pq_tsp_secrets_strict(
    vta_did: &str,
    keys: &[crate::self_keys::SelfKey],
    contexts_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit_sink: &vta_audit::SharedAuditSink,
    channel: &str,
) -> Result<Vec<affinidi_tdk::secrets_resolver::secrets::Secret>, String> {
    load_pq_tsp(
        vta_did,
        keys,
        contexts_ks,
        keys_ks,
        engine,
        audit_sink,
        channel,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn load_pq_tsp(
    vta_did: &str,
    keys: &[crate::self_keys::SelfKey],
    contexts_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit_sink: &vta_audit::SharedAuditSink,
    channel: &str,
    strict: bool,
) -> Result<Vec<affinidi_tdk::secrets_resolver::secrets::Secret>, String> {
    use vta_sdk::keys::KeyType;
    // Strict: the failure is the caller's error. Otherwise logged, and the
    // key left out.
    macro_rules! fail {
        ($key:expr, $($msg:tt)+) => {{
            let why = format!($($msg)+);
            if strict {
                return Err(format!("post-quantum TSP key `{}`: {why}", $key));
            }
            warn!(key_id = %$key, "VTA post-quantum TSP key {why}; not loaded");
            continue;
        }};
    }
    let mut out = Vec::new();
    for key in keys {
        let record: Option<KeyRecord> =
            match keys_ks.get(crate::keys::store_key(&key.record_id)).await {
                Ok(record) => record,
                Err(e) => fail!(key.record_id, "record could not be read: {e}"),
            };
        let Some(record) = record else {
            fail!(key.record_id, "record not found");
        };
        if !matches!(record.key_type, KeyType::MlDsa65 | KeyType::MlKem768X25519) {
            fail!(key.record_id, "record is of another key type");
        }
        if let Err(e) = require_active(&record) {
            fail!(key.record_id, "{e}");
        }
        if strict && crate::operations::own_identity::own_material_refused(&record.public_key) {
            warn!(
                key_id = %key.record_id,
                "VTA post-quantum TSP key is material this VTA refuses (retired, withdrawn, or \
                 a rotation is pending); not loaded"
            );
            continue;
        }
        let built = crate::operations::key_custody::derive_record_key(
            contexts_ks,
            keys_ks,
            engine,
            audit_sink,
            VTA_IDENTITY_ACTOR,
            &record,
            channel,
        )
        .await
        .and_then(|k| k.multibase_pair())
        .and_then(|(_, private)| {
            let entry = vta_sdk::did_secrets::SecretEntry {
                key_id: key.vm_id.clone(),
                key_type: record.key_type.clone(),
                private_key_multibase: private.to_string(),
            };
            vta_sdk::did_key::secret_from_entry(&entry)
                .map_err(|e| AppError::Internal(format!("the secret cannot be built: {e}")))
        });
        let secret = match built {
            Ok(secret) => secret,
            Err(e) => {
                error!(
                    security_alert = matches!(e, AppError::Forbidden(_)),
                    key_id = %key.record_id,
                    "VTA post-quantum TSP key refused or underivable: {e}"
                );
                fail!(key.record_id, "refused or underivable: {e}");
            }
        };
        match secret.get_public_keymultibase() {
            Ok(runtime_pub) if runtime_pub == record.public_key => {}
            _ => {
                error!(
                    key_id = %key.vm_id,
                    "POST-QUANTUM TSP KEY MISMATCH: the runtime-derived key does not match the \
                     one published"
                );
                fail!(key.vm_id, "does not match the key it publishes");
            }
        }
        for id in crate::operations::own_identity::self_secret_ids(vta_did, key.fragment()) {
            let mut s = secret.clone();
            s.id = id;
            out.push(s);
        }
        info!(key_id = %key.vm_id, key_type = %record.key_type, "post-quantum TSP key loaded");
    }
    Ok(out)
}

/// The VTA loads only active records as its own identity: a revoked record
/// (retired by a rotation, or revoked outright) or a rotation's inert staging
/// record must never become the key it signs or decrypts with.
fn require_active(record: &KeyRecord) -> Result<(), AppError> {
    if record.status != vta_sdk::keys::KeyStatus::Active {
        return Err(AppError::Forbidden(format!(
            "VTA key `{}` is not active; refusing to load it",
            record.key_id
        )));
    }
    Ok(())
}

/// Decode a base64url-no-pad JWT signing key and construct `JwtKeys`.
/// Mediator-connect supervisor: readiness gate, connect, and reconnect.
///
/// Owns the whole mediator lifecycle that used to run inline once during
/// startup:
///
/// 1. **Self-readiness gate** — wait until the VTA's own DID resolves over the
///    network, so the mediator (which authenticates us by resolving that DID)
///    can actually fetch our sender key instead of 403-ing the handshake.
/// 2. **Connect**, with capped exponential backoff + full jitter. The classic
///    initial failure is the mediator's *own* resolver still negative-caching
///    the VTA host: it clears on its own timer, so retrying self-heals with no
///    operator restart where the previous one-shot connect needed one.
/// 3. **Supervise the session** — the inbound loop is awaited here rather than
///    detached, so when it ends the supervisor tears the session down and
///    reconnects instead of leaving the VTA silently deaf for the rest of the
///    process.
///
/// All of it runs in a spawned task: nothing here may block `server::run`, which
/// has to reach its shutdown/restart select for a signal to be honoured.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
struct MessagingConnect {
    app_state: AppState,
    vta_did: String,
    messaging_config: crate::config::MessagingConfig,
    readiness: crate::config::MediatorReadinessConfig,
    resolver_url: Option<String>,
    outbox_ks: KeyspaceHandle,
    relationships_ks: KeyspaceHandle,
    relationship_drop_counter: std::sync::Arc<std::sync::atomic::AtomicU64>,
    flush_queues: bool,
    shutdown: CancellationToken,
    /// Brings the whole process down when the readiness gate's `fail` policy
    /// trips. The gate runs off the startup path (so a SIGTERM mid-gate is
    /// honoured), which means it can no longer surface a fatal by returning
    /// `Err` from `run` — it signals here instead.
    fatal_shutdown: watch::Sender<bool>,
    /// Set alongside `fatal_shutdown` so `run` can turn the same condition into
    /// a non-zero exit status once the threads are joined.
    fatal_flag: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(any(feature = "didcomm", feature = "tsp"))]
impl MessagingConnect {
    /// Gate, then run the connect/supervise/reconnect loop until shutdown, the
    /// configured horizon, or a `reconnect = false` single-shot failure.
    async fn run(self) {
        // One probe for the life of the supervisor, shared by the gate and every
        // reconnect: a pass it has just observed answers the next check instead
        // of fetching our own `did.jsonl` again (see `SELF_RESOLUTION_FRESH_FOR`).
        // It never consults the long-lived resolver, so the preloaded self-DID
        // entry cannot stand in for a network resolution.
        let mut probe = crate::messaging::readiness::SelfResolutionProbe::new(
            &self.vta_did,
            self.resolver_url.as_deref(),
        );
        match crate::messaging::readiness::run_gate_with_probe(
            &self.readiness,
            &mut probe,
            &self.shutdown,
        )
        .await
        {
            Ok(crate::messaging::readiness::GateDecision::Proceed) => {}
            Ok(crate::messaging::readiness::GateDecision::Skip) => {
                info!(
                    "DIDComm messaging not started this boot \
                     (mediator self-readiness gate: skip)"
                );
                return;
            }
            Err(e) => {
                error!("mediator self-readiness gate failed, shutting down: {e}");
                self.fatal_flag
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                let _ = self.fatal_shutdown.send(true);
                return;
            }
        }

        // The startup recovery runs once, inside `supervise`, before its
        // first connect attempt — after the own-rotation gate, never before
        // it (#3298 review, M1).
        self.supervise(&mut probe).await;
    }

    /// The connect → supervise-session → reconnect loop.
    async fn supervise(&self, probe: &mut crate::messaging::readiness::SelfResolutionProbe) {
        // The give-up / how-long-to-wait arithmetic lives in `ReconnectPolicy`
        // so it is unit-testable without a mediator; this loop owns the effects.
        let policy = crate::messaging::readiness::ReconnectPolicy::from_config(&self.readiness);
        // `failing_for` is measured from the start of the current run of
        // failures, not from process start — a VTA that ran healthily for a week
        // and then dropped gets the full horizon to reconnect, rather than
        // blowing a 1-hour budget it exhausted six days ago.
        let mut window_started = tokio::time::Instant::now();
        let mut attempt: u32 = 0;
        // What the inbox watch may do about a receive leg that stops
        // delivering: reconnect the socket, or end the session so this loop
        // rebuilds it. Held here, across sessions, so a rebuilt session keeps
        // the same backoff instead of being allowed to reconnect at once.
        let reconnects = std::sync::Arc::new(vti_common::inbox::ReconnectGovernor::new(
            vti_common::inbox::Escalation::EndSession,
        ));
        // One-shot, *before* the first connect attempt and never repeated. Both
        // parts delete queued messages at the mediator, so re-running them on
        // every retry would keep destroying traffic that arrived between
        // attempts. Claimed by the first attempt whether or not it ran
        // (`claim_startup_recovery`).
        let mut startup_recovered = false;

        loop {
            if self.shutdown.is_cancelled() {
                return;
            }

            // Never touch the mediator unless the VTA can resolve its own DID
            // over the network (the same path the mediator takes). A cold VTA
            // that can't resolve itself would only storm the mediator with
            // unresolvable-sender auth attempts. A success observed within
            // `SELF_RESOLUTION_FRESH_FOR` answers without a fetch; a failure is
            // never remembered, so an unresolvable VTA re-probes on every
            // attempt, paced by the backoff below.
            // A rotation of this VTA's own DID held for its publish is
            // completed before connecting (#3284 re-review, M1): the session
            // must open with the keys the served document lists.
            // And when it cannot be completed, a session is opened with the
            // keys held only if the host is known to serve them (third
            // review, S3); otherwise this attempt counts as failed and the
            // completion is retried after the backoff.
            #[cfg(feature = "webvh")]
            let may_connect = matches!(
                complete_pending_own_rotation(&self.app_state).await,
                None | Some(crate::operations::did_webvh::HeldKeys::Served)
            );
            #[cfg(not(feature = "webvh"))]
            let may_connect = true;

            if !may_connect {
                // Held off by the rotation, not failing to reach the
                // mediator: the wait is not counted toward the reconnect
                // horizon, or a rotation pending longer than it would stop
                // the supervisor for good (#3284 fourth review, L15).
                warn!(
                    "not connecting to the mediator while a rotation of this VTA's own DID is pending"
                );
                let held_since = tokio::time::Instant::now();
                tokio::select! {
                    _ = self.shutdown.cancelled() => return,
                    _ = tokio::time::sleep(OWN_ROTATION_GATE_RECHECK) => {}
                }
                window_started += held_since.elapsed();
                continue;
            } else if probe.is_resolvable().await {
                // Past the own-rotation gate: the keys held are current, so
                // the recovery's mediator authentication uses no retired key
                // (#3298 review, M1). It ran before the gate, at boot, when a
                // refusal presumed there was already in force.
                if claim_startup_recovery(&mut startup_recovered, || {
                    startup_recovery_may_run(&self.vta_did)
                }) {
                    self.run_startup_recovery().await;
                }
                match self.connect_once().await {
                    Ok((messaging, end, copied_ids)) => {
                        info!("DIDComm messaging started");
                        let session_started = tokio::time::Instant::now();

                        // `[messaging] setup_acl`: open the VTA's own mediator
                        // account on this session's profile, over the transport
                        // the mediator's document says reaches it, and again each
                        // time the SDK reconnects the socket within the session
                        // (`vti_common::mediator_account`). Ends with the session.
                        let account = self.open_own_account(&messaging).await;

                        // Replies an earlier session could not send — it was
                        // ended by a replacement of this VTA's own keys, which
                        // the request they answer made (VTI-KEY-125) — go now,
                        // sealed and signed with the keys this session holds.
                        // Spawned: a slow peer does not hold up the inbound
                        // loop, and the session's end signal stops it.
                        let held_delivery = tokio::spawn({
                            let messaging = messaging.clone();
                            let app_state = self.app_state.clone();
                            let vta_did = self.vta_did.clone();
                            let end = end.clone();
                            async move {
                                crate::messaging::service::deliver_held_replies(
                                    &messaging, &app_state, &vta_did, &end,
                                )
                                .await;
                            }
                        });

                        // Await the inbound loop rather than detaching it: its
                        // return is the only signal that this session is over.
                        crate::messaging::service::run_inbound_loop_until(
                            messaging.clone(),
                            self.app_state.clone(),
                            self.vta_did.clone(),
                            self.shutdown.clone(),
                            reconnects.clone(),
                            end.clone(),
                        )
                        .await;
                        if let Some(account) = account {
                            account.abort();
                        }
                        // Not aborted: a delivery in flight finishes or holds
                        // its replies again once it sees the session ended.
                        drop(held_delivery);

                        // Read before the teardown, which cancels the end
                        // signal whatever ended the session (#3284 re-review,
                        // S2b): whether a rotation of this VTA's own keys
                        // ended it.
                        let ended_for_rotation = end.is_cancelled();

                        // Session over. Unpublish before tearing down so no
                        // caller packs onto a socket we're about to stop, then
                        // stop it — the mediator allows one socket per DID, so a
                        // reconnect while the old socket still auto-reconnects
                        // would have the two duel over the slot. The teardown
                        // also stops its authentication and empties its copy
                        // of this VTA's keys, so no holder of it acts as this
                        // VTA again (S2b, L7).
                        // The ids the session copied at its connect, and the
                        // ids held now: after a switch to changed ids the two
                        // differ, and the session's copy holds the old ones.
                        let mut own_key_ids: Vec<String> = copied_ids;
                        own_key_ids.extend(self.app_state.own_keys.snapshot().held.iter().cloned());
                        own_key_ids.sort();
                        own_key_ids.dedup();
                        let own_key_ids: Vec<&str> =
                            own_key_ids.iter().map(String::as_str).collect();
                        // Its outbox loops first, so none spends a queued
                        // send's attempts on the dead session or races the
                        // next one's (third review, S4); the entries stay
                        // queued for the next session.
                        messaging.background.stop();
                        self.app_state
                            .didcomm_bridge
                            .tear_down_session(&messaging.atm, &own_key_ids)
                            .await;
                        messaging.atm.graceful_shutdown().await;

                        if self.shutdown.is_cancelled() {
                            return;
                        }

                        let lasted = session_started.elapsed();
                        if ended_for_rotation {
                            warn!(
                                session_secs = lasted.as_secs(),
                                "mediator session ended for a replacement of this VTA's own \
                                 keys; reconnecting with the keys held now"
                            );
                        } else {
                            warn!(
                                session_secs = lasted.as_secs(),
                                "mediator session ended unexpectedly; reconnecting"
                            );
                        }
                        if policy.session_was_healthy(lasted) {
                            attempt = 0;
                            window_started = tokio::time::Instant::now();
                        }
                    }
                    // An own key not loaded is not a mediator outage: the VTA
                    // stays off its mediator until a restart loads it, and
                    // says so with every attempt (at the backoff cap, a
                    // periodic alert), not once (#3284 review, L5).
                    Err(e) if crate::operations::own_identity::is_own_key_missing(&e) => error!(
                        security_alert = true,
                        "not connecting to the mediator: {e}. Restart the VTA to load its own keys"
                    ),
                    Err(e) => warn!("failed to start DIDComm messaging: {e}"),
                }
            } else {
                warn!(
                    vta_did = %self.vta_did,
                    "VTA not yet self-resolvable over the network; deferring mediator connect"
                );
            }

            // `None` = stop: either reconnect is disabled (legacy single-shot:
            // give up until the next restart) or the horizon is exhausted.
            let Some(sleep_for) = policy.next_backoff(attempt, window_started.elapsed()) else {
                if self.readiness.reconnect {
                    warn!(
                        waited_secs = window_started.elapsed().as_secs(),
                        "mediator reconnect gave up after the configured horizon; \
                         a later restart will retry"
                    );
                }
                return;
            };
            debug!(
                attempt = attempt + 1,
                ceiling_secs = policy.ceiling_for(attempt).as_secs_f64(),
                sleep_secs = sleep_for.as_secs_f64(),
                "mediator connection not established; backing off before retry \
                 (exponential backoff + full jitter)"
            );
            tokio::select! {
                _ = self.shutdown.cancelled() => {
                    info!("shutdown during mediator reconnect backoff; stopping supervisor");
                    return;
                }
                _ = tokio::time::sleep(sleep_for) => {}
            }
            attempt = attempt.saturating_add(1);
        }
    }

    /// Best-effort, destructive queue recovery that runs **once** per process,
    /// before the first connect attempt.
    ///
    /// Clearing this DID's mediator inbox stops a poison / undeliverable backlog
    /// stalling the pickup handshake and wedging the (shared DIDComm+TSP)
    /// socket. `--flush-queues` additionally clears the OUTBOUND (sender) queue:
    /// a message loop can fill it, after which the mediator rejects every new
    /// send until it drains, and the inbox drain cannot touch it.
    async fn run_startup_recovery(&self) {
        let messaging_config = &self.messaging_config;
        let vta_did = self.vta_did.as_str();

        if messaging_config.drain_inbox_on_start || self.flush_queues {
            match self.app_state.atm.as_ref() {
                Some(atm) => {
                    let cleared =
                        drain_mediator_inbox(atm, &messaging_config.mediator_did, vta_did).await;
                    info!(
                        count = cleared,
                        mediator = %messaging_config.mediator_did,
                        "cleared queued mediator inbox before going live"
                    );
                }
                None => warn!("inbox drain requested but no ATM is available; skipping"),
            }
        }

        if self.flush_queues {
            match self.app_state.atm.as_ref() {
                Some(atm) => {
                    let cleared =
                        flush_mediator_outbox(atm, &messaging_config.mediator_did, vta_did).await;
                    info!(
                        count = cleared,
                        mediator = %messaging_config.mediator_did,
                        "flush_queues: cleared outbound sender queue before going live"
                    );
                }
                None => {
                    warn!("--flush-queues set but no ATM is available; skipping outbox flush")
                }
            }
        }
    }

    /// Start keeping the VTA's own mediator account open for this session, if
    /// `[messaging] setup_acl` asks for it.
    async fn open_own_account(
        &self,
        messaging: &crate::messaging::service::VtaMessaging,
    ) -> Option<tokio::task::JoinHandle<()>> {
        use vti_common::mediator_account;
        if !self.messaging_config.setup_acl {
            return None;
        }
        let mediator_did = self.messaging_config.mediator_did.clone();
        let arm =
            mediator_account::resolve_arm(self.app_state.did_resolver.as_ref(), &mediator_did)
                .await;
        Some(tokio::spawn(mediator_account::keep_open(
            messaging.atm.clone(),
            messaging.profile.clone(),
            self.vta_did.clone(),
            mediator_did,
            arm,
            messaging
                .service
                .primary_transport()
                .map(|t| t.connection_state()),
            "vta",
        )))
    }

    /// One connect attempt: build the messaging service and, on success, wire
    /// the bridge/registry/ACL and hand the live session back to the caller,
    /// which owns its inbound loop. Returns `Err` (to be retried) if the connect
    /// fails; `build_messaging` tears its own socket down on every error path.
    async fn connect_once(
        &self,
    ) -> Result<
        (
            Arc<crate::messaging::service::VtaMessaging>,
            tokio_util::sync::CancellationToken,
            // The own key ids the session copied, for its teardown.
            Vec<String>,
        ),
        String,
    > {
        let app_state = &self.app_state;
        let messaging_config = &self.messaging_config;
        let vta_did = self.vta_did.as_str();

        let sr = app_state
            .secrets_resolver
            .as_ref()
            .ok_or_else(|| "no secrets resolver available".to_string())?;

        // Held from the copy of this VTA's own secrets until the session is
        // installed (`set_messaging`), as a rotation of its own keys holds it
        // while it removes them from every holder: the new session never
        // authenticates, encrypts or signs with a key retired meanwhile
        // (VTI-KEY-122, VTI-KEY-125; #3253 review).
        let own_secrets = crate::operations::own_identity::OWN_SECRETS_LOCK
            .lock()
            .await;

        // Collect secrets under the live ids, one snapshot taken under the
        // lock a switch to changed ids holds (`own_identity::switch_own_keys`):
        // the session is built with the ids before a switch or after it, and a
        // switch that follows ends it. One named but no longer held was
        // retired by a rotation of this VTA's own keys with no successor
        // loaded: no session until the restart loads it (key-roles step 10d).
        let own_ids = app_state.own_keys.snapshot();
        let mut secrets = crate::operations::own_identity::session_secrets(
            &**sr,
            own_ids.signing.as_deref(),
            own_ids.key_agreement.as_deref(),
        )
        .await?;
        // The ML-KEM-1024 key-agreement keys that open a hybrid post-quantum
        // envelope, where held: optional, so a VTA without one connects as
        // before (post-quantum design note §6.4).
        let mut ml_kem_ids: Vec<String> =
            crate::self_keys::ml_kem_keys_from_state(app_state, vta_did)
                .await
                .iter()
                .flat_map(|k| {
                    crate::operations::own_identity::self_secret_ids(vta_did, k.fragment())
                })
                .collect();
        // The post-quantum TSP keys, where held: the session's own TSP reads
        // them from its resolver (ML-DSA-65 signs, `mlkem768x25519` opens).
        ml_kem_ids.extend(
            crate::self_keys::pq_tsp_keys_from_state(app_state, vta_did)
                .await
                .iter()
                .flat_map(|k| {
                    crate::operations::own_identity::self_secret_ids(vta_did, k.fragment())
                }),
        );
        secrets.extend(
            crate::operations::own_identity::held_session_secrets(&**sr, &ml_kem_ids).await?,
        );

        let messaging = Arc::new(
            crate::messaging::service::build_messaging(
                secrets,
                vta_did,
                &messaging_config.mediator_did,
                self.outbox_ks.clone(),
                app_state.trust_task_pushes_ks.clone(),
                self.relationships_ks.clone(),
                self.relationship_drop_counter.clone(),
                app_state.did_resolver.as_ref(),
                self.resolver_url.as_deref(),
                crate::messaging::receipt_policy::VtaReceiptPolicy::shared(app_state),
                crate::messaging::service::known_senders(app_state),
            )
            .await?,
        );

        // Publish the outbound wiring so every REST/DIDComm component can send to
        // a peer over this one connection (`DIDCommBridge` → `MessagingService`).
        // Replaces any previous session's wiring on a reconnect.
        app_state.didcomm_bridge.set_messaging(
            messaging.service.clone(),
            (*messaging.atm).clone(),
            messaging.profile.clone(),
            vta_did.to_string(),
        );
        // Its end signal, started under the lock with the install: a rotation
        // of this VTA's own keys, under the same lock, ends exactly this
        // session (`DIDCommBridge::end_session`; key-roles step 10d).
        let end = app_state.didcomm_bridge.begin_session();

        // A belt to `OWN_SECRETS_LOCK`: read the shared resolver again now
        // that this session is the installed one; an own id it no longer
        // holds is a retired key, and leaves this copy too (VTI-KEY-122,
        // VTI-KEY-125). A rotation after the lock is released reaches this
        // session through the bridge (`OwnSecretHolders`).
        {
            use affinidi_tdk::secrets_resolver::SecretsResolver as _;
            let session = messaging.atm.get_tdk().secrets_resolver();
            for id in [own_ids.signing.as_deref(), own_ids.key_agreement.as_deref()]
                .into_iter()
                .flatten()
                .chain(ml_kem_ids.iter().map(String::as_str))
            {
                if sr.get_secret(id).await.is_none() && session.get_secret(id).await.is_some() {
                    session.remove_secret(id).await;
                    error!(
                        security_alert = true,
                        key_id = id,
                        "a key retired while the messaging session connected was taken out of it"
                    );
                }
            }
        }
        drop(own_secrets);

        // Register the config-loaded mediator in the listener registry so the
        // delegated step-up push (buffered through the registry) can reach
        // approvers on this mediator.
        #[cfg(all(feature = "webvh", feature = "didcomm"))]
        app_state
            .mediator_registry
            .record_activate(crate::messaging::registry::MediatorBinding {
                mediator_did: messaging_config.mediator_did.clone(),
                endpoint: messaging_config.mediator_url.clone(),
            })
            .await;

        let mut copied: Vec<String> = [own_ids.signing.clone(), own_ids.key_agreement.clone()]
            .into_iter()
            .flatten()
            .collect();
        copied.extend(ml_kem_ids);
        Ok((messaging, end, copied))
    }
}

/// Whether the one-shot startup queue recovery may run now: never while this
/// VTA's own keys are refused (#3298 review, M1). It authenticates to the
/// mediator as the VTA, and a retired key authenticates nothing — a mediator
/// still caching the old document would accept it. Refused at the first
/// connect attempt, it is skipped for the life of the process
/// ([`claim_startup_recovery`]).
#[cfg(any(feature = "didcomm", feature = "tsp"))]
pub(crate) fn startup_recovery_may_run(vta_did: &str) -> bool {
    !crate::operations::own_identity::own_keys_refused(vta_did)
}

/// Whether this connect attempt runs the one-shot startup queue recovery.
///
/// The first attempt past the own-rotation gate and the self-resolution probe
/// claims it, whether or not `may_run` lets it run then (#3298 review, low 1):
/// the recovery deletes queued messages at the mediator, so it belongs before
/// the *first* connect or nowhere. Held back to a later attempt, it would run
/// before a reconnect and delete traffic queued for a VTA that had been live.
/// A recovery `may_run` refuses at the first attempt is skipped, with a
/// warning, never deferred.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
fn claim_startup_recovery(claimed: &mut bool, may_run: impl FnOnce() -> bool) -> bool {
    if std::mem::replace(claimed, true) {
        return false;
    }
    let run = may_run();
    if !run {
        warn!(
            "startup queue recovery skipped: this VTA's own keys are refused at the first \
             connect attempt, and it never runs after one"
        );
    }
    run
}

/// Best-effort REST drain of this DID's mediator inbox, run at startup when
/// `messaging.drain_inbox_on_start` is set.
///
/// The mediator allows one live-delivery websocket per DID, so an
/// undeliverable/poison message queued for this DID can stall the pickup
/// handshake and wedge the (shared DIDComm + TSP) listener indefinitely. REST
/// auth + message-pickup keep working even when the websocket stalls, so this
/// fetches the queued messages over REST and deletes them, clearing the wedge
/// before the live listener starts. Each cleared message is logged; a batch that
/// can't be fetched is logged loudly and stops the drain (so it can't spin).
/// A message that may still become readable, such as one sealed to a key not
/// loaded yet, is left at the mediator and not returned by the SDK: it waits for
/// an hour at most, so an ended drain does not mean an empty inbox.
/// Returns how many were cleared. Never panics — a failure just skips the drain.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
async fn drain_mediator_inbox(atm: &ATM, mediator_did: &str, vta_did: &str) -> usize {
    // A mediator-connected profile for REST pickup — added without live delivery
    // (`false`), so this never opens the websocket that's the thing wedging.
    let profile = match affinidi_tdk::messaging::profiles::ATMProfile::new(
        atm,
        Some("VTA-drain".to_string()),
        vta_did.to_string(),
        Some(mediator_did.to_string()),
    )
    .await
    {
        Ok(p) => match atm.profile_add(&p, false).await {
            Ok(arc) => arc,
            Err(e) => {
                warn!(error = %e, "drain: could not register mediator profile; skipping drain");
                return 0;
            }
        },
        Err(e) => {
            warn!(error = %e, "drain: could not build mediator profile; skipping drain");
            return 0;
        }
    };

    let mut cleared = 0usize;
    // Bounded so a mediator that keeps re-queuing can never spin forever.
    for _round in 0..200 {
        let batch = match atm
            .message_pickup()
            .send_delivery_request(&profile, Some(20), true)
            .await
        {
            Ok(b) => b,
            Err(e) => {
                warn!(error = %e, cleared, "drain: delivery-request failed; stopping — a queued message may be un-fetchable, inspect the mediator");
                break;
            }
        };
        if batch.is_empty() {
            break;
        }
        let ids: Vec<String> = batch.iter().map(|(msg, _meta)| msg.id.clone()).collect();
        for (msg, _meta) in &batch {
            warn!(id = %msg.id, msg_type = %msg.typ, "drain: clearing queued mediator message");
        }
        match atm
            .message_pickup()
            .send_messages_received(&profile, &ids, true)
            .await
        {
            Ok(_) => cleared += ids.len(),
            Err(e) => {
                warn!(error = %e, cleared, "drain: delete failed; stopping to avoid a loop");
                break;
            }
        }
    }
    cleared
}

/// Clear this DID's OUTBOUND (sender) queue at the mediator — messages it sent
/// that are still queued for delivery to recipients.
///
/// A message loop (e.g. a wedged consent/update retry) can pile these up until
/// the mediator's per-sender cap (`limits.queue.sender`) trips and rejects every
/// new send, wedging the VTA's outbound path. [`drain_mediator_inbox`] can't
/// touch these — they live in the sender's outbox, not this DID's inbox — so
/// this lists the outbox and deletes each message. The VTA is authorised to
/// delete them because the mediator's owner check admits the message's `FROM`
/// (sender), not only its `TO` (recipient). Best-effort; returns how many were
/// cleared and never panics.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
async fn flush_mediator_outbox(atm: &ATM, mediator_did: &str, vta_did: &str) -> usize {
    use affinidi_tdk::messaging::messages::{DeleteMessageRequest, Folder};

    let profile = match affinidi_tdk::messaging::profiles::ATMProfile::new(
        atm,
        Some("VTA-flush-outbox".to_string()),
        vta_did.to_string(),
        Some(mediator_did.to_string()),
    )
    .await
    {
        Ok(p) => match atm.profile_add(&p, false).await {
            Ok(arc) => arc,
            Err(e) => {
                warn!(error = %e, "flush outbox: could not register mediator profile; skipping");
                return 0;
            }
        },
        Err(e) => {
            warn!(error = %e, "flush outbox: could not build mediator profile; skipping");
            return 0;
        }
    };

    let list = match atm.list_messages(&profile, Folder::Outbox).await {
        Ok(l) => l,
        Err(e) => {
            warn!(error = %e, "flush outbox: could not list outbound queue; skipping");
            return 0;
        }
    };
    let ids: Vec<String> = list.iter().map(|m| m.msg_id.clone()).collect();
    if ids.is_empty() {
        return 0;
    }

    // The mediator caps a single delete request at 100 ids, so batch.
    let mut cleared = 0usize;
    for chunk in ids.chunks(100) {
        match atm
            .delete_messages_direct(
                &profile,
                &DeleteMessageRequest {
                    message_ids: chunk.to_vec(),
                },
            )
            .await
        {
            Ok(r) => cleared += r.success.len(),
            Err(e) => {
                warn!(error = %e, cleared, "flush outbox: delete batch failed; stopping");
                break;
            }
        }
    }
    cleared
}

// The framework's `ListenerEvent`-based `spawn_event_logger` is gone with the
// `DIDCommService`. Messaging connectivity is now read live (non-latched, R6.2)
// off `MessagingService::status()` via `DIDCommBridge::messaging_status_str`.

use vti_common::runtime::shutdown_signal;

/// `VTA_REST_VSOCK_PORT` fails closed: it never falls back to TCP.
#[cfg(all(test, feature = "rest"))]
mod rest_ingress_tests {
    use super::*;

    #[test]
    fn unset_serves_tcp() {
        assert_eq!(rest_ingress_mode(None), Ok(RestIngressMode::Tcp));
    }

    #[cfg(feature = "vsock-store")]
    #[test]
    fn a_port_serves_vsock() {
        assert_eq!(
            rest_ingress_mode(Some("5100")),
            Ok(RestIngressMode::Vsock(5100))
        );
    }

    #[cfg(feature = "vsock-store")]
    #[test]
    fn a_malformed_port_refuses_the_boot_naming_it() {
        for bad in [
            "",
            " 5100",
            "5100 ",
            "51OO",
            "-1",
            "0",
            "4294967295",
            "4294967296",
        ] {
            let err = rest_ingress_mode(Some(bad)).expect_err(bad);
            assert!(
                err.contains(&format!("{bad:?}")),
                "error names the value: {err}"
            );
        }
    }

    #[cfg(feature = "vsock-store")]
    fn nets(list: &[&str]) -> Vec<ipnetwork::IpNetwork> {
        list.iter().map(|n| n.parse().unwrap()).collect()
    }

    fn trusts(trust: &XffTrust, ip: &str) -> bool {
        let ip: std::net::IpAddr = ip.parse().unwrap();
        trust.cidrs.iter().any(|c| c.contains(ip))
    }

    #[cfg(feature = "vsock-store")]
    #[test]
    fn a_legacy_loopback_list_trusts_the_parent_on_vsock() {
        // An upgraded socat-era config must not collapse rate limiting.
        let trust = effective_trust_xff_cidrs(&nets(&["127.0.0.1/32"]), true);
        assert!(trusts(&trust, "0.0.0.3"));
        let note = trust.note.as_deref().expect("says so once");
        assert!(note.contains("\"0.0.0.3/32\""), "{note}");
        assert_eq!(trust.warning, None);

        // End to end: the parent's X-Forwarded-For names the client.
        let mut req = axum::http::Request::builder()
            .header("x-forwarded-for", "203.0.113.9")
            .body(())
            .unwrap();
        req.extensions_mut().insert(axum::extract::ConnectInfo(
            vti_common::rate_limit::VSOCK_PARENT_PEER,
        ));
        let extractor = vti_common::rate_limit::TrustedProxyKeyExtractor::new(trust.cidrs).unwrap();
        assert_eq!(
            extractor.client_of(&req).unwrap().ip,
            "203.0.113.9".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[cfg(feature = "vsock-store")]
    #[test]
    fn an_explicit_parent_is_trusted_without_comment() {
        for list in [&["0.0.0.3/32"][..], &["127.0.0.1/32", "0.0.0.3/32"][..]] {
            let trust = effective_trust_xff_cidrs(&nets(list), true);
            assert!(trusts(&trust, "0.0.0.3"));
            assert_eq!((trust.note, trust.warning), (None, None));
        }
    }

    #[cfg(feature = "vsock-store")]
    #[test]
    fn an_empty_list_trusts_nothing_and_is_not_warned() {
        // How a byte-bridging parent (parent-proxy.sh) must be configured.
        let trust = effective_trust_xff_cidrs(&[], true);
        assert!(trust.cidrs.is_empty());
        assert_eq!((trust.note, trust.warning), (None, None));
    }

    #[cfg(feature = "vsock-store")]
    #[test]
    fn a_list_naming_neither_is_warned_and_not_widened() {
        let trust = effective_trust_xff_cidrs(&nets(&["10.0.0.0/8"]), true);
        assert!(!trusts(&trust, "0.0.0.3"));
        let warning = trust.warning.expect("warned");
        assert!(
            warning.contains("\"0.0.0.3/32\"") && warning.contains("10.0.0.0/8"),
            "{warning}"
        );
    }

    #[test]
    fn tcp_mode_is_unchanged() {
        let configured: Vec<ipnetwork::IpNetwork> = vec!["127.0.0.1/32".parse().unwrap()];
        let trust = effective_trust_xff_cidrs(&configured, false);
        assert_eq!(trust.cidrs, configured);
        assert!(!trusts(&trust, "0.0.0.3"));
        assert_eq!((trust.note, trust.warning), (None, None));
    }

    #[cfg(feature = "vsock-store")]
    #[test]
    fn accept_backoff_doubles_to_a_cap_and_resets() {
        let mut b = AcceptBackoff::default();
        let now = std::time::Instant::now();
        let delays: Vec<u64> = (0..9).map(|_| b.failed(now).0.as_millis() as u64).collect();
        assert_eq!(delays, [10, 20, 40, 80, 160, 320, 640, 1000, 1000]);
        assert_eq!(b.succeeded(), Some(9));
        assert_eq!(b.failed(now).0.as_millis(), 10, "reset after a success");
        assert_eq!(b.succeeded(), Some(1));
        assert_eq!(
            b.succeeded(),
            None,
            "nothing to report after a clean accept"
        );
    }

    #[cfg(feature = "vsock-store")]
    #[test]
    fn accept_failures_are_reported_first_then_at_most_every_ten_seconds() {
        let mut b = AcceptBackoff::default();
        let t0 = std::time::Instant::now();
        assert_eq!(b.failed(t0).1, Some(AcceptFailureReport::First));
        for ms in [10, 500, 9_000] {
            assert_eq!(b.failed(t0 + std::time::Duration::from_millis(ms)).1, None);
        }
        assert_eq!(
            b.failed(t0 + std::time::Duration::from_secs(10)).1,
            Some(AcceptFailureReport::Since { failures: 5 })
        );
        assert_eq!(b.failed(t0 + std::time::Duration::from_secs(11)).1, None);
        b.succeeded();
        assert_eq!(
            b.failed(t0 + std::time::Duration::from_secs(12)).1,
            Some(AcceptFailureReport::First),
            "a new outage is reported at once"
        );
    }

    #[cfg(feature = "vsock-store")]
    #[test]
    fn restart_generations_share_one_bound_listener() {
        // `/vta/restart` starts a new REST thread without joining the old one,
        // so each generation must clone the boot listener rather than rebind.
        // The same shape for both kinds; TCP proves it portably: the original
        // can be dropped (an old generation ending) and the clone still serves
        // the same port.
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = tcp.local_addr().unwrap();
        let boot = RestListener::Tcp(tcp);
        let next = boot.try_clone().unwrap();
        drop(boot);
        let RestListener::Tcp(next) = next else {
            unreachable!()
        };
        assert_eq!(next.local_addr().unwrap(), addr);
        std::net::TcpStream::connect(addr).expect("the clone still accepts");
        next.accept()
            .expect("connection queued on the shared socket");

        // Vsock where the host supports it (a Linux host with vsock loopback);
        // elsewhere AF_VSOCK cannot bind and there is nothing to check.
        // u32::MAX is VMADDR_PORT_ANY: any free port.
        if let Ok(v) = vsock::VsockListener::bind_with_cid_port(vsock::VMADDR_CID_ANY, u32::MAX) {
            let port = v.local_addr().unwrap().port();
            let boot = RestListener::Vsock(v);
            let RestListener::Vsock(next) = boot.try_clone().unwrap() else {
                unreachable!()
            };
            drop(boot);
            assert_eq!(
                next.local_addr().unwrap().port(),
                port,
                "same socket, not a rebind"
            );
        }
    }

    #[cfg(not(feature = "vsock-store"))]
    #[test]
    fn any_value_refuses_the_boot_without_vsock_support() {
        let err = rest_ingress_mode(Some("5100")).expect_err("no vsock in this build");
        assert!(err.contains("without vsock support"), "{err}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{KeyType, save_key_record};
    use crate::store::Store;
    #[cfg(feature = "webvh")]
    use crate::webvh_store;
    use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
    use vti_common::config::StoreConfig;

    fn temp_keys_ks() -> (Store, KeyspaceHandle, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .expect("store open")
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let keys_ks = store
            .keyspace(crate::keyspaces::KEYS)
            .expect("keys keyspace");
        (store, keys_ks, dir)
    }

    #[tokio::test]
    async fn restart_gate_fires_only_once() {
        let (tx, mut rx) = watch::channel(false);
        let gate = Arc::new(RestartGate::new(tx));

        gate.request();
        gate.fire();
        gate.fire();

        rx.changed().await.expect("restart signal");
        assert!(*rx.borrow());
        assert!(!gate.is_pending());
        assert!(gate.backstop_cancel.is_cancelled());
    }

    /// The transport's guard releases the restart on whatever path leaves the
    /// send — the early returns included — not on the 30s backstop.
    #[tokio::test]
    async fn restart_on_drop_fires_when_the_send_scope_ends() {
        let (tx, rx) = watch::channel(false);
        let gate = Arc::new(RestartGate::new(tx));
        gate.request();
        {
            let _restart = gate.fire_on_drop();
            assert!(!*rx.borrow(), "nothing fires while the reply is in flight");
        }
        assert!(*rx.borrow());
        assert!(gate.backstop_cancel.is_cancelled());
    }

    #[tokio::test]
    async fn restart_gate_backstop_fires_without_transport_release() {
        let (tx, mut rx) = watch::channel(false);
        let gate = Arc::new(RestartGate::new(tx));

        gate.request_with_delay(Duration::from_millis(1));

        tokio::time::timeout(Duration::from_secs(1), rx.changed())
            .await
            .expect("restart backstop did not fire")
            .expect("restart signal channel closed");
        assert!(*rx.borrow());
    }

    /// An attested generation's successor is attested too: the reload carries
    /// no digest, so the orchestrator must ask the generation being replaced
    /// whether to capture one. Otherwise `vta/attestation/config-report` goes
    /// blank after the first restart, and the restart after that takes the
    /// un-attested reload path.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn soft_restart_recaptures_the_attestation_digest() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .expect("store open")
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let service_state_ks = store
            .keyspace(crate::keyspaces::SERVICE_STATE)
            .expect("service state keyspace");
        crate::operations::protocol::runtime_state::set_didcomm_enabled(&service_state_ks, false)
            .await
            .expect("didcomm off");

        let mut current: AppConfig = toml::from_str("").expect("default config");
        current
            .capture_effective_config_attestation()
            .expect("capture");

        let next = reload_config_for_restart(&Arc::new(RwLock::new(current)), &service_state_ks)
            .await
            .expect("reload");
        assert!(next.effective_config_digest.is_some());
        assert!(next.effective_config_view.is_some());
        let again = reload_config_for_restart(&Arc::new(RwLock::new(next)), &service_state_ks)
            .await
            .expect("second reload");
        assert!(again.effective_config_digest.is_some());
    }

    /// The restart must read the config the generation ran with, not `run()`'s
    /// detached boot clone: `services didcomm enable` persists the mediator to
    /// the shared copy only, and a restart that missed it brought the next
    /// generation up with DIDComm enabled and no mediator to connect to.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn soft_restart_keeps_a_mediator_enabled_at_runtime() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .expect("store open")
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let service_state_ks = store
            .keyspace(crate::keyspaces::SERVICE_STATE)
            .expect("service state keyspace");
        crate::operations::protocol::runtime_state::set_didcomm_enabled(&service_state_ks, true)
            .await
            .expect("didcomm on");

        // Attested, so the reload takes the "running configuration" path and
        // never consults the file — exactly where a stale snapshot is invisible.
        let mut boot: AppConfig = toml::from_str("").expect("default config");
        boot.capture_effective_config_attestation()
            .expect("capture");
        let shared = Arc::new(RwLock::new(boot));

        // What `enable_didcomm` persists: the shared copy, not `run()`'s local.
        shared.write().await.messaging = Some(vti_common::config::MessagingConfig {
            mediator_did: "did:web:mediator.test".into(),
            mediator_url: "wss://mediator.test/ws".into(),
            mediator_host: None,
            setup_acl: true,
            drain_inbox_on_start: false,
        });

        let next = reload_config_for_restart(&shared, &service_state_ks)
            .await
            .expect("reload");

        assert!(
            next.services.didcomm,
            "fjall is authoritative for enablement"
        );
        let messaging = next
            .messaging
            .expect("the next generation must keep the mediator enabled at runtime");
        assert_eq!(messaging.mediator_did, "did:web:mediator.test");
    }

    #[cfg(feature = "webvh")]
    fn temp_webvh_ks() -> (Store, KeyspaceHandle, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .expect("store open")
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let webvh_ks = store
            .keyspace(crate::keyspaces::WEBVH)
            .expect("webvh keyspace");
        (store, webvh_ks, dir)
    }

    /// `did:key` VTAs only store the Ed25519 signing record at `#key-0`;
    /// the X25519 key-agreement secret is curve-converted from Ed25519 at
    /// runtime, so a `#key-1` record is intentionally absent.
    /// `find_vta_key_records` must succeed without it.
    #[tokio::test]
    async fn find_vta_key_records_returns_none_ka_for_did_key() {
        let (_store, keys_ks, _dir) = temp_keys_ks();
        let did = "did:key:z6MkTestKey";

        save_key_record(
            &keys_ks,
            &format!("{did}#key-0"),
            "m/44'/0'/0'",
            KeyType::Ed25519,
            "z6MkSigningPub",
            "VTA signing key",
            Some("vta"),
            Some(0),
            vta_sdk::keys::KeyPurpose::DidVerificationMethod,
        )
        .await
        .unwrap();

        let (signing, ka) = find_vta_key_records(&test_self_keys(did), &keys_ks)
            .await
            .expect("records");

        assert_eq!(signing.derivation_path, "m/44'/0'/0'");
        assert!(ka.is_none(), "did:key must not require #key-1 lookup");
        assert_eq!(signing.seed_id, Some(0));
    }

    /// `did:webvh` (and any non-`did:key` method) keeps the
    /// independently-derived X25519 record at `#key-1`, and
    /// `find_vta_key_records` must surface it.
    #[tokio::test]
    async fn find_vta_key_records_loads_ka_for_did_webvh() {
        let (_store, keys_ks, _dir) = temp_keys_ks();
        let did = "did:webvh:abc:example.com:vta";

        save_key_record(
            &keys_ks,
            &format!("{did}#key-0"),
            "m/44'/0'/0'",
            KeyType::Ed25519,
            "z6MkSigningPub",
            "VTA signing key",
            Some("vta"),
            Some(0),
            vta_sdk::keys::KeyPurpose::DidVerificationMethod,
        )
        .await
        .unwrap();
        save_key_record(
            &keys_ks,
            &format!("{did}#key-1"),
            "m/44'/0'/1'",
            KeyType::X25519,
            "z6LSKaPub",
            "VTA key-agreement key",
            Some("vta"),
            Some(0),
            vta_sdk::keys::KeyPurpose::DidVerificationMethod,
        )
        .await
        .unwrap();

        let (signing, ka) = find_vta_key_records(&test_self_keys(did), &keys_ks)
            .await
            .expect("records");

        assert_eq!(signing.derivation_path, "m/44'/0'/0'");
        assert_eq!(
            ka.map(|k| k.derivation_path).as_deref(),
            Some("m/44'/0'/1'")
        );
    }

    /// VTI-KEY-196, VTI-KEY-150: the first boot of a VTA whose own did:webvh
    /// setup minted at level 2 loads its keys by role from a document with no
    /// level-1 convention in it — `operational` as the authentication key,
    /// the first `messaging` key as the key-agreement key — and holds no
    /// attestation key resident.
    #[cfg(feature = "setup")]
    #[tokio::test]
    async fn boot_loads_a_fresh_level_two_identity_by_role() {
        use crate::operations::did_webvh::key_roles::{OwnKeyRoleIdentity, create_own_identity};
        let (mut state, _dir) = crate::test_support::build_signing_test_app_state().await;
        state.did_resolver = Some(
            DIDCacheClient::new(
                affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
            )
            .await
            .unwrap(),
        );
        state.config.write().await.vta_did = None;
        let did = {
            let config = state.config.read().await;
            let deps = crate::operations::did_webvh::CreateDidWebvhDeps::from_app_state(
                &state,
                &config,
                state.did_resolver.as_ref().unwrap(),
            );
            create_own_identity(
                &deps,
                &state.dids_plans_ks,
                &crate::first_boot::FirstBootAuthority::for_tests(),
                OwnKeyRoleIdentity::new("https://vta.example/", Vec::new(), false),
            )
            .await
            .expect("minted at level 2")
            .did
        };
        let log = crate::webvh_store::get_did_log(&state.webvh_ks, &did)
            .await
            .unwrap()
            .unwrap();
        let entry: serde_json::Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
        let doc = &entry["state"];

        let mut config = state.config.read().await.clone();
        config.vta_did = Some(did.clone());
        let auth = init_auth(
            &config,
            &state.key_engine,
            &state.keys_ks,
            &state.contexts_ks,
            &state.audit_sink,
            Some(&state.webvh_ks),
            None,
        )
        .await;
        assert_eq!(
            auth.signing_vm_id.as_deref(),
            doc["authentication"][0].as_str(),
            "the operational key authenticates"
        );
        assert_eq!(
            auth.ka_vm_id.as_deref(),
            doc["keyAgreement"][0].as_str(),
            "the messaging key agrees keys"
        );
        for id in doc["assertionMethod"].as_array().unwrap() {
            assert!(
                !auth.held_ids.iter().any(|h| id == h),
                "an attestation key is never resident: {id}"
            );
        }
        assert!(
            auth.held_ids.iter().all(|h| !h.ends_with("#key-0")),
            "{:?}",
            auth.held_ids
        );
    }

    /// The VTA's own identity keys load through key custody's record door
    /// (rule 6): a signing record in the `vta` context whose path lies in
    /// another context's subtree is refused at boot and audited, rather than
    /// derived and served as this VTA's key. The control loads the same record
    /// at a path inside the base.
    #[tokio::test]
    async fn boot_refuses_an_own_identity_key_outside_its_context_base() {
        use crate::operations::key_custody::CUSTODY_VIOLATION_ACTION;
        use vta_sdk::contexts::ContextRecord;
        use vta_sdk::protocols::audit_management::list::AuditLogEntry;

        async fn boot_with(path: &str) -> (bool, usize) {
            let (store, keys_ks, _dir) = temp_keys_ks();
            let contexts_ks = store.keyspace(crate::keyspaces::CONTEXTS).unwrap();
            let audit_ks = store.keyspace(crate::keyspaces::AUDIT).unwrap();
            crate::contexts::store_context(
                &contexts_ks,
                &ContextRecord {
                    id: "vta".into(),
                    name: "vta".into(),
                    did: None,
                    description: None,
                    parent: None,
                    base_path: "m/26'/2'/0'".into(),
                    index: 0,
                    created_at: crate::clock::now(),
                    updated_at: crate::clock::now(),
                    context_policy: None,
                },
            )
            .await
            .unwrap();
            let engine = crate::keys::engine::KeyEngine::new(Arc::new(
                crate::test_support::TestSeedStore(vec![7; 64]),
            ));
            // The DID is the key the record names, so only custody can refuse it.
            let public = engine
                .public_key_at(&keys_ks, 0, path, &KeyType::Ed25519)
                .await
                .unwrap();
            let did = format!("did:key:{public}");
            save_key_record(
                &keys_ks,
                &format!("{did}#key-0"),
                path,
                KeyType::Ed25519,
                &public,
                "VTA signing key",
                Some("vta"),
                Some(0),
                vta_sdk::keys::KeyPurpose::DidVerificationMethod,
            )
            .await
            .unwrap();
            let sink = vta_audit::shared_keyspace_sink(audit_ks.clone());
            let config = cfg(&format!("vta_did = \"{did}\"\n"));
            let auth = init_auth(&config, &engine, &keys_ks, &contexts_ks, &sink, None, None).await;
            let denied = audit_ks
                .prefix_iter_raw("log:")
                .await
                .unwrap()
                .iter()
                .filter_map(|(_, v)| serde_json::from_slice::<AuditLogEntry>(v).ok())
                .filter(|r| r.action == CUSTODY_VIOLATION_ACTION && r.outcome == "denied")
                .count();
            (auth.signing_vm_id.is_some(), denied)
        }

        assert_eq!(
            boot_with("m/26'/2'/0'/0'").await,
            (true, 0),
            "a key inside the vta context's base loads"
        );
        assert_eq!(
            boot_with("m/26'/2'/1'/0'").await,
            (false, 1),
            "a key in another context's subtree is refused and audited"
        );
    }

    /// A `did:webvh` setup that is missing its `#key-1` record is broken —
    /// `find_vta_key_records` must return `NotFound` rather than silently
    /// degrading to a `None` ka_path. (The `did:key` short-circuit is
    /// keyed off the DID prefix, not off record presence, so a missing
    /// record for non-`did:key` is genuinely an error.)
    #[tokio::test]
    async fn find_vta_key_records_errors_when_did_webvh_missing_ka() {
        let (_store, keys_ks, _dir) = temp_keys_ks();
        let did = "did:webvh:abc:example.com:vta";

        save_key_record(
            &keys_ks,
            &format!("{did}#key-0"),
            "m/44'/0'/0'",
            KeyType::Ed25519,
            "z6MkSigningPub",
            "VTA signing key",
            Some("vta"),
            Some(0),
            vta_sdk::keys::KeyPurpose::DidVerificationMethod,
        )
        .await
        .unwrap();

        let result = find_vta_key_records(&test_self_keys(did), &keys_ks).await;
        assert!(
            matches!(result, Err(AppError::NotFound(_))),
            "expected NotFound for did:webvh missing #key-1, got {result:?}"
        );
    }

    /// S6: a did:webs VTA resolves its own DID from the key event log it
    /// stores, before and without its host.
    #[cfg(feature = "webs")]
    #[tokio::test]
    async fn a_did_webs_vta_preloads_its_own_document_from_its_key_event_log() {
        let ts = crate::test_support::open_test_store().await;
        let (did, record) = crate::self_keys::tests::key_role_webs_record();
        crate::webs_store::put(&ts.webs_ks, &record).await.unwrap();
        let mut resolver = DIDCacheClient::new(
            affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
        )
        .await
        .unwrap();
        preload_self_did_document(&mut resolver, &did, None, Some(&ts.webs_ks), None).await;
        let resolved = resolver
            .resolve(&did)
            .await
            .expect("resolves from the cache");
        assert!(
            resolved.cache_hit,
            "served from the preload, not the network"
        );
        let doc = serde_json::to_value(&resolved.doc).unwrap();
        assert!(doc.get("keyRoles").is_some(), "{doc}");
    }

    /// The keys a VTA whose own document is the `did:webvh` convention has.
    fn test_self_keys(did: &str) -> crate::self_keys::SelfKeys {
        if did.starts_with("did:key:") {
            crate::self_keys::SelfKeys::did_key(did)
        } else {
            crate::self_keys::SelfKeys::from_ids(
                did,
                did,
                &vta_sdk::node_keys::NodeKeyIds::conventional(did),
            )
        }
    }

    /// Build an `AppConfig` from a TOML snippet for the message tests.
    fn cfg(toml_str: &str) -> AppConfig {
        toml::from_str::<AppConfig>(toml_str).expect("parse test config")
    }

    /// P0.9b: the missing-identity refusal names the *specific* gap and always
    /// points at the `--allow-degraded` escape hatch.
    #[test]
    fn missing_identity_message_names_absent_vta_did() {
        let msg = missing_identity_message(&cfg(""));
        assert!(msg.contains("vta_did is not configured"), "{msg}");
        assert!(msg.contains("vta setup"), "{msg}");
        assert!(msg.contains("--allow-degraded"), "{msg}");
    }

    #[test]
    fn missing_identity_message_names_absent_jwt_key() {
        // vta_did present, JWT signing key absent → the message must point at
        // the JWT key, not the DID.
        let msg = missing_identity_message(&cfg("vta_did = \"did:key:z6MkTest\"\n"));
        assert!(msg.contains("auth.jwt_signing_key"), "{msg}");
        assert!(!msg.contains("vta_did is not configured"), "{msg}");
        assert!(msg.contains("--allow-degraded"), "{msg}");
    }

    #[test]
    fn missing_identity_message_falls_back_to_key_material() {
        // Both identity fields present but key material unloadable (the real
        // gate reaches this arm when `init_auth` can't derive/find the keys).
        let msg = missing_identity_message(&cfg(
            "vta_did = \"did:key:z6MkTest\"\n[auth]\njwt_signing_key = \"AAAA\"\n",
        ));
        assert!(msg.contains("could not be loaded"), "{msg}");
        assert!(msg.contains("did:key:z6MkTest"), "{msg}");
        assert!(msg.contains("--allow-degraded"), "{msg}");
    }

    /// once we seed the resolver from local did.jsonl,
    /// resolving the VTA DID is cache-only and does not
    /// require network reachability to its own public domain.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn preload_self_did_document_makes_vta_did_resolvable_from_cache() {
        let (store, webvh_ks, _dir) = temp_webvh_ks();
        let keys_ks = store.keyspace(crate::keyspaces::KEYS).unwrap();
        let contexts_ks = store.keyspace(crate::keyspaces::CONTEXTS).unwrap();
        let did = "did:webvh:QmScid:vta.example.com:vta";

        let log_line = serde_json::json!({
            "versionId": "1-test",
            "versionTime": "2026-05-06T00:00:00Z",
            "parameters": {},
            "state": {
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": did,
            },
        });
        let log = serde_json::to_string(&log_line).expect("serialize log line");
        webvh_store::store_did_log(&webvh_ks, did, &log)
            .await
            .expect("store did log");

        let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("resolver init");

        preload_self_did_document(
            &mut resolver,
            did,
            Some(&webvh_ks),
            None,
            Some((&keys_ks, &contexts_ks)),
        )
        .await;

        let resolved = resolver.resolve(did).await.expect("resolve preloaded did");
        assert!(
            resolved.cache_hit,
            "preloaded DID was not served from cache"
        );

        let expected_value = crate::operations::protocol::document::current_document_from_log(&log)
            .expect("extract current DID document from did.jsonl");
        let expected_doc =
            serde_json::from_value(expected_value).expect("deserialize expected DID document");

        assert_eq!(
            resolved.doc, expected_doc,
            "resolved DID document should match local did.jsonl current state"
        );
    }

    /// Malformed local did.jsonl must be a safe no-op: preload logs a warning
    /// and leaves resolver behavior unchanged (no poisoned cache entry).
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn preload_self_did_document_ignores_malformed_local_log() {
        let (store, webvh_ks, _dir) = temp_webvh_ks();
        let keys_ks = store.keyspace(crate::keyspaces::KEYS).unwrap();
        let contexts_ks = store.keyspace(crate::keyspaces::CONTEXTS).unwrap();
        let did = "did:webvh:QmBadScid:vta.example.com:vta";

        webvh_store::store_did_log(&webvh_ks, did, "not-json")
            .await
            .expect("store malformed did log");

        let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("resolver init");

        preload_self_did_document(
            &mut resolver,
            did,
            Some(&webvh_ks),
            None,
            Some((&keys_ks, &contexts_ks)),
        )
        .await;

        let result = resolver.resolve(did).await;
        assert!(
            result.is_err(),
            "malformed preload input should not seed resolver cache"
        );
    }
}

/// #3298 review, low 1: the startup queue recovery is claimed by the first
/// connect attempt, so it never runs before a later reconnect, where it would
/// delete traffic queued for a VTA that had been live.
#[cfg(all(test, any(feature = "didcomm", feature = "tsp")))]
mod startup_recovery_tests {
    use super::claim_startup_recovery;

    #[test]
    fn the_startup_recovery_runs_at_the_first_connect_attempt_or_never() {
        // Allowed at the first attempt: it runs, once.
        let mut claimed = false;
        assert!(claim_startup_recovery(&mut claimed, || true));
        assert!(claimed);
        assert!(
            !claim_startup_recovery(&mut claimed, || true),
            "never again"
        );

        // Refused at the first attempt: claimed all the same, so a later
        // attempt, once the refusal has ended, does not run it.
        let mut claimed = false;
        assert!(!claim_startup_recovery(&mut claimed, || false));
        assert!(claimed, "the first attempt claims it whether or not it ran");
        assert!(
            !claim_startup_recovery(&mut claimed, || true),
            "not before a reconnect"
        );

        // Once claimed, whether it may run is not even asked.
        assert!(!claim_startup_recovery(&mut claimed, || unreachable!()));
    }
}

#[cfg(test)]
mod tsp_build_tests {
    use super::{any_transport_enabled, tsp_configured_but_unbuilt};
    use vta_config::ServicesConfig;

    fn services(rest: bool, didcomm: bool, tsp: bool) -> ServicesConfig {
        ServicesConfig {
            rest,
            didcomm,
            webauthn: false,
            tsp,
        }
    }

    /// #937: a TSP-only VTA is a complete one, so boot must not refuse it as
    /// having "no services enabled".
    #[cfg(feature = "tsp")]
    #[test]
    fn a_tsp_only_vta_has_a_transport() {
        assert!(any_transport_enabled(&services(false, false, true)));
    }

    /// Nothing enabled is still refused, and WebAuthn alone is not a transport.
    #[test]
    fn nothing_enabled_has_no_transport() {
        assert!(!any_transport_enabled(&services(false, false, false)));
        let mut webauthn_only = services(false, false, false);
        webauthn_only.webauthn = true;
        assert!(!any_transport_enabled(&webauthn_only));
    }

    /// Keyring VTI-34: asked for and not built is the one combination refused.
    #[test]
    fn tsp_asked_for_but_not_built_is_refused() {
        let reason = tsp_configured_but_unbuilt(true, false).expect("must refuse");
        assert!(reason.contains("--features tsp"), "{reason}");
        assert!(reason.contains("pnm services tsp disable"), "{reason}");
    }

    /// Every other combination starts. In particular a default build — no
    /// `tsp` feature — with the default `services.tsp = false` must not be
    /// touched, or every ordinary VTA would stop starting.
    #[test]
    fn every_other_combination_is_allowed() {
        assert!(tsp_configured_but_unbuilt(false, false).is_none());
        assert!(tsp_configured_but_unbuilt(false, true).is_none());
        assert!(tsp_configured_but_unbuilt(true, true).is_none());
    }
}

#[cfg(all(test, any(feature = "rest", feature = "didcomm")))]
mod unenforced_policy_tests {
    use super::unenforced_policies_message;
    use crate::store::Store;
    use vti_common::config::StoreConfig;

    /// Keyring KR-22: a rule written while enforcement is off is stored and then
    /// silently ignored. The boot warning must name what is being ignored and
    /// the exact change that turns enforcement on.
    #[tokio::test]
    async fn kr22_warning_names_the_rules_and_how_to_enable_enforcement() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let ks = store.keyspace(vta_keyspaces::POLICY).unwrap();
        let now = "2026-09-22T00:00:00Z";
        vta_policy::install_default_policy(&ks, now).await.unwrap();
        assert!(
            vta_policy::unenforced_policies(&ks)
                .await
                .unwrap()
                .is_empty(),
            "the boot-installed baseline alone must not trigger the warning"
        );

        vta_policy::seed_declarative_approvals(
            &ks,
            &[vta_sdk::approvals::ApprovalRule::reauth(
                "https://trusttasks.org/spec/acl/grant/0.3",
            )],
            &Default::default(),
            now,
        )
        .await
        .unwrap();

        let found = vta_policy::unenforced_policies(&ks).await.unwrap();
        let msg = unenforced_policies_message(&found);
        assert!(msg.contains("1 approval rule "), "{msg}");
        assert!(msg.contains("NOT enforced"), "{msg}");
        assert!(msg.contains("`enforcement = true`"), "{msg}");
        assert!(msg.contains("[policy]"), "{msg}");
        assert!(msg.contains("restart"), "{msg}");
    }
}

#[cfg(test)]
mod mds_default_tests {
    fn attestation(toml_text: &str) -> vta_config::WebauthnAttestationConfig {
        let cfg: vta_config::WebauthnConfig = toml::from_str(toml_text).unwrap();
        cfg.attestation
    }

    /// No VTA build, enclave or not, fetches FIDO metadata unless the
    /// operator turns it on (`enabled = true`) or supplies it (`blob_file`).
    #[test]
    fn metadata_is_off_unless_the_operator_turns_it_on() {
        let store = |t: &str| attestation(t).build_store().unwrap().mds_enabled();
        assert!(!store(""));
        assert!(!store("[attestation.mds]\nrefresh_hours = 12\n"));
        assert!(store("[attestation.mds]\nenabled = true\n"));
        assert!(store(
            "[attestation.mds]\nblob_file = \"/var/lib/vta/mds.jwt\"\n"
        ));
        assert!(!store(
            "[attestation.mds]\nenabled = false\nblob_file = \"/var/lib/vta/mds.jwt\"\n"
        ));
    }
}

#[cfg(all(test, feature = "rest"))]
mod request_log_tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The log, at `level`, of a VTA asked over a socket for each of `paths`.
    fn log_of(level: &str, paths: &[String]) -> String {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(level))
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        // This thread's subscriber only; the runtime stays on this thread.
        tracing::subscriber::with_default(subscriber, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let (app, _ctx) = crate::test_support::build_test_app().await;
                    let app = with_request_log(app);
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    tokio::spawn(async move { axum::serve(listener, app).await });
                    for path in paths {
                        let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
                        let request =
                            format!("GET {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
                        socket.write_all(request.as_bytes()).await.unwrap();
                        let mut answer = Vec::new();
                        socket.read_to_end(&mut answer).await.unwrap();
                        assert!(answer.starts_with(b"HTTP/1.1 "));
                    }
                });
        });
        let bytes = captured.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn a_calendar_feeds_address_is_not_logged() {
        let token = "5ec3e7".repeat(11)[..64].to_string();
        for level in ["info", "debug"] {
            let log = log_of(
                level,
                &[
                    format!("/calendar/feeds/{token}.ics"),
                    format!("/calendar/feeds/{token}?again={token}"),
                    // Mistyped: answered by the catch-all route.
                    format!("/calendar/feed/{token}"),
                    format!("/auth/portal?origin={token}"),
                ],
            );
            assert!(!log.contains(&token), "at {level}: {log}");
            assert!(
                log.contains(r#"route="/calendar/feeds/{token}""#),
                "at {level}: {log}"
            );
            assert!(log.contains(r#"method="GET""#), "at {level}: {log}");
        }
    }
}
