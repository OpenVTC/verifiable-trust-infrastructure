//! Shared test-harness helpers for `vtc-service` — a tempdir-backed
//! [`AppState`], the full `routes::router()`, JWT/session minting, and a
//! [`MockVtc`] listening server a harness can drive over the wire.
//!
//! This is the VTC counterpart to `vta_service::test_support`. Pre-
//! consolidation every integration-test file under `tests/` hand-rolled
//! the same ~140-line fixture (open ~21 keyspaces → build `AppState` →
//! `routes::router().with_state(...)`). The [`TestVtc`] builder collapses
//! that to a few lines at the call site and is the single place a new
//! `AppState` field has to be wired for tests.
//!
//! Gated behind the `test-support` feature *and* `cfg(test)` for the
//! lib's own unit tests. Downstream integration tests (under `tests/`)
//! enable the feature via a `[dev-dependencies]` entry on `vtc-service`.
//!
//! Kept in the production crate (not a sibling `vtc-test-support`) for the
//! same reason as the VTA: every helper closes over crate-private types
//! (`AppState`, `KeyspaceHandle`, `InstallTokenStore`, `LocalSigner`). A
//! sibling crate would force all of them `pub` on the main API surface.

#![cfg(any(test, feature = "test-support"))]

pub mod response_conformance;

use crate::clock;
use std::sync::Arc;
use std::time::SystemTime;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64;
use tokio::sync::{RwLock, watch};

use crate::config::AppConfig;
use crate::credentials::LocalSigner;
use crate::install::{InstallTokenSigner, InstallTokenStore};
use crate::server::AppState;
use crate::store::Store;
use crate::supervisor::SupervisorKind;
use vtc_audit::{AuditKeyStore, AuditWriter};
use vti_common::auth::jwt::JwtKeys;

/// The default `vtc_did` used by [`TestVtc`] — a sentinel that satisfies
/// the routes which only compare it as a string. Matches the value the
/// pre-consolidation fixtures hard-coded.
pub const TEST_VTC_DID: &str = "did:webvh:vtc.example.com:abc";

/// The DID of the swiyu verifier identity [`oid4vp_test_identity`] makes.
pub const TEST_VERIFIER_DID: &str = "did:webvh:QmVerifier:identifier-reg.example:api:v1:did:abc";

/// A swiyu verifier identity over a P-256 key from `seed`, as
/// `vtc oid4vp install` stores one. Install it with
/// [`TestVtcBuilder::with_oid4vp_identity`].
pub fn oid4vp_test_identity(id: &str, seed: u8) -> crate::oid4vp::VerifierIdentityRecord {
    let kp = affinidi_crypto::p256::generate(Some(&[seed; 32])).expect("P-256 key");
    let secret = affinidi_tdk::secrets_resolver::secrets::Secret::generate_p256(
        None,
        Some(&kp.private_bytes),
    )
    .expect("P-256 secret");
    let mut jwk = serde_json::to_value(&kp.jwk).expect("JWK");
    if let Some(map) = jwk.as_object_mut() {
        map.remove("d");
    }
    crate::oid4vp::VerifierIdentityRecord {
        id: id.into(),
        kind: crate::oid4vp::VerifierKind::Swiyu,
        did: Some(TEST_VERIFIER_DID.into()),
        kid: Some(format!("{TEST_VERIFIER_DID}#verifier-key-1")),
        public_jwk: jwk,
        private_key_multibase: Some(
            secret
                .get_private_keymultibase()
                .expect("private key multibase"),
        ),
        vta_key_id: None,
        vta_key_owner: None,
        x5c: None,
        verifier_info: None,
        installed_at: 0,
    }
}

/// An EUDI verifier identity over a P-256 key from `seed`, with an access
/// certificate a test Access CA issued for it — as `vtc oid4vp install` then
/// `vtc oid4vp certificate` leave one.
pub fn oid4vp_test_eudi_identity(id: &str, seed: u8) -> crate::oid4vp::VerifierIdentityRecord {
    let mut record = oid4vp_test_identity(id, seed);
    record.kind = crate::oid4vp::VerifierKind::Eudi;
    record.did = None;
    record.kid = None;
    let (leaf, ca) = crate::oid4vp::x509::issue_for_test(&record, seed.wrapping_add(1));
    let checked = crate::oid4vp::x509::check_chain(
        &record,
        format!("{leaf}{ca}").as_bytes(),
        clock::unix_secs(SystemTime::now()),
    )
    .expect("the test chain is accepted");
    record.x5c = Some(checked.x5c);
    record
}

/// Deterministic 32-byte JWT signing seed. Stable across runs so tests
/// can pre-mint tokens without round-tripping the auth ceremony.
const JWT_SEED: [u8; 32] = [0x42u8; 32];

/// Deterministic 32-byte Ed25519 seed used to synthesise the credential /
/// install signers when a test opts in. Not the JWT seed — these sign
/// VMC/VAC/install material, JWT seed signs access tokens.
const SIGNER_SEED: [u8; 32] = [0xC5u8; 32];

/// The X25519 key a test community opens what is sealed to it with: the derivation of
/// its signer's Ed25519 seed, as `vtc/storage/credentials/set` seals to (`with_signers`).
pub fn test_community_x25519_public() -> [u8; 32] {
    let secret = vta_sdk::sealed_transfer::ed25519_seed_to_x25519_secret(&SIGNER_SEED);
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*secret)).to_bytes()
}

/// The Ed25519 public key a test community's signer holds (`with_signers`): what its
/// DID document publishes, and what `vtc/storage/credentials/recipient` answers with.
pub fn test_community_ed25519_public() -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&SIGNER_SEED)
        .verifying_key()
        .to_bytes()
}

/// The fixtures both services share live in `vti_common::test_support` (#2572).
pub use vti_common::test_support::{build_offline_atm, init_jwt_provider};

/// Builder for a tempdir-backed in-process VTC under test.
///
/// Defaults give the minimal daemon the route tests assumed before this
/// module existed: `vtc_did` set, JWT keys present, no audit writer, no
/// credential/install signer, no `public_url` (so passkey/install routes
/// 503 — opt in via [`with_public_url`](Self::with_public_url)).
pub struct TestVtcBuilder {
    vtc_did: String,
    with_audit: bool,
    with_signers: bool,
    with_did_resolver: bool,
    storage_auth: crate::config::StorageAuthHostConfig,
    credential_signer: Option<Arc<LocalSigner>>,
    /// Key assurance levels: level 1 for every identity unless a test sets one.
    issuance: crate::credentials::IssuanceContext,
    install_signer: Option<Arc<InstallTokenSigner>>,
    public_url: Option<String>,
    /// The attestation trust store the relying party verifies against.
    attestation_trust: Option<Arc<vti_passkey::AttestationTrustStore>>,
    supervisor: Option<SupervisorKind>,
    /// Messaging (ATM) handle wired into `AppState.atm` — lets the DIDComm
    /// credential-delivery push send over a (test) mediator.
    atm: Option<affinidi_tdk::messaging::ATM>,
    /// Mediator DID for `AppState.config.messaging` — paired with `atm` so the
    /// delivery path knows which mediator to forward issued credentials through.
    messaging_mediator: Option<String>,
    /// The bridge client for `git-ns/*`. Defaults to the production client
    /// with no messaging behind it, which answers every job `Transient` —
    /// a VTC whose bridge is unreachable.
    git_ns_bridge: Option<Arc<dyn crate::git_ns::bridge::BridgeClient>>,
    /// `[git_ns]` configuration.
    git_ns_config: Option<crate::git_ns::GitNsConfig>,
    registry_client: Option<Arc<dyn crate::registry::TrustRegistryClient>>,
    /// OpenID4VP verifier identities installed before the router is built,
    /// as `vtc oid4vp install` would leave them.
    oid4vp_identities: Vec<crate::oid4vp::VerifierIdentityRecord>,
    vta_link: Option<Arc<dyn crate::oid4vp::VtaJwsSigner>>,
    x509_trust_anchors: vta_sdk::x509_issuer::X509TrustAnchors,
    /// `[rooms.files] max_file_bytes`: the host-wide ceiling on one file.
    room_file_ceiling: Option<u64>,
    /// `[server] operation_rate_limit_*` (per subject, without standing) and the
    /// budgets' clock: [`TestVtcBuilder::with_operation_budget`].
    operation_budget: Option<(u32, u32, vti_trust_task_server::budget::BudgetClock)>,
    /// `[server] operation_rate_limit_per_sec` and `_burst`:
    /// [`TestVtcBuilder::with_node_operation_budget`].
    node_operation_budget: Option<(u32, u32)>,
    /// Build with no `[rooms.files]` section, as a configuration written before room
    /// files existed.
    without_room_files: bool,
    /// `[rooms.rate_limits]`.
    room_rate_limits: Option<crate::config::RoomRateLimitsConfig>,
    /// `[rooms.community]`.
    community_rooms: Option<crate::config::CommunityRoomsConfig>,
    groups: Option<crate::config::GroupsConfig>,
    /// The community's VTA, as the key holder of the rooms it owns.
    community_key_holder: Option<Arc<dyn crate::rooms::vta_storage::VtaChannel>>,
    /// `[directory]`, as the directory runs with it.
    directory: crate::directory::model::Settings,
    /// `[voting]`.
    voting: crate::elections::VotingConfig,
    /// The ballot boxes elections are registered with.
    ballot_boxes: Option<Arc<dyn crate::elections::link::BallotBoxChannel>>,
    /// Reach ballot boxes over this VTC's own messaging — the production
    /// [`crate::elections::link::BallotBoxLink`] — rather than through `ballot_boxes`.
    elections_over_messaging: bool,
}

impl Default for TestVtcBuilder {
    fn default() -> Self {
        TestVtcBuilder {
            vtc_did: TEST_VTC_DID.to_string(),
            with_audit: false,
            with_signers: false,
            with_did_resolver: false,
            storage_auth: Default::default(),
            credential_signer: None,
            issuance: crate::credentials::IssuanceContext::fixed(
                vta_sdk::key_assurance::KeyAssuranceLevel::SingleKey,
            ),
            install_signer: None,
            public_url: None,
            attestation_trust: None,
            supervisor: None,
            atm: None,
            messaging_mediator: None,
            git_ns_bridge: None,
            git_ns_config: None,
            registry_client: None,
            oid4vp_identities: Vec::new(),
            vta_link: None,
            x509_trust_anchors: Default::default(),
            room_file_ceiling: None,
            operation_budget: None,
            node_operation_budget: None,
            without_room_files: false,
            room_rate_limits: None,
            community_rooms: None,
            groups: None,
            community_key_holder: None,
            directory: crate::directory::model::Settings::default(),
            voting: Default::default(),
            ballot_boxes: None,
            elections_over_messaging: false,
        }
    }
}

impl TestVtcBuilder {
    /// Override the configured `vtc_did`.
    pub fn vtc_did(mut self, did: impl Into<String>) -> Self {
        self.vtc_did = did.into();
        self
    }

    /// Run the member directory with `settings` (`[directory]`).
    pub fn with_directory(mut self, settings: crate::directory::model::Settings) -> Self {
        self.directory = settings;
        self
    }

    /// Set `[voting]`, and reach ballot boxes through `link`.
    pub fn with_elections(
        mut self,
        voting: crate::elections::VotingConfig,
        link: Arc<dyn crate::elections::link::BallotBoxChannel>,
    ) -> Self {
        self.voting = voting;
        self.ballot_boxes = Some(link);
        self
    }

    /// Set `[voting]`, and reach ballot boxes as the service does: over this VTC's own
    /// messaging, signed as the community (VTI-VOT-005). Needs signers, a DID resolver and a
    /// running DIDComm listener — what [`MockVtcTransport`] wires.
    pub fn with_elections_over_messaging(mut self, voting: crate::elections::VotingConfig) -> Self {
        self.voting = voting;
        self.elections_over_messaging = true;
        self
    }

    /// Set `[rooms.community]`: the rooms this community owns are on.
    pub fn with_community_rooms(mut self, config: crate::config::CommunityRoomsConfig) -> Self {
        self.community_rooms = Some(config);
        self
    }

    /// The community's groups (`[groups]`), turned on.
    pub fn with_groups(mut self, config: crate::config::GroupsConfig) -> Self {
        self.groups = Some(config);
        self
    }

    /// The community's VTA, as the key holder of the rooms it owns — a stand-in a test
    /// scripts, where a running community has its messaging link.
    pub fn with_community_key_holder(
        mut self,
        vta: Arc<dyn crate::rooms::vta_storage::VtaChannel>,
    ) -> Self {
        self.community_key_holder = Some(vta);
        self
    }

    /// Set `[rooms.rate_limits]`.
    pub fn with_room_rate_limits(mut self, limits: crate::config::RoomRateLimitsConfig) -> Self {
        self.room_rate_limits = Some(limits);
        self
    }

    /// `[server] operation_rate_limit_per_subject_per_sec` and
    /// `operation_rate_limit_unauthenticated_per_sec`, on `clock` (pass
    /// [`vti_trust_task_server::budget::BudgetClock::manual`] so no token refills while a
    /// test runs). Without it the defaults apply on the monotonic clock.
    pub fn with_operation_budget(
        mut self,
        per_subject_per_sec: u32,
        unauthenticated_per_sec: u32,
        clock: vti_trust_task_server::budget::BudgetClock,
    ) -> Self {
        self.operation_budget = Some((per_subject_per_sec, unauthenticated_per_sec, clock));
        self
    }

    /// `[server] operation_rate_limit_per_sec` and `operation_rate_limit_burst`: the node
    /// budget every client with standing shares (unbounded without it).
    pub fn with_node_operation_budget(mut self, per_sec: u32, burst: u32) -> Self {
        self.node_operation_budget = Some((per_sec, burst));
        self
    }

    /// Set `[rooms.files] max_file_bytes`, the ceiling every room limit sits under.
    pub fn with_room_file_ceiling(mut self, bytes: u64) -> Self {
        self.room_file_ceiling = Some(bytes);
        self
    }

    /// No `[rooms.files]` section: room files off, as on every VTC configured before
    /// they existed.
    pub fn without_room_files(mut self) -> Self {
        self.without_room_files = true;
        self
    }

    /// Wire an [`AuditWriter`] so audit-emitting routes don't 503.
    pub fn with_audit(mut self, on: bool) -> Self {
        self.with_audit = on;
        self
    }

    /// Seed a [`LocalSigner`] (credential issuance) and an
    /// [`InstallTokenSigner`] (install ceremony) from a deterministic
    /// Ed25519 seed, so VMC/VAC/status-list and install routes work.
    /// This is the in-process equivalent of having bootstrapped the
    /// VTC's signing bundle from a VTA.
    pub fn with_signers(mut self, on: bool) -> Self {
        self.with_signers = on;
        self
    }

    /// `[rooms.files.auth]`: which storage authentication modes the host permits.
    pub fn with_storage_auth(mut self, auth: crate::config::StorageAuthHostConfig) -> Self {
        self.storage_auth = auth;
        self
    }

    /// Inject a specific [`LocalSigner`] as the credential signer —
    /// overriding the one [`with_signers`](Self::with_signers) would
    /// derive. Use when a test holds the signer and verifies issued
    /// credentials against it. Does not affect the install signer.
    pub fn with_credential_signer(mut self, signer: Arc<LocalSigner>) -> Self {
        self.credential_signer = Some(signer);
        self
    }

    /// How each identity's key assurance level is read, and how the VTA's
    /// attestations are verified — level 1 everywhere unless set.
    pub fn with_issuance(mut self, issuance: crate::credentials::IssuanceContext) -> Self {
        self.issuance = issuance;
        self
    }

    /// Inject a specific [`InstallTokenSigner`] — overriding the one
    /// [`with_signers`](Self::with_signers) would derive. Use when a test
    /// mints install tokens with a signer it holds and the route must
    /// verify them with the same key.
    pub fn with_install_signer(mut self, signer: Arc<InstallTokenSigner>) -> Self {
        self.install_signer = Some(signer);
        self
    }

    /// Set `public_url`, which builds the WebAuthn relying-party handle
    /// (passkey/install routes need it).
    pub fn with_public_url(mut self, url: impl Into<String>) -> Self {
        self.public_url = Some(url.into());
        self
    }

    /// Verify passkey attestation against `trust` (configured roots or test
    /// FIDO metadata) — with [`Self::with_public_url`], which builds the
    /// relying party. Without it, no trust is configured.
    pub fn with_attestation_trust(
        mut self,
        trust: Arc<vti_passkey::AttestationTrustStore>,
    ) -> Self {
        self.attestation_trust = Some(trust);
        self
    }

    /// Install an OpenID4VP verifier identity, as `vtc oid4vp install` would,
    /// so wallet sessions can be opened against it.
    pub fn with_oid4vp_identity(mut self, record: crate::oid4vp::VerifierIdentityRecord) -> Self {
        self.oid4vp_identities.push(record);
        self
    }

    /// Stand `vta` in for the community's VTA, for verifier identities whose
    /// key it keeps (`keys/sign-jws`).
    pub fn with_vta_link(mut self, vta: Arc<dyn crate::oid4vp::VtaJwsSigner>) -> Self {
        self.vta_link = Some(vta);
        self
    }

    /// Trust the certificates of a PEM file to certify credential issuers
    /// known by an X.509 chain (`[oid4vp] x509_trust_anchors`).
    pub fn with_x509_trust_anchor_pem(mut self, pem: &str) -> Self {
        self.x509_trust_anchors
            .add_pem(pem.as_bytes())
            .expect("a PEM trust anchor");
        self
    }

    /// Attach a local `DIDCacheClient` resolver (the SIOP wallet-login
    /// and cross-community recognition paths resolve presented DIDs
    /// through it).
    pub fn with_did_resolver(mut self, on: bool) -> Self {
        self.with_did_resolver = on;
        self
    }

    /// Inject a cached supervisor probe result (the diagnostics /
    /// restart routes read it).
    pub fn supervisor(mut self, kind: Option<SupervisorKind>) -> Self {
        self.supervisor = kind;
        self
    }

    /// Substitute the client `git-ns/*` reaches bridges with — a fake bridge.
    pub fn with_git_ns_bridge(
        mut self,
        bridge: Arc<dyn crate::git_ns::bridge::BridgeClient>,
    ) -> Self {
        self.git_ns_bridge = Some(bridge);
        self
    }

    /// Wire a trust-registry client — typically a
    /// [`crate::registry::MockRegistryClient`] — so the routes and tasks that
    /// read the registry find one.
    pub fn with_registry_client(
        mut self,
        client: Arc<dyn crate::registry::TrustRegistryClient>,
    ) -> Self {
        self.registry_client = Some(client);
        self
    }

    /// Set `[git_ns]`.
    pub fn with_git_ns_config(mut self, config: crate::git_ns::GitNsConfig) -> Self {
        self.git_ns_config = Some(config);
        self
    }

    /// Wire a messaging (ATM) handle into `AppState.atm`, so the DIDComm
    /// handlers and the credential-delivery push (`push_to_holder`) can send
    /// over a mediator. Pair with [`messaging_mediator`](Self::messaging_mediator).
    pub fn with_atm(mut self, atm: affinidi_tdk::messaging::ATM) -> Self {
        self.atm = Some(atm);
        self
    }

    /// Set the mediator DID in `AppState.config.messaging`, so credential
    /// delivery knows which mediator the VTC forwards issued credentials
    /// through. Pair with [`with_atm`](Self::with_atm).
    pub fn messaging_mediator(mut self, mediator_did: impl Into<String>) -> Self {
        self.messaging_mediator = Some(mediator_did.into());
        self
    }

    /// Build the tempdir-backed [`TestVtc`].
    pub async fn build(self) -> TestVtc {
        init_jwt_provider();

        let dir = tempfile::tempdir().expect("temp dir");
        // Every keyspace below already exists in the store this opens:
        // creating ~45 fjall keyspaces fsyncs ~8 times each, which on macOS
        // (`F_FULLFSYNC`) was most of every fixture's wall time. See
        // `vti_common::store::test_fixture`.
        let store = vti_common::store::test_fixture::open_with_keyspaces(
            dir.path(),
            crate::store::keyspaces::ALL,
        )
        .expect("open store");

        // Open every keyspace the daemon's `AppState` carries. Keep this
        // list in lockstep with `server::run`'s keyspace block; a missing
        // keyspace fails fast at `build()` (the `.expect` below), and the
        // `AppState { .. }` literal further down won't compile if a field
        // is dropped.
        let sessions_ks = store.keyspace("sessions").expect("sessions ks");
        let acl_ks = store.keyspace("acl").expect("acl ks");
        let community_ks = store.keyspace("community").expect("community ks");
        let config_ks = store.keyspace("config").expect("config ks");
        let passkey_ks = store.keyspace("passkey").expect("passkey ks");
        let install_ks = store.keyspace("install").expect("install ks");
        let members_ks = store.keyspace("members").expect("members ks");
        let join_requests_ks = store.keyspace("join_requests").expect("join_requests ks");
        let policies_ks = store.keyspace("policies").expect("policies ks");
        let active_policies_ks = store
            .keyspace("active_policies")
            .expect("active_policies ks");
        let status_lists_ks = store.keyspace("status_lists").expect("status_lists ks");
        let registry_records_ks = store
            .keyspace("registry_records")
            .expect("registry_records ks");
        let sync_queue_ks = store.keyspace("sync_queue").expect("sync_queue ks");
        let sync_cursor_ks = store.keyspace("sync_cursor").expect("sync_cursor ks");
        let hooks_queue_ks = store.keyspace("hooks_queue").expect("hooks_queue ks");
        let hooks_cursor_ks = store.keyspace("hooks_cursor").expect("hooks_cursor ks");
        let relationships_ks = store.keyspace("relationships").expect("relationships ks");
        let relationships_by_did_ks = store
            .keyspace("relationships_by_did")
            .expect("relationships_by_did ks");
        let endorsement_types_ks = store
            .keyspace("endorsement_types")
            .expect("endorsement_types ks");
        // As `server::run` does at boot: the core predicates are accepted
        // until an operator deletes them.
        crate::endorsement_types::seed_defaults(&endorsement_types_ks)
            .await
            .expect("seed default predicates");
        let vetting_revocations_ks = store
            .keyspace("vetting_revocations")
            .expect("vetting_revocations ks");
        let vetter_profiles_ks = store
            .keyspace("vetter_profiles")
            .expect("vetter_profiles ks");
        let vetting_pcs_spent_ks = store
            .keyspace("vetting_pcs_spent")
            .expect("vetting_pcs_spent ks");
        let vetting_pcs_issue_ks = store
            .keyspace("vetting_pcs_issue")
            .expect("vetting_pcs_issue ks");
        let accepted_ids_ks = store
            .keyspace(crate::store::keyspaces::ACCEPTED_IDS)
            .expect("accepted_ids ks");
        let schemas_ks = store.keyspace("schemas").expect("schemas ks");
        // As `server::run` does at boot: the default join criteria (an
        // invitation admits, a membership credential admits, anything else is
        // reviewed). A test that needs other criteria registers or deletes
        // them like an administrator would. The Issues seed is left out: tests
        // read the schema registry as empty, and the default criteria name no
        // registered type.
        crate::schemas::seed_default_criteria(&schemas_ks, self.registry_client.is_some())
            .await
            .expect("seed default join criteria");
        let endorsements_ks = store.keyspace("endorsements").expect("endorsements ks");
        let rooms_ks = store.keyspace("rooms").expect("rooms ks");
        let room_records_ks = store.keyspace("room_records").expect("room_records ks");
        let room_epoch_links_ks = store
            .keyspace("room_epoch_links")
            .expect("room_epoch_links ks");
        let room_revocations_ks = store
            .keyspace("room_revocations")
            .expect("room_revocations ks");
        // Room files on, as a `[rooms.files]` section would make them, unless the
        // test asked for a configuration without one.
        let files_config = crate::config::RoomFilesConfig {
            enabled: true,
            max_file_bytes: self.room_file_ceiling,
            auth: self.storage_auth.clone(),
            ..Default::default()
        };
        let room_storage = crate::rooms::files::open_room_storage(
            &store,
            dir.path(),
            (!self.without_room_files).then_some(&files_config),
            Some(&self.vtc_did),
        )
        .await
        .expect("room storage");
        let room_files = Arc::new(
            crate::rooms::files::open_blob_host(
                &store,
                dir.path(),
                (!self.without_room_files).then_some(&files_config),
                room_storage.clone(),
            )
            .expect("room files"),
        );
        let audit_ks = store.keyspace("audit").expect("audit ks");
        let audit_key_ks = store.keyspace("audit_key").expect("audit_key ks");
        let audit_checkpoint_ks = store
            .keyspace("audit_checkpoint")
            .expect("audit_checkpoint ks");
        let audit_index_ks = store
            .keyspace(crate::store::keyspaces::AUDIT_INDEX)
            .expect("audit_index ks");
        let consumed_invitations_ks = store
            .keyspace("consumed_invitations")
            .expect("consumed_invitations ks");
        let invitations_ks = store.keyspace("invitations").expect("invitations ks");
        let console_keys_ks = store.keyspace("console_keys").expect("console_keys ks");
        let step_up_marks_ks = store
            .keyspace(crate::store::keyspaces::STEP_UP_MARKS)
            .expect("step_up_marks ks");
        let step_up_passkeys_ks = store
            .keyspace(crate::store::keyspaces::STEP_UP_PASSKEYS)
            .expect("step_up_passkeys ks");
        let member_sessions_ks = store
            .keyspace(crate::store::keyspaces::MEMBER_SESSIONS)
            .expect("member_sessions ks");
        let member_passkey_ks = store
            .keyspace(crate::store::keyspaces::MEMBER_PASSKEYS)
            .expect("member_passkeys ks");
        let step_up_approvers_ks = store
            .keyspace(crate::store::keyspaces::STEP_UP_APPROVERS)
            .expect("step_up_approvers ks");
        let admin_actions_ks = store
            .keyspace(crate::store::keyspaces::ADMIN_ACTIONS)
            .expect("task_consent ks");
        let member_pushes_ks = store
            .keyspace(crate::store::keyspaces::MEMBER_PUSHES)
            .expect("member_pushes ks");
        let notifications_ks = store
            .keyspace(crate::store::keyspaces::NOTIFICATIONS)
            .expect("notifications ks");
        let boards_ks = store
            .keyspace(crate::store::keyspaces::BOARDS)
            .expect("boards ks");
        let badges_ks = store
            .keyspace(crate::store::keyspaces::BADGES)
            .expect("badges ks");
        let events_ks = store
            .keyspace(crate::store::keyspaces::EVENTS)
            .expect("events ks");
        let badge_images_ks = store
            .keyspace(crate::store::keyspaces::BADGE_IMAGES)
            .expect("badge_images ks");
        let oid4vp_keys_ks = store
            .keyspace(crate::store::keyspaces::OID4VP_KEYS)
            .expect("oid4vp_keys ks");
        let oid4vp_sessions_ks = store
            .keyspace(crate::store::keyspaces::OID4VP_SESSIONS)
            .expect("oid4vp_sessions ks");
        let backup_bundles_ks = store
            .keyspace(crate::store::keyspaces::BACKUP_BUNDLES)
            .expect("backup_bundles ks");
        let outbox_ks = store.keyspace("outbox").expect("outbox ks");
        let tsp_relationships_ks = store
            .keyspace("tsp_relationships")
            .expect("tsp_relationships ks");

        let jwt_keys =
            Arc::new(JwtKeys::from_ed25519_bytes(&JWT_SEED, "VTC").expect("build VTC JWT keys"));

        let mut config: AppConfig = toml::from_str(&format!(
            r#"
            vtc_did = "{}"
            [store]
            data_dir = "{}"
            [auth]
            jwt_signing_key = "{}"
            "#,
            self.vtc_did,
            dir.path().display(),
            BASE64.encode(JWT_SEED),
        ))
        .expect("parse test config");
        if let Some(url) = &self.public_url {
            config.public_url = Some(url.clone());
        }
        if let Some(git_ns) = &self.git_ns_config {
            config.git_ns = git_ns.clone();
        }
        if let Some(limits) = &self.room_rate_limits {
            config.rooms.rate_limits = limits.clone();
        }
        config.voting = self.voting.clone();
        if let Some((per_sec, burst)) = self.node_operation_budget {
            config.server.operation_rate_limit_per_sec = Some(per_sec);
            config.server.operation_rate_limit_burst = Some(burst);
        }
        let budget_clock = match &self.operation_budget {
            Some((subject, unauthenticated, clock)) => {
                config.server.operation_rate_limit_per_subject_per_sec = Some(*subject);
                config.server.operation_rate_limit_unauthenticated_per_sec = Some(*unauthenticated);
                clock.clone()
            }
            None => vti_trust_task_server::budget::BudgetClock::default(),
        };
        if let Some(groups) = &self.groups {
            config.groups = Some(groups.clone());
        }
        if let Some(community) = &self.community_rooms {
            config.rooms.community = Some(community.clone());
        }
        if let Some(mediator_did) = &self.messaging_mediator {
            config.messaging = Some(vti_common::config::MessagingConfig {
                mediator_url: String::new(),
                mediator_did: mediator_did.clone(),
                mediator_host: None,
                setup_acl: false,
                drain_inbox_on_start: false,
            });
        }

        let audit_writer = if self.with_audit {
            let key_store = AuditKeyStore::new(audit_key_ks.clone());
            key_store
                .ensure_initial(&[0xAB; 64])
                .await
                .expect("init audit key");
            Some(AuditWriter::new(audit_ks.clone(), key_store))
        } else {
            None
        };

        let (mut credential_signer, mut install_signer) = if self.with_signers {
            let signer = Arc::new(LocalSigner::from_ed25519_seed(
                self.vtc_did.clone(),
                &SIGNER_SEED,
            ));
            let install = Arc::new(
                InstallTokenSigner::from_master_seed(&SIGNER_SEED)
                    .expect("derive install token signer"),
            );
            (Some(signer), Some(install))
        } else {
            (None, None)
        };
        // Explicitly-injected signers override the derived ones (used by
        // tests that verify issued credentials / install tokens against a
        // signer they hold).
        if let Some(sig) = self.credential_signer.clone() {
            credential_signer = Some(sig);
        }
        if let Some(sig) = self.install_signer.clone() {
            install_signer = Some(sig);
        }
        // Sealed storage credentials, as `server::run` attaches them: opened with the
        // signer's key, encrypted under a fixed test storage key.
        if let Some((seed, root)) = credential_signer
            .as_ref()
            .and_then(|s| Some((s.ed25519_seed()?, s.derivation_root()?)))
        {
            room_storage
                .set_sealed_credentials(Arc::new(
                    crate::rooms::storage_credentials::SealedCredentials::new(
                        store
                            .keyspace(crate::store::keyspaces::STORAGE_CREDENTIALS)
                            .expect("storage_credentials ks"),
                        [0x5Au8; 32],
                        &seed,
                        root.as_bytes(),
                    ),
                ))
                .await
                .expect("sealed credentials");
        }

        let webauthn = match &self.public_url {
            Some(url) => {
                match vti_passkey::build_webauthn_with_trust(url, self.attestation_trust.clone()) {
                    Ok(w) => Some(Arc::new(w)),
                    Err(e) => panic!("build_webauthn({url}): {e}"),
                }
            }
            None => None,
        };

        let did_resolver = if self.with_did_resolver {
            use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
            DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .ok()
        } else {
            None
        };

        let install_store = InstallTokenStore::new(install_ks.clone());

        let member_count_cache = Arc::new(std::sync::atomic::AtomicU64::new(
            crate::members::list_members(&members_ks)
                .await
                .expect("seed member count")
                .len() as u64,
        ));

        let didcomm_cell = Arc::new(tokio::sync::OnceCell::new());
        let git_ns = crate::git_ns::GitNsHandles {
            ks: store
                .keyspace(crate::store::keyspaces::GIT_NS)
                .expect("git_ns ks"),
            acl_ks: store
                .keyspace(crate::store::keyspaces::ACL)
                .expect("acl ks"),
            jobs_ks: store
                .keyspace(crate::store::keyspaces::GIT_NS_JOBS)
                .expect("git_ns_jobs ks"),
            projection_ks: store
                .keyspace(crate::store::keyspaces::GIT_NS_PROJECTION)
                .expect("git_ns_projection ks"),
            bridge: self.git_ns_bridge.clone().unwrap_or_else(|| {
                Arc::new(crate::git_ns::bridge::MessagingBridgeClient::new(
                    didcomm_cell.clone(),
                    credential_signer.clone(),
                    crate::hooks::PendingReplies::new(),
                    None,
                ))
            }),
        };

        let pending_replies = crate::hooks::PendingReplies::new();
        let ballot_boxes = if self.elections_over_messaging {
            Some(Arc::new(crate::elections::link::BallotBoxLink {
                peers: crate::outbound::PeerTasks {
                    didcomm: didcomm_cell.clone(),
                    signer: credential_signer.clone(),
                    replies: pending_replies.clone(),
                    resolver: did_resolver.clone(),
                },
            })
                as Arc<dyn crate::elections::link::BallotBoxChannel>)
        } else {
            self.ballot_boxes
        };

        // Watches, signalling as the service does; a test lends its own `Signals` with
        // `state.room_watches.set_signals`.
        let room_watches = Arc::new(vti_rooms::watch::RoomWatches::new(
            store
                .keyspace(crate::store::keyspaces::ROOM_WATCHES)
                .expect("room_watches ks"),
            rooms_ks.clone(),
            room_revocations_ks.clone(),
        ));
        if credential_signer.is_some() && did_resolver.is_some() {
            room_watches.set_signals(Arc::new(crate::rooms::watch::VtcSignals {
                peers: crate::outbound::PeerTasks {
                    didcomm: didcomm_cell.clone(),
                    signer: credential_signer.clone(),
                    replies: pending_replies.clone(),
                    resolver: did_resolver.clone(),
                },
            }));
        }

        let state = AppState {
            // Fixed key: a test never needs the counter to be unguessable, and
            // a deterministic one keeps a failure reproducible.
            publish_rate_limiter: crate::relationships::rate_limit::PublishRateLimiter::new(
                [0x5a; 32],
            ),
            readiness: vti_common::health::ReadinessProbe::new(config_ks.clone()),
            sessions_ks,
            acl_ks,
            community_ks,
            config_ks,
            passkey_ks,
            install_ks,
            members_ks,
            member_count_cache,
            join_requests_ks,
            policies_ks,
            active_policies_ks,
            status_lists_ks,
            registry_records_ks,
            sync_queue_ks,
            sync_cursor_ks,
            hooks_queue_ks,
            hooks_cursor_ks,
            pending_replies,
            relationships_ks,
            relationships_by_did_ks,
            endorsement_types_ks,
            vetting_revocations_ks,
            vetter_profiles_ks,
            vetting_pcs_spent_ks,
            vetting_pcs_issue_ks,
            accepted_ids_ks,
            schemas_ks,
            endorsements_ks,
            rooms_ks,
            room_records_ks,
            room_epoch_links_ks,
            room_revocations_ks,
            room_watches,
            room_files,
            room_storage,
            community_rooms: crate::rooms::community::CommunityRooms::new(
                store
                    .keyspace(crate::store::keyspaces::COMMUNITY_ROOMS)
                    .expect("community_rooms ks"),
                self.community_key_holder,
            ),
            directory: Arc::new(crate::directory::Directory::new(
                store
                    .keyspace(crate::store::keyspaces::DIRECTORY)
                    .expect("directory ks"),
                self.directory,
            )),
            community_logo: Arc::new(crate::community::logo::LogoState::default()),
            elections: Arc::new(crate::elections::Elections::new(
                store
                    .keyspace(crate::store::keyspaces::ELECTIONS)
                    .expect("elections ks"),
                ballot_boxes,
            )),
            audit_ks,
            audit_key_ks,
            audit_checkpoint_ks,
            audit_index_ks,
            outbox_ks,
            tsp_relationships_ks,
            consumed_invitations_ks,
            invitations_ks,
            console_keys_ks,
            step_up_marks_ks,
            step_up_passkeys_ks,
            member_sessions_ks,
            member_passkey_ks,
            admin_actions_ks,
            step_up_approvers_ks,
            member_pushes_ks,
            notifications_ks,
            boards_ks,
            badges_ks,
            events_ks,
            operation_budget: crate::trust_tasks::operation_budget::from_config(
                &config.server,
                budget_clock,
            ),
            badge_images_ks,
            oid4vp_signers: {
                for record in &self.oid4vp_identities {
                    crate::oid4vp::put_identity(&oid4vp_keys_ks, record)
                        .await
                        .expect("install oid4vp identity");
                }
                let link = crate::oid4vp::VtaLinkCell::default();
                if let Some(vta) = self.vta_link {
                    let _ = link.set(vta);
                }
                Arc::new(
                    crate::oid4vp::load_signers(&oid4vp_keys_ks, &link)
                        .await
                        .expect("load oid4vp signers"),
                )
            },
            oid4vp_keys_ks,
            oid4vp_sessions_ks,
            x509_trust_anchors: Arc::new(self.x509_trust_anchors),
            tsp_reach: Arc::new(vti_common::tsp_reach::TspReachability::new()),
            geoip: Arc::new(crate::geoip::GeoIp::disabled()),
            backup_bundles_ks,
            registry_client: self.registry_client,
            registry_health: crate::registry::RegistryHealth::new(),
            // Empty: no drift check has run, which is "not yet known" and is
            // exactly what a test fixture should report until one does.
            registry_drift: crate::registry::DriftState::new(),
            syncer_health: crate::registry::SyncerHealth::new(),
            config: Arc::new(RwLock::new(config)),
            did_resolver,
            secrets_resolver: None,
            jwt_keys: Some(jwt_keys.clone()),
            atm: self.atm,
            webauthn,
            public_url: self.public_url,
            install_signer,
            credential_signer,
            issuance: self.issuance.clone(),
            status_list_publication: Default::default(),
            vta_link_health: Default::default(),
            install_store,
            audit_writer,
            shutdown_tx: watch::channel(false).0,
            supervisor: self.supervisor,
            didcomm: didcomm_cell,
            git_ns,
            large_document_budget: Arc::new(crate::trust_tasks::size::LargeDocumentBudget::new()),
            room_limiters: Default::default(),
            did_self_check: Arc::new(crate::did_self_check::DidSelfCheck::new()),
        };

        // Every response a test provokes is validated against its Trust
        // Task's published `#response` schema. Here rather than in each
        // `tests/*.rs` because each is its own crate with its own `send`
        // helper — one layer at the single point they all build a router
        // covers all of them, and the next test added inherits it.
        let router = crate::routes::router()
            .layer(axum::middleware::from_fn(
                response_conformance::validate_response,
            ))
            .with_state(state.clone());

        TestVtc {
            router,
            state,
            jwt_keys,
            store,
            _dir: dir,
        }
    }
}

/// A tempdir-backed VTC under test: the `routes::router()` (ready for
/// `tower::ServiceExt::oneshot`), the live [`AppState`] (so tests can
/// seed/inspect keyspaces directly), and the JWT keys (so tests can mint
/// their own tokens). Owns the temp data dir — keep it alive for the
/// duration of the test.
pub struct TestVtc {
    /// The assembled router. `tower::ServiceExt::oneshot` it directly, or
    /// rebuild a routing-config variant with `routes::router_with(...)
    /// .with_state(tv.state.clone())`.
    pub router: axum::Router,
    /// The live application state shared with `router`.
    pub state: AppState,
    /// JWT signing keys (audience `"VTC"`) for minting test tokens.
    pub jwt_keys: Arc<JwtKeys>,
    /// The same [`Store`] every `AppState` keyspace handle was opened
    /// from — exposed so a test can exercise an offline, store-level
    /// recovery path (e.g. `backup::discard_interrupted_import`) the way
    /// the `vtc` CLI's offline commands do, without opening a second
    /// `Store` on the same data dir.
    pub store: Store,
    _dir: tempfile::TempDir,
}

impl TestVtc {
    /// Send `body` as DIDComm delivers a Trust Task from `sender_did` (the
    /// transport-authenticated sender), through the same entry point the
    /// DIDComm and TSP receivers use; returns the status and the document.
    pub async fn receive_over_didcomm(
        &self,
        sender_did: &str,
        body: &[u8],
    ) -> (axum::http::StatusCode, serde_json::Value) {
        let ctx = crate::trust_tasks::JoinAuthCtx {
            transport: crate::join::JoinTransport::DIDComm,
            sender_did: Some(sender_did.to_string()),
            verified_signer: None,
        };
        let out = crate::trust_tasks::dispatch_trust_task_core(&self.state, &ctx, body).await;
        (
            out.status,
            serde_json::from_slice(&out.body).unwrap_or(serde_json::Value::Null),
        )
    }

    /// Start building a customised VTC.
    pub fn builder() -> TestVtcBuilder {
        TestVtcBuilder::default()
    }

    /// The on-disk data directory backing the store (for tests that read
    /// or write files the daemon persists there, e.g. the `did.jsonl`
    /// publication path).
    pub fn data_dir(&self) -> &std::path::Path {
        self._dir.path()
    }

    /// A resolver that knows this VTC's own DID document, for a client that
    /// verifies the proofs on the VTC's replies
    /// (`vtc_client::VtcClient::with_reply_resolver`).
    ///
    /// The test VTC's DID is not published anywhere, so nothing else can say
    /// which key signs its replies: the document lists the signer's
    /// authentication key under `authentication`, as a real VTC's does, and is
    /// seeded into a resolver that fetches nothing. Needs
    /// [`with_signers`](TestVtcBuilder::with_signers), or there is no key to
    /// list.
    pub async fn reply_resolver(&self) -> vta_sdk::trust_task_proof::TrustTaskVmResolver {
        use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
        let signer = self
            .state
            .credential_signer
            .as_deref()
            .expect("a test VTC that signs its replies: build it with `with_signers(true)`");
        let did = signer.issuer_did().to_string();
        let method = signer.authentication_method_id().to_string();
        let public: [u8; 32] = signer
            .authentication_public_bytes()
            .try_into()
            .expect("an Ed25519 authentication key");
        let document = serde_json::json!({
            "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
            "id": did,
            "verificationMethod": [{
                "id": method,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": vta_sdk::did_key::ed25519_multibase_pubkey(&public),
            }],
            "authentication": [method],
            "assertionMethod": [method],
        });
        let mut cache = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("a DID resolver");
        cache
            .add_did_document(
                &did,
                serde_json::from_value(document).expect("a DID document"),
            )
            .await;
        vta_sdk::trust_task_proof::TrustTaskVmResolver::new(cache)
    }

    /// Mint a bearer token for `did` with `role`, creating the backing
    /// `Authenticated` session row so the `AuthClaims` extractor (which
    /// re-checks session state on every request) accepts it.
    ///
    /// Also writes the ACL row the token stands for, when there is none. A
    /// real token is only ever minted for a DID with an entry, and the ACL
    /// write paths bound what a caller may grant by that entry (VTI-ACL-053),
    /// so a token with no row behind it would describe a caller that cannot
    /// exist. A row a test seeded itself is left as it is.
    pub async fn token(&self, did: &str, role: &str, contexts: Vec<String>) -> String {
        use vti_common::auth::session::{Session, SessionState, now_epoch, store_session};
        if crate::acl::get_acl_entry(&self.state.acl_ks, did)
            .await
            .expect("read ACL row")
            .is_none()
            && let Ok(vtc_role) = role.parse::<crate::acl::VtcRole>()
        {
            crate::acl::store_acl_entry(
                &self.state.acl_ks,
                &crate::acl::VtcAclEntry {
                    did: did.to_string(),
                    admin: crate::acl::legacy_seed_authority(&vtc_role, &contexts),
                    delegated_by: None,
                    role: vtc_role,
                    label: None,
                    created_at: now_epoch(),
                    created_by: "test-support".into(),
                    updated_at: None,
                    updated_by: None,
                    expires_at: None,
                    resource_grants: Vec::new(),
                    group_grants: Vec::new(),
                    label_set_by_subject: false,
                    lineage: Default::default(),
                    suspension: None,
                },
            )
            .await
            .expect("seed the token's ACL row");
        }
        let session_id = format!("sess-{}", uuid::Uuid::new_v4());
        let session = Session {
            session_id: session_id.clone(),
            did: did.to_string(),
            challenge: "test".into(),
            state: SessionState::Authenticated,
            created_at: now_epoch(),
            last_seen: now_epoch(),
            refresh_token: None,
            refresh_expires_at: None,
            tee_attested: false,
            amr: Vec::new(),
            acr: String::new(),
            acr_expires_at: None,
            token_id: Some("test-jti".into()),
            session_pubkey_b58btc: None,
            not_after: None,
        };
        store_session(&self.state.sessions_ks, &session)
            .await
            .expect("store test session");
        let claims = self
            .jwt_keys
            .new_claims(
                did.to_string(),
                session_id,
                role.to_string(),
                contexts,
                900,
                false,
            )
            .with_jti("test-jti");
        self.jwt_keys.encode(&claims).expect("encode test token")
    }

    /// Convenience: an admin token for the canonical test admin DID.
    pub async fn admin_token(&self) -> String {
        self.token("did:key:z6MkAdmin", "admin", Vec::new()).await
    }
}

/// Build a default tempdir-backed VTC under test (no audit, no signers,
/// no `public_url`). Equivalent to `TestVtc::builder().build()`.
pub async fn build_test_vtc() -> TestVtc {
    TestVtc::builder().build().await
}

/// A **mock VTC** bound to an ephemeral local port — a real, listening
/// HTTP server a harness can drive over the wire, with no setup ceremony.
///
/// Wraps a [`TestVtc`] (with signers + a `public_url` so credential and
/// install routes work) and serves its `routes::router()` on
/// `127.0.0.1:<random-port>`. The server runs in a background task and
/// shuts down when the `MockVtc` is dropped (or via
/// [`shutdown`](Self::shutdown)).
///
/// ```no_run
/// # async fn demo() {
/// use vtc_service::test_support::MockVtc;
/// let mock = MockVtc::start().await;
/// let base = mock.base_url();              // e.g. http://127.0.0.1:54321
/// // … point a client at `base`, or seed rows via `mock.vtc.state` …
/// mock.shutdown().await;
/// # }
/// ```
pub struct MockVtc {
    base_url: String,
    /// The bootstrapped VTC under test (state, keyspaces, JWT keys) so a
    /// harness can seed ACL/member/session rows before driving the API.
    /// Owns the temp data dir — kept alive for the `MockVtc`'s lifetime.
    pub vtc: TestVtc,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl MockVtc {
    /// Start a mock VTC on a random loopback port and return once it is
    /// bound and serving.
    pub async fn start() -> MockVtc {
        let vtc = TestVtc::builder()
            .with_audit(true)
            .with_signers(true)
            .with_public_url("http://vtc.test")
            .build()
            .await;
        Self::serve(vtc).await
    }

    /// Like [`start`](Self::start) but wires an offline messaging (ATM) handle
    /// into `AppState.atm`, so the DIDComm branch of `POST /v1/auth/` reaches
    /// `atm.unpack` instead of short-circuiting on "ATM not configured". Used
    /// by the plaintext-forgery regression, which must exercise the
    /// authcrypt guard rather than the missing-ATM early return. Build the
    /// handle with [`build_offline_atm`].
    pub async fn start_with_atm(atm: affinidi_tdk::messaging::ATM) -> MockVtc {
        let vtc = TestVtc::builder()
            .with_audit(true)
            .with_signers(true)
            .with_public_url("http://vtc.test")
            .with_atm(atm)
            .build()
            .await;
        Self::serve(vtc).await
    }

    /// Serve a `TestVtc` the caller built — for a test that needs a VTC the
    /// fixed presets above do not make, such as one whose own DID is a
    /// self-hosted `did:webvh` with a log on disk.
    pub async fn start_with(vtc: TestVtc) -> MockVtc {
        Self::serve(vtc).await
    }

    /// Bind an ephemeral loopback port, serve the built `TestVtc`, and return
    /// once it is bound and serving.
    async fn serve(vtc: TestVtc) -> MockVtc {
        let router = vtc.router.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral loopback port");
        let addr = listener.local_addr().expect("resolve local addr");
        let base_url = format!("http://{addr}");

        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            // `ConnectInfo<SocketAddr>` is required — the unauth routes
            // carry the per-source-IP rate limiter, same as production.
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
        });

        MockVtc {
            base_url,
            vtc,
            shutdown: Some(tx),
            handle: Some(handle),
        }
    }

    /// The base URL to point a client at (e.g. `http://127.0.0.1:54321`).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Stop the server and wait for it to wind down gracefully.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for MockVtc {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

/// Every Trust Task URI this VTC's dispatcher serves: its own list plus the
/// `rooms/*` verbs it hosts.
///
/// Read from the dispatcher's lists rather than retyped, so a test driven by
/// it covers a verb the moment it is dispatched — which is the property the
/// DIDComm envelope parity test (`tests/didcomm_envelope_binding.rs`) holds.
pub fn served_trust_task_uris() -> Vec<&'static str> {
    crate::trust_tasks::dispatched_uris()
        .iter()
        .chain(vti_rooms::wire::ROOMS_DISPATCHED_URIS)
        .copied()
        .collect()
}

/// An ACL entry as the fixtures seed one: `did` holding `role` with `admin`
/// authority, written at install time, with no label, expiry, grants or
/// suspension.
pub fn seeded_acl_entry(
    did: &str,
    role: crate::acl::VtcRole,
    admin: crate::acl::AdminAuthority,
) -> crate::acl::VtcAclEntry {
    crate::acl::VtcAclEntry {
        did: did.into(),
        admin,
        delegated_by: None,
        role,
        label: None,
        created_at: 0,
        created_by: "did:key:vtc-install".into(),
        updated_at: None,
        updated_by: None,
        expires_at: None,
        resource_grants: Vec::new(),
        group_grants: Vec::new(),
        label_set_by_subject: false,
        lineage: Default::default(),
        suspension: None,
    }
}

/// Seed `did` into `acl` holding `role` with the authority the role implies
/// — the fixture every test that needs "an administrator" or "a member"
/// starts from (#2579: one fixture, not one per test module).
pub async fn seed_acl(acl: &crate::store::KeyspaceHandle, did: &str, role: crate::acl::VtcRole) {
    let admin = role.implied_authority();
    crate::acl::store_acl_entry(acl, &seeded_acl_entry(did, role, admin))
        .await
        .expect("seed ACL row");
}

#[cfg(all(feature = "transport-harness", feature = "tsp"))]
pub use transport_harness::Carriage;
#[cfg(feature = "transport-harness")]
pub use transport_harness::{MockVtcTransport, ProblemReport, ReplyOutcome, TestJoinClient};
#[cfg(all(feature = "transport-harness", feature = "tsp"))]
pub use transport_harness::{PendingTspPeer, TestTspPeer};

/// In-process DIDComm join-requests harness (#436).
///
/// [`MockVtcTransport`] stands up an embedded `affinidi-messaging-test-mediator`,
/// a VTC DIDComm responder bound to the **real** join-requests handlers, and a
/// ready-connected [`TestJoinClient`] applicant — all sharing the one mediator,
/// the way OpenVTC's e2e drives a community join. A test can then run a genuine
/// `submit → receipt → manifest → status → (admin approve) → VMC-over-DIDComm`
/// round-trip, exercising `submit_inner` / `manifest_inner` / `status_inner` and
/// the credential-delivery push rather than canned responses.
#[cfg(feature = "transport-harness")]
mod transport_harness {
    use std::collections::VecDeque;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use affinidi_messaging_test_mediator::{AccessListModeType, TestMediator, TestMediatorHandle};
    use affinidi_tdk::common::TDKSharedState;
    use affinidi_tdk::common::config::TDKConfig;
    use affinidi_tdk::didcomm::Message;
    use affinidi_tdk::dids::{DID, KeyType, PeerKeyRole};
    use affinidi_tdk::messaging::ATM;
    use affinidi_tdk::messaging::config::ATMConfig;
    use affinidi_tdk::messaging::profiles::ATMProfile;
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    use affinidi_tdk::secrets_resolver::{SecretsResolver, ThreadedSecretsResolver};
    use serde_json::{Value, json};
    use tokio::sync::{Mutex, watch};
    use uuid::Uuid;
    use vta_sdk::protocols::extract_problem_report;

    use crate::server::AppState;

    use super::TestVtc;

    /// Wrap a verb payload into a Trust Task **document** ready to ride a
    /// DIDComm or TSP body: `type` = the verb URI, `issuer` = the sender,
    /// `recipient` = the VTC DID (the framework recipient binding), and a
    /// far-future `expiresAt`.
    ///
    /// **Unsigned.** Use it only for a task whose specification declares
    /// `proof` OPTIONAL, or for a case that is *about* a missing proof;
    /// [`sign_trust_task`] is what a real producer sends.
    fn wrap_trust_task(typ: &str, issuer: &str, recipient: &str, payload: Value) -> Value {
        json!({
            "type": typ,
            "id": format!("urn:uuid:{}", Uuid::new_v4()),
            "issuer": issuer,
            "recipient": recipient,
            "issuedAt": crate::clock::secs(std::time::SystemTime::now()),
            "expiresAt": "2099-01-01T00:00:00Z",
            "payload": payload,
        })
    }

    /// Attach `signer`'s `eddsa-jcs-2022` Data-Integrity proof to a document
    /// built by [`wrap_trust_task`].
    ///
    /// # Why the harness signs at all
    ///
    /// It did not, until #1672. The comment on [`wrap_trust_task`] read "over
    /// DIDComm the authcrypt sender authenticates the holder, so the document
    /// carries no `proof`", which was this repository's rule and is not the
    /// specification's: VTI-OPS-021 says a transport that authenticates its
    /// sender "MUST NOT be treated as relieving a producer of addressing or
    /// signing the document it sends", and twenty of the twenty-six tasks this
    /// service dispatches declare `proof` REQUIRED. #1659 enforced that behind
    /// a config switch; #1672 made it unconditional, and a harness that still
    /// sent unsigned documents would from then on be exercising a wire shape no
    /// client produces — every one of these journeys would stop at
    /// `proofRequired` before reaching the behaviour under test.
    ///
    /// The signer is the applicant's own `did:peer` authentication key, so the
    /// document's `issuer` and the authcrypt sender stay the same party. That
    /// matters beyond tidiness: the spine binds the proof to the in-band
    /// `issuer` (SPEC §4.7), and every assertion in these tests names the
    /// applicant by its `did:peer`.
    async fn sign_trust_task(doc: Value, signer: &Secret) -> Value {
        let mut doc: trust_tasks_rs::TrustTask<Value> =
            serde_json::from_value(doc).expect("the harness document is a Trust Task");
        let key = vta_sdk::trust_task_sign::HolderKey::new(
            signer.id.clone(),
            signer
                .get_private_keymultibase()
                .expect("the applicant's signing key encodes as a multikey"),
        )
        .expect("a did:peer secret id names its own verification method");
        vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &key)
            .await
            .expect("sign the Trust Task document");
        serde_json::to_value(&doc).expect("a signed Trust Task serialises")
    }

    /// `true` if a reply message type names an error envelope — a DIDComm
    /// report-problem (legacy, non-join) or a framework `trust-task-error`
    /// document (the join ceremony's rejection shape).
    fn is_error_reply(typ: &str) -> bool {
        typ.contains("problem-report") || typ.contains("trust-task-error")
    }

    /// Extract `(code, detail)` from either an error envelope shape: a
    /// `trust-task-error` document (`payload.code` / `payload.message`) or a
    /// legacy DIDComm problem-report (`code` / `comment`).
    fn extract_error(typ: &str, body: &Value) -> (String, String) {
        if typ.contains("trust-task-error") {
            let code = body
                .pointer("/payload/code")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let msg = body
                .pointer("/payload/message")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            (code, msg)
        } else {
            extract_problem_report(body)
        }
    }

    /// Two DIDComm verification methods: an Ed25519 authentication key and an
    /// X25519 key-agreement key — the shape an authcrypt counterparty needs.
    fn peer_key_roles() -> Vec<(PeerKeyRole, KeyType)> {
        vec![
            (PeerKeyRole::Verification, KeyType::Ed25519),
            (PeerKeyRole::Encryption, KeyType::X25519),
        ]
    }

    /// Mint a VTC `did:peer:2` advertising **both** `DIDCommMessaging` and
    /// `TSPTransport` — the Phase A shape from
    /// `docs/05-design-notes/tsp-enablement.md` §12, and the shape a client's
    /// protocol matcher needs in order to *choose* TSP rather than be told.
    ///
    /// The TSP entry points at the mediator's **URL** rather than its DID. That
    /// is the one deviation from the workspace convention (`#tsp`'s
    /// serviceEndpoint is the mediator's DID) and it is forced by arithmetic,
    /// not preference — the same constraint VTI #920 hit and documented: the
    /// test mediator's own DID is ~540 bytes, and embedding it in two services
    /// puts this `did:peer` past the 1000-byte limit every `DIDCacheClient`
    /// applies *before parsing*. A production VTC is a `did:webvh`, whose
    /// services live in a document with no size ceiling, so the mediator-DID
    /// convention holds there unchanged. Do not read this as licence to emit a
    /// URL `#tsp` outside of tests.
    #[cfg(feature = "tsp")]
    fn mint_dual_transport_did(mediator_did: &str, mediator_url: &str) -> (String, Vec<Secret>) {
        use affinidi_tdk::dids::{
            OneOrMany, PeerService, PeerServiceEndpoint, PeerServiceEndpointLong,
        };

        let service = |type_: &str, uri: &str| PeerService {
            type_: type_.into(),
            endpoint: PeerServiceEndpoint::Long(OneOrMany::One(PeerServiceEndpointLong {
                uri: uri.to_string(),
                accept: vec![],
                routing_keys: vec![],
            })),
            id: None,
        };

        let (did, secrets) = DID::generate_did_peer_with_services(
            peer_key_roles(),
            Some(vec![
                service("DIDCommMessaging", mediator_did),
                service("TSPTransport", mediator_url),
            ]),
        )
        .expect("mint dual-transport VTC did:peer");

        // Assert the size up front, where the number is legible. Over the limit
        // this fails 30 seconds later as an unattributable `WebSocket isActive?
        // command timed out` on our side and a `403 authcrypt requires sender
        // public key` on the mediator's — neither of which names the real
        // cause. Only `affinidi_did_authentication` logs it. VTI #920 lost
        // significant time to exactly this.
        const MAX_DID_BYTES: usize = 1_000;
        assert!(
            did.len() < MAX_DID_BYTES,
            "the VTC's dual-transport did:peer is {} bytes, over the {MAX_DID_BYTES}-byte stock \
             resolver limit ({}-byte mediator DID). Nothing with a default resolver — this \
             process, the mediator, or a client — can resolve it, and none of them will say so. \
             Shed service metadata, or embed the mediator DID in fewer services.",
            did.len(),
            mediator_did.len(),
        );

        (did, secrets)
    }

    /// Mint a `did:peer:2` advertising a single `DIDCommMessaging` service at
    /// `mediator_did`.
    ///
    /// The applicant's plain `generate_did_peer` is enough to *send* to the
    /// VTC, because the VTC replies to the authcrypt sender it already has. A
    /// peer the VTC has to reach on its own initiative is different: the
    /// transport is chosen by reading that peer's document
    /// (`ServiceCapabilities::from_did_document`), so a service-less `did:peer`
    /// is a peer no matcher can route to — which is the honest behaviour, and
    /// the reason this exists rather than a looser matcher.
    ///
    /// One service, so the identifier stays inside the 1000-byte limit every
    /// stock `DIDCacheClient` applies before parsing (see
    /// [`mint_dual_transport_did`] for what going over it costs).
    fn mint_didcomm_peer(mediator_did: &str) -> (String, Vec<Secret>) {
        use affinidi_tdk::dids::{
            OneOrMany, PeerService, PeerServiceEndpoint, PeerServiceEndpointLong,
        };

        let (did, secrets) = DID::generate_did_peer_with_services(
            peer_key_roles(),
            Some(vec![PeerService {
                type_: "DIDCommMessaging".into(),
                endpoint: PeerServiceEndpoint::Long(OneOrMany::One(PeerServiceEndpointLong {
                    uri: mediator_did.to_string(),
                    accept: vec![],
                    routing_keys: vec![],
                })),
                id: None,
            }]),
        )
        .expect("mint a DIDComm-advertising did:peer");

        const MAX_DID_BYTES: usize = 1_000;
        assert!(
            did.len() < MAX_DID_BYTES,
            "peer did:peer is {} bytes, over the {MAX_DID_BYTES}-byte stock resolver limit",
            did.len(),
        );

        (did, secrets)
    }

    /// Build an ATM whose secrets resolver holds `secrets` (a `did:peer`'s keys).
    async fn build_atm(secrets: &[Secret]) -> ATM {
        let tdk = TDKSharedState::new(TDKConfig::builder().build().expect("TDK config"))
            .await
            .expect("TDK shared state");
        for s in secrets {
            tdk.secrets_resolver().insert(s.clone()).await;
        }
        ATM::new(
            ATMConfig::builder().build().expect("ATM config"),
            Arc::new(tdk),
        )
        .await
        .expect("ATM init")
    }

    const POLL: Duration = Duration::from_millis(300);

    /// A message the client received but hasn't yet matched to a request.
    struct Received {
        thid: Option<String>,
        typ: String,
        body: Value,
    }

    /// An error envelope the VTC threaded back as a rejection (a framework
    /// `trust-task-error` document, or a legacy DIDComm problem-report), with
    /// its `code`/`comment` already parsed plus the raw body for finer
    /// assertions.
    #[derive(Debug, Clone)]
    pub struct ProblemReport {
        /// The problem-report `code` (e.g. `e.p.msg.bad-request`).
        pub code: String,
        /// The human-readable `comment`.
        pub comment: String,
        /// The raw problem-report body.
        pub body: Value,
    }

    /// The classified outcome of a [`TestJoinClient::try_request`] round trip —
    /// the three buckets a negative/fuzz campaign tells apart.
    #[derive(Debug, Clone)]
    pub enum ReplyOutcome {
        /// A threaded reply that is *not* a problem-report — the request was
        /// accepted; carries the reply body.
        Reply(Value),
        /// A threaded DIDComm problem-report — the VTC rejected the request
        /// cleanly (the expected, healthy behaviour for malformed input).
        Problem(ProblemReport),
        /// No threaded reply (nor problem-report) arrived within the timeout —
        /// the signal a fuzzer treats as a potential hang/crash.
        Timeout,
    }

    /// How a Trust-Task document is carried in a TSP payload.
    ///
    /// The VTC accepts both, so a harness that could only produce one could not
    /// test that it does. Not a preference — the sender's carriage decides the
    /// reply's, so each variant exercises a different round trip.
    #[cfg(feature = "tsp")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Carriage {
        /// `{"type": ".../binding/tsp/0.1/envelope", "document": …}` — the
        /// published binding, and what every client in this workspace sends.
        BindingEnvelope,
        /// The document alone, with no wrapper — what they sent before the
        /// binding, and what a peer that has not adopted it still sends.
        BareDocument,
    }

    /// A DIDComm join applicant connected to the harness mediator.
    ///
    /// Sends authcrypt requests to the VTC and awaits the threaded reply;
    /// unsolicited inbound (e.g. a pushed credential) is buffered and drained via
    /// [`next_pushed`](Self::next_pushed).
    pub struct TestJoinClient {
        atm: ATM,
        profile: Arc<ATMProfile>,
        did: String,
        mediator_did: String,
        /// A standalone holder signing key for building demo `vp_token`s via
        /// `vta_sdk::vp` — its `id` is a `did:key`.
        holder_secret: Secret,
        /// The applicant's own `did:peer` Ed25519 authentication key, used to
        /// sign every Trust Task document this client sends (see
        /// [`sign_trust_task`]). It is `transport_secrets[0]` — `peer_key_roles`
        /// puts the `Verification` key first and `generate_did_peer_with_services`
        /// names it `<did:peer>#key-1`, which is what the proof's
        /// `verificationMethod` has to be for the spine to resolve it.
        signing_secret: Secret,
        inbox: Mutex<VecDeque<Received>>,
        /// When set (the default), [`recv_matching`](Self::recv_matching) panics
        /// on any inbound problem-report — the right ergonomics for a happy-path
        /// test, where an unexpected rejection should abort loudly. A
        /// negative/fuzz campaign clears it for the duration of a
        /// [`try_request`](Self::try_request) call so a clean rejection is
        /// *returned* (classified) instead of aborting the run.
        panic_on_problem_report: AtomicBool,
        /// When set, `send` packs `authcrypt(sign(plaintext))`,
        /// as peers built on affinidi-messaging-sdk 0.57 – 0.59 did before
        /// `vti_common::didcomm_pack`. Off by default: the harness packs as
        /// production does. Exists so a test can show the VTC still accepts
        /// the older form (DIDComm v2.1: receivers MAY accept it).
        sign_then_encrypt: AtomicBool,
    }

    impl TestJoinClient {
        async fn connect(
            transport_secrets: &[Secret],
            did: String,
            mediator_did: String,
            holder_secret: Secret,
        ) -> Self {
            let signing_secret = transport_secrets
                .iter()
                .find(|s| s.id.ends_with("#key-1"))
                .expect("the applicant did:peer carries its Ed25519 authentication key first")
                .clone();
            let atm = build_atm(transport_secrets).await;
            let profile = ATMProfile::new(&atm, None, did.clone(), Some(mediator_did.clone()))
                .await
                .expect("applicant ATM profile");
            // Registered so `shutdown` can actually stop the socket — an
            // unregistered profile's transport outlives every teardown there is.
            let profile = atm
                .profile_add(&profile, false)
                .await
                .expect("register applicant profile");
            atm.profile_enable_websocket(&profile)
                .await
                .expect("applicant websocket");
            TestJoinClient {
                atm,
                profile,
                did,
                mediator_did,
                holder_secret,
                signing_secret,
                inbox: Mutex::new(VecDeque::new()),
                panic_on_problem_report: AtomicBool::new(true),
                sign_then_encrypt: AtomicBool::new(false),
            }
        }

        /// The applicant's DIDComm (`did:peer`) identity — the authcrypt sender
        /// the VTC sees as the join applicant.
        pub fn did(&self) -> &str {
            &self.did
        }

        /// Pack every later message as `authcrypt(sign(plaintext))`, the form
        /// an older peer sends (affinidi-messaging-sdk 0.57 – 0.59 with a
        /// signer named), instead of authcrypt only.
        pub fn send_sign_then_encrypt(&self, on: bool) {
            self.sign_then_encrypt.store(on, Ordering::SeqCst);
        }

        /// Stop this applicant's mediator websocket and the ATM behind it.
        ///
        /// Called by [`MockVtcTransport::shutdown`]; dropping the client instead
        /// does nothing, because the websocket transport task owns the only
        /// `Sender` for its own command channel. `graceful_shutdown` reaches it
        /// only because `connect` registered the profile with the ATM.
        pub async fn shutdown(&self) {
            self.atm.graceful_shutdown().await;
        }

        /// A holder signing key (`did:key`) for assembling a `vp_token` from a
        /// manifest's DCQL via `vta_sdk::vp::build_vp_token`.
        pub fn holder_secret(&self) -> &Secret {
            &self.holder_secret
        }

        /// The Trust Task document this client puts on the wire: addressed to
        /// `vtc_did`, issued by this applicant, and **signed** by it.
        ///
        /// One place, so the three senders below (task-typed DIDComm,
        /// enveloped DIDComm, TSP) cannot disagree about what a producer sends.
        /// See [`sign_trust_task`] for why the signature is here at all.
        async fn document(&self, typ: &str, vtc_did: &str, payload: Value) -> Value {
            let doc = wrap_trust_task(typ, &self.did, vtc_did, payload);
            sign_trust_task(doc, &self.signing_secret).await
        }

        /// Await the next inbound Trust-Task envelope, whatever it is threaded
        /// to, and return the **document** the VTC sent.
        ///
        /// The counterpart to [`request`](Self::request): that one drives the
        /// VTC from a client, this one lets a peer receive what the VTC sends
        /// *out* — the direction a trust registry sits in. `None` on timeout.
        pub async fn next_trust_task(&self, timeout: Duration) -> Option<Value> {
            self.recv_matching(
                |r| r.typ == vti_common::capability_client::TRUST_TASK_ENVELOPE_TYPE,
                timeout,
            )
            .await
            .map(|r| r.body)
        }

        /// `document` as this peer would really send it to `to`: `issuer` is
        /// this peer, `recipient` is `to`, `issuedAt` is now, and the proof is
        /// this peer's own authentication key.
        ///
        /// For a peer that *answers* the VTC — a trust registry — rather than
        /// drives it. The VTC releases a reply to its waiting caller only when
        /// the reply's proof verifies as its `issuer` and that issuer is the
        /// peer the request went to, so an unsigned reply is dropped as if it
        /// never arrived. Set every other field (`threadId` included) first:
        /// the proof covers the whole document.
        pub async fn sign_as_peer(&self, to: &str, mut document: Value) -> Value {
            let obj = document
                .as_object_mut()
                .expect("a Trust Task document is a JSON object");
            obj.insert("issuer".into(), json!(self.did));
            obj.insert("recipient".into(), json!(to));
            obj.insert(
                "issuedAt".into(),
                json!(crate::clock::secs(std::time::SystemTime::now())),
            );
            obj.remove("proof");
            // `authentication`, not the `assertionMethod` of
            // [`sign_trust_task`]: a reply is this peer acting in its own
            // name, the same purpose the registry demands on a write.
            let proof = affinidi_data_integrity::DataIntegrityProof::sign(
                &document,
                &self.signing_secret,
                affinidi_data_integrity::SignOptions::new()
                    .with_proof_purpose("authentication")
                    .with_created(std::time::SystemTime::now()),
            )
            .await
            .expect("sign the reply as this peer");
            document["proof"] = serde_json::to_value(&proof).expect("a proof serialises");
            document
        }

        /// Send `document` back to `to` as a Trust-Task envelope.
        ///
        /// Correlation is by the document's own `threadId` (the VTC's inbound
        /// demux reads it off the body, not the DIDComm envelope), so the
        /// caller sets that field; the DIDComm `thid` is set to match for
        /// consistency with what a real peer emits.
        pub async fn send_trust_task(&self, to: &str, document: Value) {
            let thid = document
                .get("threadId")
                .and_then(Value::as_str)
                .map(str::to_string);
            let mut msg = Message::build(
                format!("urn:uuid:{}", Uuid::new_v4()),
                vti_common::capability_client::TRUST_TASK_ENVELOPE_TYPE.to_string(),
                document,
            )
            .from(self.did.clone())
            .to(to.to_string());
            if let Some(thid) = thid {
                msg = msg.thid(thid);
            }
            self.send(&msg.finalize(), to).await;
        }

        /// Send a Trust Task **in the DIDComm binding envelope** and return the
        /// threaded outcome.
        ///
        /// The envelope is the only DIDComm carriage the binding allows, so
        /// this is what [`try_request`](Self::try_request) does; the name stays
        /// for tests that want to say so. Contrast
        /// [`try_request_task_typed`](Self::try_request_task_typed), which sends
        /// the shape the VTC refuses.
        pub async fn try_request_enveloped(
            &self,
            vtc_did: &str,
            typ: &str,
            body: Value,
            timeout: Duration,
        ) -> ReplyOutcome {
            let req_id = Uuid::new_v4().to_string();
            let doc = self.document(typ, vtc_did, body).await;
            let msg = Message::build(
                req_id.clone(),
                vti_common::capability_client::TRUST_TASK_ENVELOPE_TYPE.to_string(),
                doc,
            )
            .from(self.did.clone())
            .to(vtc_did.to_string())
            .finalize();
            self.send(&msg, vtc_did).await;
            self.await_outcome(&req_id, timeout).await
        }

        /// As [`try_request_enveloped`](Self::try_request_enveloped), for a step
        /// of an exchange: the document carries `thread_id` as its `threadId`
        /// (a `request` answering an offer, a `present` answering a query).
        /// The outcome is whatever the VTC put on the transport — for a
        /// credential-exchange step, the empty `#response` acknowledgement; its
        /// real answer arrives as the next pushed task.
        pub async fn try_request_in_thread(
            &self,
            vtc_did: &str,
            typ: &str,
            body: Value,
            thread_id: &str,
            timeout: Duration,
        ) -> ReplyOutcome {
            let req_id = Uuid::new_v4().to_string();
            let mut doc = wrap_trust_task(typ, &self.did, vtc_did, body);
            doc["threadId"] = json!(thread_id);
            let doc = sign_trust_task(doc, &self.signing_secret).await;
            let msg = Message::build(
                req_id.clone(),
                vti_common::capability_client::TRUST_TASK_ENVELOPE_TYPE.to_string(),
                doc,
            )
            .from(self.did.clone())
            .to(vtc_did.to_string())
            .finalize();
            self.send(&msg, vtc_did).await;
            self.await_outcome(&req_id, timeout).await
        }

        /// A `credential-exchange/request` payload redeeming the offer
        /// `pre_authorized_code` made by `issuer` for `vct`, with an
        /// `openid4vci-proof+jwt` key-binding proof by **this client's own DID
        /// key** — the key the credential is bound to.
        pub fn credential_request(
            &self,
            issuer: &str,
            pre_authorized_code: &str,
            vct: &str,
        ) -> Value {
            use base64::Engine;
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            use ed25519_dalek::Signer;
            let seed: [u8; 32] = self
                .signing_secret
                .get_private_bytes()
                .try_into()
                .expect("the applicant's signing key is a 32-byte Ed25519 seed");
            let key = ed25519_dalek::SigningKey::from_bytes(&seed);
            let header = json!({ "typ": "openid4vci-proof+jwt", "alg": "EdDSA",
                                 "kid": self.signing_secret.id });
            let payload = json!({ "iss": self.did, "aud": issuer,
                                  "iat": crate::clock::unix_secs(std::time::SystemTime::now()),
                                  "nonce": pre_authorized_code });
            let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header"));
            let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("payload"));
            let sig = key.sign(format!("{h}.{p}").as_bytes());
            json!({ "credential_request": {
                "format": "vc+sd-jwt",
                "vct": vct,
                "proof": { "proof_type": "jwt",
                           "jwt": format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes())) },
            }})
        }

        /// Send `body` as a `typ` DIDComm message to `vtc_did` (authcrypt,
        /// forwarded via the mediator) and return the threaded reply body.
        /// Panics on timeout *or* a problem-report — this is the happy-path
        /// helper. Use [`try_request`](Self::try_request) for a negative/fuzz
        /// campaign that needs to keep going past a (correct) rejection.
        pub async fn request(&self, vtc_did: &str, typ: &str, body: Value) -> Value {
            match self
                .try_request(vtc_did, typ, body, Duration::from_secs(15))
                .await
            {
                ReplyOutcome::Reply(body) => body,
                ReplyOutcome::Problem(p) => {
                    panic!("applicant received problem-report: {}", p.body)
                }
                ReplyOutcome::Timeout => panic!("no reply to `{typ}` within timeout"),
            }
        }

        /// Like [`request`](Self::request) but **non-panicking**: send `body` as
        /// a `typ` message and *classify* the threaded outcome into the three
        /// buckets a negative/fuzz campaign cares about — a clean accept
        /// ([`ReplyOutcome::Reply`]), a clean DIDComm rejection
        /// ([`ReplyOutcome::Problem`]), or no threaded reply within `timeout`
        /// ([`ReplyOutcome::Timeout`], the signal for a hang/crash). This lets a
        /// fuzzer run thousands of mutations per boot without aborting on the
        /// first (correct) problem-report.
        ///
        /// Both a normal reply and a problem-report are threaded to this
        /// request's id (the messaging framework's problem-report carries
        /// `thid = <request id>`), so the same thread-correlation predicate
        /// catches either; the reply's (document) `type` is what distinguishes
        /// them. Sent in the binding envelope.
        pub async fn try_request(
            &self,
            vtc_did: &str,
            typ: &str,
            body: Value,
            timeout: Duration,
        ) -> ReplyOutcome {
            // Wrap the verb payload into a Trust Task document addressed to the
            // VTC and carry it in the binding envelope — the only DIDComm
            // carriage the VTC accepts (Keyring VTI-42).
            self.try_request_enveloped(vtc_did, typ, body, timeout)
                .await
        }

        /// Send a Trust Task **typed as its own task URI** — the DIDComm
        /// message `type` mirrors the document `type` — and return the
        /// threaded outcome.
        ///
        /// The shape the binding forbids (`bindings/didcomm/0.2` §2, §4) and
        /// the VTC refuses with a problem-report naming the envelope. Exists
        /// only so a test can assert that refusal; nothing should send it.
        pub async fn try_request_task_typed(
            &self,
            vtc_did: &str,
            typ: &str,
            body: Value,
            timeout: Duration,
        ) -> ReplyOutcome {
            let req_id = Uuid::new_v4().to_string();
            let doc = self.document(typ, vtc_did, body).await;
            let msg = Message::build(req_id.clone(), typ.to_string(), doc)
                .from(self.did.clone())
                .to(vtc_did.to_string())
                .finalize();
            self.send(&msg, vtc_did).await;

            self.await_outcome(&req_id, timeout).await
        }

        /// Await the reply threaded to `req_id` and classify it into the three
        /// buckets. Shared by the task-typed and enveloped senders: the wire
        /// shape differs on the way out, never on the way back, and a second
        /// copy of this would be free to disagree about what counts as a
        /// problem-report.
        async fn await_outcome(&self, req_id: &str, timeout: Duration) -> ReplyOutcome {
            // Suppress recv_matching's happy-path panic for this round trip so a
            // problem-report is buffered/matched like any reply and classified
            // below, then restore the prior setting for any later happy-path call
            // on this client.
            let prev = self.panic_on_problem_report.swap(false, Ordering::SeqCst);
            let received = self
                .recv_matching(|r| r.thid.as_deref() == Some(req_id), timeout)
                .await;
            self.panic_on_problem_report.store(prev, Ordering::SeqCst);

            // Classify on the *document's* type when the reply rides the
            // binding envelope — the envelope names only the carriage, so a
            // `trust-task-error` inside it would otherwise read as a success.
            let received = received.map(|mut r| {
                if r.typ == vti_common::capability_client::TRUST_TASK_ENVELOPE_TYPE
                    && let Some(t) = r.body.get("type").and_then(Value::as_str)
                {
                    r.typ = t.to_string();
                }
                r
            });
            match received {
                Some(r) if is_error_reply(&r.typ) => {
                    let (code, comment) = extract_error(&r.typ, &r.body);
                    ReplyOutcome::Problem(ProblemReport {
                        code,
                        comment,
                        body: r.body,
                    })
                }
                Some(r) => ReplyOutcome::Reply(r.body),
                None => ReplyOutcome::Timeout,
            }
        }

        /// Send a Trust Task document to `vtc_did` **over TSP**, routed through
        /// the mediator.
        ///
        /// The wire shape is the whole difference from
        /// [`request`](Self::request), and it is the difference that broke: TSP
        /// carries the document in its own binding wrapper, where DIDComm nests
        /// it in a packed envelope. A VTC without the `tsp` feature never sees
        /// this frame at all — the messaging SDK's websocket transport
        /// classifies TSP only under its own `tsp` feature, and otherwise hands
        /// the CESR bytes to the DIDComm unpacker, which fails with `Cannot
        /// parse message as JSON` because CESR starts with `-`.
        ///
        /// `route` is `[mediator_did, vtc_did]`: the payload is sealed
        /// end-to-end to the VTC and wrapped in a routing layer sealed to the
        /// mediator, which forwards it without being able to read it. Exactly
        /// the call `messaging::handle_tsp` makes for its reply, in reverse.
        ///
        /// Returns once the mediator has accepted the frame. Per R1.1 that is
        /// *not* proof of delivery, so assert on the VTC's recorded state (or
        /// its reply), never on this returning `Ok`.
        #[cfg(feature = "tsp")]
        /// Form a TSP relationship with the VTC, which Rev 3 requires before
        /// any application message.
        ///
        /// §7.2.2: "It is not permissible that one endpoint which has learned a
        /// VID of the other simply starts with an application level message
        /// without first having an exchange of TSP control messages." A test
        /// that skips this has its messages **dropped** at the receiver — the
        /// specified behaviour, not a fault — and because §7.2.2 drops rather
        /// than refuses, the symptom is a poll that times out with nothing in
        /// the log to explain it.
        ///
        /// Only the invite is sent. The VTC records it on arrival, and a
        /// recorded relationship already admits application messages —
        /// `RelationshipState::admits_application_message` is true for any
        /// state but `None`, because §3.6 lets a sender pack user data
        /// alongside its invite. So there is nothing to wait for and no accept
        /// to await, which is what keeps this one line at the call site.
        #[cfg(feature = "tsp")]
        pub async fn relate_tsp(&self, vtc_did: &str) {
            self.atm
                .tsp()
                .form_relationship(&self.profile, vtc_did)
                .await
                .expect("form a TSP relationship with the VTC");
        }

        pub async fn send_tsp(&self, vtc_did: &str, typ: &str, payload: Value) {
            self.send_tsp_framed(vtc_did, typ, payload, Carriage::BindingEnvelope)
                .await;
        }

        /// [`send_tsp`](Self::send_tsp), with the carriage chosen explicitly.
        ///
        /// Exists because the VTC accepts **both** shapes over TSP and a harness
        /// that can only produce one cannot test that. The default is the
        /// binding envelope, which is what every client in this workspace sends;
        /// [`Carriage::BareDocument`] is what they sent before the binding and
        /// what a peer may still send.
        #[cfg(feature = "tsp")]
        pub async fn send_tsp_framed(
            &self,
            vtc_did: &str,
            typ: &str,
            payload: Value,
            carriage: Carriage,
        ) {
            let doc = self.document(typ, vtc_did, payload).await;
            let document = serde_json::to_vec(&doc).expect("serialise Trust Task document");
            let bytes = match carriage {
                Carriage::BindingEnvelope => vta_sdk::tsp_binding::wrap_envelope(&document),
                Carriage::BareDocument => document,
            };
            let route = vec![self.mediator_did.clone(), vtc_did.to_string()];
            self.atm
                .tsp()
                .send_routed(&self.profile, &route, &bytes)
                .await
                .expect("send the Trust Task over TSP via the mediator");
        }

        /// Await the next unsolicited inbound message (no thread correlation),
        /// e.g. a pushed `credential-exchange/issue`, as `(type, payload)`.
        /// `None` on timeout.
        ///
        /// A pushed Trust Task arrives in the DIDComm binding envelope, so this
        /// reads the task's own type and payload out of the document; see
        /// [`Self::next_pushed_document`] for the whole document.
        pub async fn next_pushed(&self, timeout: Duration) -> Option<(String, Value)> {
            let doc = self.next_pushed_document(timeout).await?;
            let typ = doc["type"].as_str().unwrap_or_default().to_string();
            Some((typ, doc["payload"].clone()))
        }

        /// As [`Self::next_pushed`], but the whole Trust Task document — for a
        /// test that asserts on its proof, addressing or thread. Panics on a
        /// push that is not in the binding envelope: every task the VTC pushes
        /// is a signed document, and a bare one is the regression.
        pub async fn next_pushed_document(&self, timeout: Duration) -> Option<Value> {
            let r = self.recv_matching(|r| r.thid.is_none(), timeout).await?;
            assert_eq!(
                r.typ,
                vti_common::capability_client::TRUST_TASK_ENVELOPE_TYPE,
                "a pushed task must arrive in the binding envelope, not typed as itself: {}",
                r.body
            );
            Some(r.body)
        }

        /// Send `to` a frame it cannot read: a message **anoncrypted** to it,
        /// forwarded through the mediator like any other. The mediator stores
        /// and delivers it, counted against this client's per-peer quota; the
        /// recipient's secure unpack policy (authcrypt only) refuses it. For
        /// tests of what a node does with a frame it cannot unpack.
        pub async fn send_unreadable(&self, to: &str) {
            let msg = Message::build(
                uuid::Uuid::new_v4().to_string(),
                "https://example.org/unreadable/1.0".to_string(),
                serde_json::json!({}),
            )
            .to(to.to_string())
            .finalize();
            let (jwe, _) = self
                .atm
                .pack_encrypted(&msg, to, None, None)
                .await
                .expect("anoncrypt pack");
            self.atm
                .forward_and_send_message(
                    &self.profile,
                    false,
                    &jwe,
                    Some(&msg.id),
                    &self.mediator_did,
                    to,
                    None,
                    None,
                    false,
                )
                .await
                .expect("forward_and_send_message");
        }

        async fn send(&self, msg: &Message, to: &str) {
            let jwe = if self.sign_then_encrypt.load(Ordering::SeqCst) {
                let (jwe, meta) = self
                    .atm
                    .pack_encrypted(msg, to, Some(&self.did), Some(&self.did))
                    .await
                    .expect("pack sign-then-encrypt");
                // Proof the older-peer path really signs: without a signing
                // key the SDK would refuse rather than send unsigned, but say
                // so here rather than rely on it.
                assert!(
                    meta.sign_by_kid.is_some(),
                    "the sign-then-encrypt harness packed an unsigned message"
                );
                jwe
            } else {
                vti_common::didcomm_pack::pack_authcrypt(&self.atm, msg, to, &self.did)
                    .await
                    .expect("pack authcrypt")
            };
            self.atm
                .forward_and_send_message(
                    &self.profile,
                    false,
                    &jwe,
                    Some(&msg.id),
                    &self.mediator_did,
                    to,
                    None,
                    None,
                    false,
                )
                .await
                .expect("forward_and_send_message");
        }

        /// Return the first message (buffered or freshly received) matching
        /// `pred`, buffering non-matches; `None` once `timeout` elapses.
        async fn recv_matching<F: Fn(&Received) -> bool>(
            &self,
            pred: F,
            timeout: Duration,
        ) -> Option<Received> {
            if let Some(found) = self.take_buffered(&pred).await {
                return Some(found);
            }
            let start = tokio::time::Instant::now();
            // Pickup errors were discarded here. At a 300ms poll against a 60s
            // bound that is up to ~200 silent failures behind a single "not
            // delivered" — so a broken socket and an unsent message looked
            // identical. Counted and reported on timeout instead; still not
            // fatal, because a transient pickup error is expected and the retry
            // is the point.
            let mut poll_errors = 0usize;
            let mut last_error = String::new();
            // Every frame this client saw while waiting, matched or not. The
            // count is the discriminator the VMC-delivery flake (VTI#918) still
            // lacks: the sender's outbox is now known to report `sent=2`, so
            // either the awaited frame reached this socket (and something here
            // failed to match it) or it did not (and the loss is at the
            // mediator). "Nothing arrived" and "something arrived that I
            // ignored" are indistinguishable without this.
            let mut frames_seen = 0usize;
            // How long the live stream may stay quiet before we go and ask the
            // mediator what it is holding.
            //
            // Tuned by measurement, not taste: at 10s this suite went from 6.3s
            // to 9.2s because a contended-but-healthy wait crosses that line and
            // pays for a status round trip it never needs. At 20s a healthy run
            // never sweeps at all, while the 60s credential assertion still gets
            // two attempts — enough to recover, since one sweep is sufficient.
            const SWEEP_AFTER: Duration = Duration::from_secs(20);
            let mut last_sweep = tokio::time::Instant::now();
            while start.elapsed() < timeout {
                let next = self
                    .atm
                    .message_pickup()
                    .live_stream_next(&self.profile, Some(POLL), true)
                    .await;
                if let Err(e) = &next {
                    poll_errors += 1;
                    last_error = e.to_string();
                }
                if let Ok(Some((msg, _meta))) = next {
                    frames_seen += 1;
                    if is_error_reply(&msg.typ)
                        && self.panic_on_problem_report.load(Ordering::SeqCst)
                    {
                        // Happy-path ergonomics: surface the problem loudly rather
                        // than silently buffering it. `try_request` clears the flag
                        // so a negative/fuzz campaign classifies it instead.
                        panic!("applicant received problem-report: {}", msg.body);
                    }
                    let r = Received {
                        thid: msg.thid.clone(),
                        typ: msg.typ.clone(),
                        body: msg.body.clone(),
                    };
                    if pred(&r) {
                        return Some(r);
                    }
                    self.inbox.lock().await.push_back(r);
                }

                // Live delivery is not sufficient on its own: a message that
                // arrives while the mediator does not consider this socket live
                // is stored and never streamed, so a client that only reads the
                // live stream waits out its whole timeout while the message sits
                // in its inbox. That is the root cause of VTI#918 — fixed in
                // affinidi-messaging-mediator 0.18.16, which redelivers on
                // live-delivery activation — but a client cannot assume every
                // mediator it meets carries that fix.
                //
                // So: after a quiet spell, ask for the queue directly. Anything
                // returned goes through the same match/buffer path as a streamed
                // frame, and is acked so a later sweep does not re-fetch it.
                if last_sweep.elapsed() >= SWEEP_AFTER {
                    last_sweep = tokio::time::Instant::now();
                    if let Some(found) = self.sweep_queue(&pred).await {
                        return Some(found);
                    }
                }
            }
            if poll_errors > 0 {
                tracing::warn!(
                    poll_errors,
                    last_error = %last_error,
                    ?timeout,
                    "message pickup errored while waiting; the awaited message may have been \
                     lost to the transport rather than never sent"
                );
            }
            // Always, not only on poll errors: a clean timeout is the failure
            // mode under investigation, and this is the only record of what
            // reached the socket during it.
            tracing::warn!(
                frames_seen,
                poll_errors,
                buffered = %self.inbox_summary().await,
                mediator = %self.mediator_queue_report().await,
                ?timeout,
                "timed out waiting for a matching message",
            );
            None
        }

        /// Ask the mediator, at the moment of the timeout, what it is still
        /// holding for this client — and then actually request delivery of it.
        ///
        /// This is the fork the VMC-delivery flake (VTI#918) has been narrowed
        /// down to. The sender is cleared (`outbox drain pass sent=2 failed=0`)
        /// and the client's inbox holds no unmatched credential, so the frame
        /// did not reach the live stream. Two very different things look
        /// identical from here:
        ///
        /// - `queued=0` — the mediator never held the message, or dropped it.
        ///   The loss is at or before the mediator's queue.
        /// - `queued>0`, and a delivery request returns the missing
        ///   credential — the mediator had it all along and the **live-stream
        ///   path** never yielded it. Not a loss at all: a delivery-mechanism
        ///   bug, and the polling client is the wrong place to have been
        ///   looking.
        ///
        /// Best-effort and bounded: this runs on a path that has already
        /// failed, so it must add evidence without adding a second way to
        /// hang. Any error is reported rather than propagated.
        pub async fn mediator_queue_report(&self) -> String {
            const PROBE: Duration = Duration::from_secs(5);

            let status = match self
                .atm
                .message_pickup()
                .send_status_request(&self.profile, true, Some(PROBE))
                .await
            {
                Ok(Some(s)) => format!(
                    "queued={} bytes={} live_delivery={} longest_waited={:?}",
                    s.message_count, s.total_bytes, s.live_delivery, s.longest_waited_seconds,
                ),
                Ok(None) => "status request returned nothing".to_string(),
                Err(e) => format!("status request failed: {e}"),
            };

            // Only pull if something is actually queued: an unconditional
            // delivery request on a healthy run would consume messages a later
            // assertion is waiting for.
            let delivered = match self
                .atm
                .message_pickup()
                .send_delivery_request(&self.profile, Some(10), true)
                .await
            {
                Ok(messages) if messages.is_empty() => "delivery request: empty".to_string(),
                Ok(messages) => {
                    let types: Vec<&str> = messages.iter().map(|(m, _)| m.typ.as_str()).collect();
                    format!("delivery request returned {}: {:?}", messages.len(), types)
                }
                Err(e) => format!("delivery request failed: {e}"),
            };

            format!("{status}; {delivered}")
        }

        /// One line describing everything sitting unmatched in this client's
        /// inbox: `2 buffered: [type thid=…, type thid=none]`.
        ///
        /// Unmatched frames are buffered and, until now, never reported — so a
        /// frame that *arrived* but failed the caller's predicate looked
        /// exactly like one that never arrived. Those are a test bug and a
        /// transport bug respectively, and the VMC-delivery flake has been
        /// triaged twice without the evidence to tell them apart.
        pub async fn inbox_summary(&self) -> String {
            let inbox = self.inbox.lock().await;
            if inbox.is_empty() {
                return "0 buffered".to_string();
            }
            let entries: Vec<String> = inbox
                .iter()
                .map(|r| format!("{} thid={}", r.typ, r.thid.as_deref().unwrap_or("none"),))
                .collect();
            format!("{} buffered: [{}]", entries.len(), entries.join(", "))
        }

        /// Pull whatever the mediator has queued for this client, match it
        /// against `pred`, and buffer the rest.
        ///
        /// The counterpart to the live stream, and the reason a client is not
        /// at the mercy of one: `send_delivery_request` returns messages the
        /// mediator holds regardless of whether it ever streamed them. Fetched
        /// messages are acked with `send_messages_received` so the queue
        /// actually drains — without that, every later sweep re-fetches the
        /// same messages and buffers duplicates. Same fetch-then-ack shape as
        /// the VTA's boot drain (`vta_service::server::drain_mediator_inbox`).
        ///
        /// Best-effort: a failure here means the sweep found nothing this time,
        /// not that the wait should end. The caller keeps polling.
        async fn sweep_queue<F: Fn(&Received) -> bool>(&self, pred: &F) -> Option<Received> {
            // Ask before fetching. A `send_delivery_request` with
            // `wait_for_response` waits on a reply even when the queue is
            // empty, which is the common case on a healthy run — doing it
            // unconditionally every sweep doubled this suite's wall time
            // (6s → 12s) without ever finding a message. The status request is
            // the cheap question, and `message_count` answers it exactly.
            match self
                .atm
                .message_pickup()
                .send_status_request(&self.profile, true, Some(Duration::from_secs(2)))
                .await
            {
                Ok(Some(status)) if status.message_count == 0 => return None,
                Ok(_) => {}
                Err(e) => {
                    tracing::debug!(error = %e, "queue status request failed; skipping this sweep");
                    return None;
                }
            }

            let queued = match self
                .atm
                .message_pickup()
                .send_delivery_request(&self.profile, Some(10), true)
                .await
            {
                Ok(messages) if messages.is_empty() => return None,
                Ok(messages) => messages,
                Err(e) => {
                    tracing::debug!(error = %e, "queue sweep failed; continuing on the live stream");
                    return None;
                }
            };

            tracing::warn!(
                count = queued.len(),
                "the mediator was holding messages the live stream never delivered; \
                 swept them from the queue",
            );

            let ids: Vec<String> = queued.iter().map(|(msg, _)| msg.id.clone()).collect();
            if let Err(e) = self
                .atm
                .message_pickup()
                .send_messages_received(&self.profile, &ids, true)
                .await
            {
                // Not fatal: the messages are in hand. Un-acked ones simply
                // come back on the next sweep and are deduplicated by the
                // caller's own matching.
                tracing::debug!(error = %e, "could not ack swept messages");
            }

            let mut found = None;
            for (msg, _meta) in queued {
                let r = Received {
                    thid: msg.thid.clone(),
                    typ: msg.typ.clone(),
                    body: msg.body.clone(),
                };
                // First match wins; everything else is buffered, exactly as the
                // live-stream path does — so a sweep that pulls several
                // messages does not discard the ones this caller isn't waiting
                // for.
                if found.is_none() && pred(&r) {
                    found = Some(r);
                } else {
                    self.inbox.lock().await.push_back(r);
                }
            }
            found
        }

        async fn take_buffered<F: Fn(&Received) -> bool>(&self, pred: &F) -> Option<Received> {
            let mut inbox = self.inbox.lock().await;
            let pos = inbox.iter().position(pred)?;
            inbox.remove(pos)
        }
    }

    /// A peer the VTC reaches **over TSP**: a `did:peer` advertising only
    /// `TSPTransport` on the shared mediator, which receives the way the VTC
    /// itself does.
    ///
    /// It runs the delivery layer over its own mediator socket — a
    /// `DidCommTransport`, which classifies every frame by protocol — accepts
    /// the relationship invite a first TSP send carries (Rev 3 §7.2.2), and
    /// hands each TSP application frame's document to
    /// [`next_trust_task`](Self::next_trust_task), with the binding envelope
    /// taken off. So a test sees exactly what a TSP peer would.
    ///
    /// Advertising TSP alone is deliberate: a peer that also offered DIDComm
    /// would let a push that silently fell back to DIDComm pass a test meant to
    /// prove TSP.
    #[cfg(feature = "tsp")]
    pub struct TestTspPeer {
        atm: Arc<ATM>,
        did: String,
        /// The peer's registered profile and mediator — what a send needs.
        profile: Arc<ATMProfile>,
        mediator_did: String,
        /// `<did:peer>#key-1`, the key every document this peer sends is
        /// signed with — as [`TestJoinClient`]'s is.
        signing_secret: Secret,
        /// Whether [`request_tsp`](Self::request_tsp) has formed the
        /// relationship yet — once per peer; a second invite is refused.
        related: std::sync::atomic::AtomicBool,
        docs: Mutex<tokio::sync::mpsc::UnboundedReceiver<Value>>,
        task: tokio::task::JoinHandle<()>,
    }

    /// A [`TestTspPeer`] with its DID registered and its socket not yet open.
    #[cfg(feature = "tsp")]
    pub struct PendingTspPeer {
        did: String,
        secrets: Vec<Secret>,
        mediator_did: String,
    }

    #[cfg(feature = "tsp")]
    impl PendingTspPeer {
        /// The peer's DID — what the VTC resolves and pushes to.
        pub fn did(&self) -> &str {
            &self.did
        }

        /// Open the socket and start receiving.
        pub async fn connect(self) -> TestTspPeer {
            TestTspPeer::connect(self.did, &self.secrets, &self.mediator_did).await
        }
    }

    #[cfg(feature = "tsp")]
    impl TestTspPeer {
        /// Mint the peer's identity. Separate from [`connect`](Self::connect)
        /// because the DID has to be a local mediator account before its
        /// socket can authenticate.
        fn mint(mediator_did: &str) -> (String, Vec<Secret>) {
            Self::mint_with(Some(mediator_did))
        }

        /// Mint the identity, advertising `TSPTransport` at `mediator_did`, or
        /// no service at all when `None` — a peer the VTC can only reach over
        /// TSP once it has seen it there, as it would a `did:key` wallet.
        fn mint_with(mediator_did: Option<&str>) -> (String, Vec<Secret>) {
            use affinidi_tdk::dids::{
                OneOrMany, PeerService, PeerServiceEndpoint, PeerServiceEndpointLong,
            };

            // `TSPTransport` naming the mediator DID — the workspace convention
            // for `#tsp`, and what makes the VTC route through its own mediator
            // rather than nest.
            let services = mediator_did.map(|mediator_did| {
                vec![PeerService {
                    type_: "TSPTransport".into(),
                    endpoint: PeerServiceEndpoint::Long(OneOrMany::One(PeerServiceEndpointLong {
                        uri: mediator_did.to_string(),
                        accept: vec![],
                        routing_keys: vec![],
                    })),
                    id: None,
                }]
            });
            let (did, secrets) = DID::generate_did_peer_with_services(peer_key_roles(), services)
                .expect("mint the TSP peer's did:peer");
            assert!(
                did.len() < 1_000,
                "TSP peer did:peer is {} bytes, over the stock resolver's 1000-byte limit",
                did.len()
            );
            (did, secrets)
        }

        async fn connect(did: String, secrets: &[Secret], mediator_did: &str) -> Self {
            use affinidi_messaging_core::{InboundKind, Protocol as CoreProtocol};
            use affinidi_messaging_delivery::{InMemoryOutboxStore, MessagingService};
            use affinidi_tdk::messaging::DidCommTransport;
            use futures_util::StreamExt as _;

            let atm = Arc::new(build_atm(secrets).await);
            let profile = ATMProfile::new(&atm, None, did.clone(), Some(mediator_did.to_string()))
                .await
                .expect("TSP peer profile");
            let profile = atm
                .profile_add(&profile, false)
                .await
                .expect("register TSP peer profile");
            atm.profile_enable_websocket(&profile)
                .await
                .expect("TSP peer websocket");

            let transport: Arc<dyn affinidi_messaging_core::MessageTransport> = Arc::new(
                DidCommTransport::new((*atm).clone(), profile.clone())
                    .await
                    .expect("bind the TSP peer's transport"),
            );
            // No receipts: since delivery 0.4 a service sends one only under an
            // installed `ReceiptPolicy` (VTI-TRN-061), and no test here waits
            // on this peer confirming what the VTC pushes. Built plainly, so
            // that is stated rather than implied by a packer that never runs.
            let service = Arc::new(MessagingService::new(
                transport,
                Arc::new(InMemoryOutboxStore::default()),
            ));
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            let mut stream = service.subscribe();
            let task_atm = atm.clone();
            let own_profile = profile.clone();
            let task = tokio::spawn(async move {
                // Keep the service alive for as long as the loop reads from it.
                let _service = service;
                while let Some(inbound) = stream.next().await {
                    if inbound.message.protocol != CoreProtocol::TSP {
                        continue;
                    }
                    let Some(sender) = inbound.message.sender.clone() else {
                        continue;
                    };
                    if let InboundKind::RelationshipControl { thread_digest, .. } = inbound.kind {
                        // Accept, as the VTC's own `handle_tsp_control` does.
                        let _ = task_atm
                            .tsp()
                            .accept_relationship(&profile, &sender, thread_digest)
                            .await;
                        continue;
                    }
                    let body = vta_sdk::tsp_binding::open_envelope(&inbound.message.payload)
                        .unwrap_or_else(|_| inbound.message.payload.clone());
                    if let Ok(doc) = serde_json::from_slice::<Value>(&body) {
                        let _ = tx.send(doc);
                    }
                }
            });
            TestTspPeer {
                atm,
                did,
                profile: own_profile,
                mediator_did: mediator_did.to_string(),
                signing_secret: secrets
                    .iter()
                    .find(|s| s.id.ends_with("#key-1"))
                    .cloned()
                    .expect("the peer's did:peer carries its Ed25519 authentication key first"),
                related: std::sync::atomic::AtomicBool::new(false),
                docs: Mutex::new(rx),
                task,
            }
        }

        /// Send a signed Trust Task to `vtc_did` **over TSP** and await the
        /// reply threaded to it — the round trip a TSP client makes.
        ///
        /// The relationship is formed on the first call, as Rev 3 §7.2.2
        /// requires. Other
        /// documents that arrive meanwhile are dropped; a test that needs
        /// pushes reads them with [`next_trust_task`](Self::next_trust_task).
        /// `None` on timeout.
        pub async fn request_tsp(
            &self,
            vtc_did: &str,
            typ: &str,
            payload: Value,
            timeout: Duration,
        ) -> Option<Value> {
            if !self.related.swap(true, Ordering::SeqCst) {
                self.atm
                    .tsp()
                    .form_relationship(&self.profile, vtc_did)
                    .await
                    .expect("form a TSP relationship with the VTC");
            }
            let doc = sign_trust_task(
                wrap_trust_task(typ, &self.did, vtc_did, payload),
                &self.signing_secret,
            )
            .await;
            let id = doc["id"].clone();
            let bytes = vta_sdk::tsp_binding::wrap_envelope(
                &serde_json::to_vec(&doc).expect("serialise Trust Task document"),
            );
            let route = vec![self.mediator_did.clone(), vtc_did.to_string()];
            self.atm
                .tsp()
                .send_routed(&self.profile, &route, &bytes)
                .await
                .expect("send the Trust Task over TSP via the mediator");
            let deadline = tokio::time::Instant::now() + timeout;
            loop {
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                let reply = self.next_trust_task(left).await?;
                if reply["threadId"] == id {
                    return Some(reply);
                }
            }
        }

        /// The peer's DID — what the VTC resolves and pushes to.
        pub fn did(&self) -> &str {
            &self.did
        }

        /// The next Trust Task document this peer received over TSP, with the
        /// binding envelope off. `None` on timeout.
        pub async fn next_trust_task(&self, timeout: Duration) -> Option<Value> {
            tokio::time::timeout(timeout, self.docs.lock().await.recv())
                .await
                .ok()
                .flatten()
        }

        /// Stop the peer's receive loop and its socket.
        pub async fn shutdown(&self) {
            self.task.abort();
            self.atm.graceful_shutdown().await;
        }
    }

    /// A mock VTC serving the join-requests protocol over DIDComm, plus a
    /// connected applicant client. See module docs.
    pub struct MockVtcTransport {
        mediator: TestMediatorHandle,
        vtc_did: String,
        /// The VTC under test (state + router): seed policies / status-lists /
        /// Accepts criteria and drive admin actions (e.g. approve) over REST.
        pub vtc: TestVtc,
        /// The connected applicant.
        pub client: TestJoinClient,
        shutdown_tx: Option<watch::Sender<bool>>,
        loop_handle: Option<tokio::task::JoinHandle<()>>,
    }

    /// Block until the production DIDComm listener has published itself into
    /// `AppState.didcomm` — i.e. until outbound `send_to_member` can actually
    /// send. Bounded so a genuine wiring failure fails the test loudly instead
    /// of hanging.
    async fn await_listener(state: &AppState) {
        const LIMIT: Duration = Duration::from_secs(30);
        let deadline = tokio::time::Instant::now() + LIMIT;
        while tokio::time::Instant::now() < deadline {
            if state.didcomm.get().is_some() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("VTC DIDComm listener did not start within {LIMIT:?}");
    }

    impl MockVtcTransport {
        /// Spin up the mediator, the DIDComm-listening VTC (signers + audit +
        /// messaging wired), and a connected applicant. Returns once everything
        /// is bound and the dispatch loop is running.
        pub async fn start() -> MockVtcTransport {
            MockVtcTransport::start_inner(false, None, None).await
        }

        /// As [`start`](Self::start), with the VTC's mediator account closed the
        /// way an explicit-allow `global_acl_default` leaves it, and
        /// `[messaging] setup_acl` as given.
        pub async fn start_with_closed_account(setup_acl: bool) -> MockVtcTransport {
            MockVtcTransport::start_inner(false, None, Some(setup_acl)).await
        }

        /// As [`start`](Self::start), with community elections on: `[voting]` as given, and
        /// ballot boxes reached over this VTC's own messaging — the production link — so a
        /// ballot box on the same mediator ([`register_local_did`](Self::register_local_did))
        /// is registered, closed and read exactly as a deployed one is.
        pub async fn start_with_elections(
            voting: crate::elections::VotingConfig,
        ) -> MockVtcTransport {
            MockVtcTransport::start_inner(false, Some(voting), None).await
        }

        /// As [`start`](Self::start), but the VTC's DID additionally advertises
        /// a `TSPTransport` service — so a client can reach it over TSP and the
        /// document is honest about it.
        ///
        /// Separate from `start()` rather than folded into it because minting
        /// the services changes the VTC's identifier length, and the DIDComm
        /// suite has no reason to carry that risk. See
        /// [`TestJoinClient::send_tsp`] for the sending half.
        #[cfg(feature = "tsp")]
        pub async fn start_with_tsp() -> MockVtcTransport {
            MockVtcTransport::start_inner(true, None, None).await
        }

        /// `closed_account`: `Some(setup_acl)` closes the VTC's mediator account
        /// before its listener connects (see [`start_with_closed_account`](Self::start_with_closed_account)).
        async fn start_inner(
            advertise_tsp: bool,
            voting: Option<crate::elections::VotingConfig>,
            closed_account: Option<bool>,
        ) -> MockVtcTransport {
            // Transport identities. The applicant's is generated up front so it
            // can be registered LOCAL on the mediator (needed to open inbound).
            //
            // The mediator has to exist before the VTC's DID when that DID
            // embeds the mediator's — so mint a throwaway pair first, spawn the
            // mediator against them, then (for the TSP variant) re-mint the VTC
            // with its service block. `register_local_did` closes the cycle.
            let (vtc_did, vtc_secrets) =
                DID::generate_did_peer(peer_key_roles(), None).expect("VTC did:peer");
            let (applicant_did, applicant_secrets) =
                DID::generate_did_peer(peer_key_roles(), None).expect("applicant did:peer");

            let mediator = TestMediator::builder()
                .local_did(vtc_did.clone())
                .local_did(applicant_did.clone())
                // Rev 3 §7.2.2 makes a relationship a precondition of every
                // application message, and the invite that forms one is a
                // *direct* control message — "routed" names the reply path an
                // invite advertises, not the carriage of the invite itself. The
                // fixture default for `local_direct_delivery_allowed` is
                // `false`, so without this `relate_tsp` is refused with
                // `e.p.direct_delivery.denied` and every TSP test below is
                // dropped at the VTC with nothing to explain it.
                .local_direct_delivery(true, false)
                .spawn()
                .await
                .expect("spawn test mediator");
            let mediator_did = mediator.did().to_string();

            // Re-mint the VTC with the transports it will actually serve, and
            // register the new identifier with the running mediator.
            #[cfg(feature = "tsp")]
            let (vtc_did, vtc_secrets) = if advertise_tsp {
                let (did, secrets) =
                    mint_dual_transport_did(&mediator_did, mediator.endpoint().as_ref());
                mediator
                    .register_local_did(&did)
                    .await
                    .expect("register the dual-transport VTC as a local mediator account");
                (did, secrets)
            } else {
                (vtc_did, vtc_secrets)
            };
            #[cfg(not(feature = "tsp"))]
            let _ = advertise_tsp;

            // The VTC's transport keys, in the resolver the production DIDComm
            // listener loads its profile from. `run_didcomm_service` reads the
            // key ids out of the VTC's own DID document, so the did:peer
            // `#key-1`/`#key-2` numbering resolves without special-casing.
            let (secrets_resolver, _sr_task) = ThreadedSecretsResolver::new(None).await;
            secrets_resolver.insert_vec(&vtc_secrets).await;
            let secrets_resolver = Arc::new(secrets_resolver);

            // An ATM purely for `AppState.atm` (the REST/auth paths read it).
            // Deliberately **without** a websocket: the production listener
            // below owns the one connection this DID may hold — a second would
            // be terminated by the mediator as `w.websocket.duplicate-channel`.
            let vtc_atm = build_atm(&vtc_secrets).await;

            // VTC state: the transport did:peer is also the configured `vtc_did`
            // (so credential delivery packs from a resolvable sender). The DID
            // resolver is required — `run_didcomm_service` resolves the VTC's
            // document to learn its verification-method ids.
            let mut builder = TestVtc::builder();
            if let Some(voting) = voting {
                builder = builder.with_elections_over_messaging(voting);
            }
            let vtc = builder
                .vtc_did(vtc_did.clone())
                .with_audit(true)
                .with_signers(true)
                // Sign as the key the VTC's DID document actually lists (the
                // did:peer's Ed25519 verification key, minted first), so a
                // client that verifies the VTC's reply proofs — as
                // `vtc-client` over a session does — can check them.
                .with_credential_signer(Arc::new(crate::credentials::LocalSigner::new(
                    vtc_did.clone(),
                    vtc_secrets[0].clone(),
                )))
                .with_did_resolver(true)
                .with_public_url("https://vtc.test")
                .messaging_mediator(mediator_did.clone())
                .with_atm(vtc_atm)
                .build()
                .await;

            // A standalone did:key holder key for the applicant's VP demos.
            let holder_secret = generate_holder_secret();
            let client = TestJoinClient::connect(
                &applicant_secrets,
                applicant_did,
                mediator_did.clone(),
                holder_secret,
            )
            .await;

            // Run the **production** DIDComm listener rather than a hand-rolled
            // dispatch loop. Two things fall out of that, and the second is the
            // whole point: it serves the real router (submit / manifest /
            // status / …), and it publishes `AppState.didcomm` — the slot
            // outbound `send_to_member` reads. The old loop populated neither,
            // so `push_to_holder` always failed with "DIDComm listener not
            // running", was swallowed by the best-effort `warn!` on the
            // delivery path, and no issued credential ever reached the holder.
            let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
            let mut config = vtc.state.config.read().await.clone();
            if let Some(setup_acl) = closed_account {
                // Closed, with self-change left on so the VTC can reopen it.
                let mut closed = affinidi_messaging_test_mediator::acl::allow_all();
                closed
                    .set_access_list_mode(AccessListModeType::ExplicitAllow, true, true)
                    .expect("set the access-list mode");
                closed
                    .set_receive_forwarded(false, true, true)
                    .expect("refuse forwarded messages");
                mediator
                    .set_acl(&vtc_did, closed)
                    .await
                    .expect("close the VTC's mediator account");
                config
                    .messaging
                    .as_mut()
                    .expect("the harness configures messaging")
                    .setup_acl = setup_acl;
            }
            let state = vtc.state.clone();
            let listener_did = vtc_did.clone();
            let loop_handle = tokio::spawn(async move {
                crate::messaging::run_didcomm_service(
                    &config,
                    &secrets_resolver,
                    &listener_did,
                    state,
                    &mut shutdown_rx,
                )
                .await;
            });

            // Don't hand back a harness whose listener hasn't bound yet: the
            // `didcomm` slot is published once the service is up, so waiting on
            // it makes `start()` mean "ready to send and receive".
            await_listener(&vtc.state).await;

            MockVtcTransport {
                mediator,
                vtc_did,
                vtc,
                client,
                shutdown_tx: Some(shutdown_tx),
                loop_handle: Some(loop_handle),
            }
        }

        /// The VTC's DIDComm identity — address join messages here.
        pub fn vtc_did(&self) -> &str {
            &self.vtc_did
        }

        /// Connect a second peer that stands in for a **trust registry**: a
        /// `did:peer` advertising `DIDCommMessaging` at the shared mediator,
        /// registered as a local account so it can open an inbound channel.
        ///
        /// Lazy rather than part of [`start`](Self::start) because every peer
        /// costs a websocket, and the join suite has no registry in it.
        ///
        /// The caller owns the returned client's shutdown — [`shutdown`](Self::shutdown)
        /// only knows about the applicant.
        /// Connect a peer that advertises only `TSPTransport` and receives over
        /// TSP. See [`TestTspPeer`]. The caller owns its shutdown.
        #[cfg(feature = "tsp")]
        pub async fn connect_tsp_peer(&self) -> TestTspPeer {
            self.register_tsp_peer().await.connect().await
        }

        /// A TSP peer registered on the mediator but **not yet connected**, so
        /// what is sent to it waits at the mediator until
        /// [`PendingTspPeer::connect`]. For a test that needs to observe a
        /// message queued before it is collected — the delivery layer only
        /// counts a collection it saw the message waiting for.
        #[cfg(feature = "tsp")]
        pub async fn register_tsp_peer(&self) -> PendingTspPeer {
            self.register_tsp_peer_with(TestTspPeer::mint(self.mediator.did()))
                .await
        }

        /// A peer that receives over TSP but whose DID document advertises no
        /// transport at all — reachable over TSP only once the VTC has learned
        /// it is listening there (`tsp_reach`). Connected; the caller owns its
        /// shutdown.
        #[cfg(feature = "tsp")]
        pub async fn connect_silent_tsp_peer(&self) -> TestTspPeer {
            self.register_tsp_peer_with(TestTspPeer::mint_with(None))
                .await
                .connect()
                .await
        }

        #[cfg(feature = "tsp")]
        async fn register_tsp_peer_with(
            &self,
            (did, secrets): (String, Vec<Secret>),
        ) -> PendingTspPeer {
            self.mediator
                .register_local_did(&did)
                .await
                .expect("register the TSP peer as a local mediator account");
            PendingTspPeer {
                did,
                secrets,
                mediator_did: self.mediator.did().to_string(),
            }
        }

        pub async fn connect_registry_peer(&self) -> TestJoinClient {
            let (did, secrets) = mint_didcomm_peer(self.mediator.did());
            self.mediator
                .register_local_did(&did)
                .await
                .expect("register the registry peer as a local mediator account");
            TestJoinClient::connect(
                &secrets,
                did,
                self.mediator.did().to_string(),
                generate_holder_secret(),
            )
            .await
        }

        /// The shared mediator's DID.
        pub fn mediator_did(&self) -> &str {
            self.mediator.did()
        }

        /// Whether the mediator lets messages be forwarded to the VTC: its
        /// account is in explicit-deny mode and receives forwards.
        pub async fn vtc_account_open(&self) -> bool {
            let acl = self
                .mediator
                .get_acl(&self.vtc_did)
                .await
                .expect("read the VTC's mediator ACL")
                .expect("the VTC has a mediator account");
            acl.get_access_list_mode().0 == AccessListModeType::ExplicitDeny
                && acl.get_receive_forwarded().0
        }

        /// Register `did` as a local account on the shared mediator, so a
        /// client the test builds itself (a `VtcClient` from
        /// `connect_didcomm`, say) can open its inbound channel there.
        pub async fn register_local_did(&self, did: &str) {
            self.mediator
                .register_local_did(did)
                .await
                .expect("register a local mediator account");
        }

        /// Stop the applicant's socket, the dispatch loop, and the mediator, and
        /// wait for a clean wind-down.
        ///
        /// The applicant goes first, and it is not optional: its websocket
        /// transport runs on a task that nothing can stop by going out of scope
        /// (it transitively owns the only `Sender` for its own command channel),
        /// so a harness that skipped this left one reconnect-looping against a
        /// dead mediator for the rest of the test binary — every test adding
        /// another. See `TestJoinClient::shutdown` and vta-sdk #830.
        pub async fn shutdown(mut self) {
            self.client.shutdown().await;
            if let Some(tx) = self.shutdown_tx.take() {
                let _ = tx.send(true);
            }
            if let Some(handle) = self.loop_handle.take() {
                let _ = handle.await;
            }
            self.mediator.shutdown();
            let _ = self.mediator.join().await;
        }
    }

    /// A `did:key` Ed25519 signing `Secret` (id = `did:key:z..#z..`) for the
    /// applicant to sign demo presentations with.
    fn generate_holder_secret() -> Secret {
        let mut secret = Secret::generate_ed25519(None, None);
        let pub_mb = secret
            .get_public_keymultibase()
            .expect("holder pubkey multibase");
        secret.id = format!("did:key:{pub_mb}#{pub_mb}");
        secret
    }
}

/// Serialise a catalog-built DTG credential to the JSON body the VTC's
/// validators see, exactly as `credentials::dtg` does before signing.
///
/// The sanctioned way for a test to obtain a DTG credential. Hand-rolling the
/// JSON instead states the *implementation's* belief about the wire form
/// rather than the catalog's definition of it — so a fixture and a validator
/// can agree with each other while both disagree with what any client sends.
/// That is not hypothetical: it is how the recognition path came to match a
/// `Verifiable`-prefixed type nothing has ever issued, and reject every real
/// presentation (#1062), with a green suite throughout.
///
/// Hand-rolled JSON remains correct for malformed-input cases — the catalog
/// cannot produce a credential that is missing its own `@context`.
pub fn dtg_json(dtg: &dtg_credentials::DTGCredential) -> serde_json::Value {
    serde_json::to_value(dtg.credential()).expect("catalog credential serialises")
}

/// What every thread of this process logs, at every level, while it is held:
/// [`CapturedWarnings`] hears one thread. Only one test may hold it, and a test
/// beside it is heard too, so look for a name only this one uses.
#[cfg(test)]
pub(crate) struct ProcessLog(());

#[cfg(test)]
static PROCESS_LOG: std::sync::Mutex<Option<Vec<u8>>> = std::sync::Mutex::new(None);

#[cfg(test)]
impl ProcessLog {
    pub(crate) fn start() -> Self {
        struct Sink;
        impl std::io::Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if let Some(kept) = PROCESS_LOG.lock().unwrap().as_mut() {
                    kept.extend_from_slice(bytes);
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .with_writer(|| Sink)
                .finish(),
        )
        .expect("one test at a time listens to the whole process");
        let log = Self(());
        log.clear();
        log
    }

    pub(crate) fn clear(&self) {
        *PROCESS_LOG.lock().unwrap() = Some(Vec::new());
    }

    pub(crate) fn text(&self) -> String {
        let kept = PROCESS_LOG.lock().unwrap();
        String::from_utf8_lossy(kept.as_deref().unwrap_or_default()).into_owned()
    }
}

#[cfg(test)]
impl Drop for ProcessLog {
    fn drop(&mut self) {
        // A test that failed while it held the lock has said so already.
        if let Ok(mut kept) = PROCESS_LOG.lock() {
            *kept = None;
        }
    }
}

/// The warnings logged on this thread from [`CapturedWarnings::start`] on, for
/// the crate's own tests; or everything down to a level
/// ([`CapturedWarnings::start_at`]).
#[cfg(test)]
pub(crate) struct CapturedWarnings {
    written: Arc<std::sync::Mutex<Vec<u8>>>,
    _default: tracing::subscriber::DefaultGuard,
}

#[cfg(test)]
impl CapturedWarnings {
    pub(crate) fn start() -> Self {
        Self::start_at(tracing::Level::WARN)
    }

    pub(crate) fn start_at(level: tracing::Level) -> Self {
        struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        // While one subscriber is the only one, `tracing` asks the thread that
        // reaches an event first whether anyone wants it, and keeps the answer:
        // a test beside this one would silence the event here. With a second
        // one alive it asks them all.
        static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::WARN)
                .with_writer(std::io::sink)
                .finish()
                .into()
        });
        std::sync::LazyLock::force(&SECOND);
        let written = Arc::<std::sync::Mutex<Vec<u8>>>::default();
        let sink = written.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(level)
            .with_ansi(false)
            .with_writer(move || Sink(sink.clone()))
            .finish();
        Self {
            written,
            _default: tracing::subscriber::set_default(subscriber),
        }
    }

    pub(crate) fn text(&self) -> String {
        String::from_utf8(self.written.lock().unwrap().clone()).unwrap()
    }
}
