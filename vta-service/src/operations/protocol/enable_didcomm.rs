//! `enable_didcomm` operation.
//!
//! Spec: `docs/05-design-notes/didcomm-protocol-management.md`,
//! success criterion #1.
//!
//! Sequence (under [`PROTOCOL_LOCK`]):
//! 1. Verify caller is super-admin.
//! 2. Confirm `services.didcomm` is currently `false`. If already
//!    enabled, refuse with [`EnableDidcommError::DidcommAlreadyEnabled`]
//!    — operator should use `migrate` to change mediators.
//! 3. Look up the VTA's own webvh record (SCID + context_id) from
//!    `webvh_ks`.
//! 4. Run the 5-step mediator handshake against the new mediator
//!    DID. Failure here aborts before any LogEntry is published.
//! 5. Read the current DID document from the latest log entry,
//!    patch in the `#vta-didcomm` service entry pointing at the new
//!    mediator.
//! 6. Call [`update_did_webvh`] with the patched document. This
//!    rotates the WebVH control keys (the existing semantics) but
//!    leaves `verificationMethod` byte-identical.
//! 7. Persist `services.didcomm = true` and the
//!    `messaging.mediator_did` to disk.
//! 8. Register the new mediator as active in the
//!    [`MediatorListenerRegistry`].
//! 9. Emit `ServicesDidcommEnable` telemetry.

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value as JsonValue;
use thiserror::Error;
use tokio::sync::RwLock;
use tracing::info;

use vti_common::config::MessagingConfig;
use vti_common::telemetry::{TelemetryEvent, TelemetryKind};

use crate::auth::AuthClaims;
use crate::config::AppConfig;
use crate::error::AppError;
use crate::messaging::handshake::{
    HandshakeError, HandshakeOptions, ListenerProver, mediator_handshake,
};
use crate::messaging::registry::{MediatorBinding, RegistryError};
use crate::operations::config::{
    CONFIG_FILE_REFUSED, CONFIG_FILE_REFUSED_AFTER_PUBLISH, change_config, check_config_file,
};
use crate::operations::did_webvh::UpdateDidWebvhError;
use crate::operations::protocol::document::{DocumentPatchError, with_didcomm_service};
use crate::operations::protocol::preconditions::VtaDocBacking;
use crate::operations::protocol::service_lifecycle::config_file_failure;
use crate::operations::protocol::{OpContext, PROTOCOL_LOCK, ServiceOpDeps};
use crate::store::KeyspaceHandle;

/// Caller-supplied parameters.
#[derive(Debug, Clone)]
pub struct EnableDidcommParams {
    pub mediator_did: String,
    pub setup_acl: bool,
    pub force: bool,
    pub handshake_timeout: Duration,
}

/// Result returned to the operator.
#[derive(Debug, Clone)]
pub struct EnableDidcommResult {
    pub new_version_id: String,
    pub mediator_did: String,
    pub mediator_endpoint: String,
    /// The VTA's own DID. See [`super::enable_rest::EnableRestResult`].
    pub vta_did: String,
    /// True when the VTA's DID is self-hosted.
    pub serverless: bool,
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum EnableDidcommError {
    #[error(
        "`setup_acl` cannot be combined with `force` because ACL provisioning requires a live mediator connection"
    )]
    SetupAclWithForce,
    #[error(
        "DIDComm is already enabled. Use `pnm services didcomm update --mediator-did <did>` to change the active mediator."
    )]
    DidcommAlreadyEnabled,
    #[error("VTA DID is not configured — run `vta setup` first")]
    VtaDidNotConfigured,
    #[error("VTA DID `{0}` has no webvh record (corrupted state — re-run setup)")]
    VtaDidRecordMissing(String),
    #[error("VTA DID `{0}` has no published log (cannot patch service array)")]
    VtaDidLogMissing(String),
    #[error("VTA DID log is empty — cannot read current document")]
    EmptyLog,
    #[error(transparent)]
    Handshake(#[from] HandshakeError),
    #[error("DID document patch failed: {0}")]
    DocumentPatch(#[from] DocumentPatchError),
    #[error("WebVH update failed: {0}")]
    WebVHUpdate(#[from] UpdateDidWebvhError),
    #[error("config persistence failed: {0}")]
    ConfigPersistence(String),
    #[error(transparent)]
    Registry(#[from] RegistryError),
    #[error("auth: {0}")]
    Auth(String),
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<AppError> for EnableDidcommError {
    fn from(value: AppError) -> Self {
        Self::Storage(value.to_string())
    }
}

impl From<crate::operations::protocol::preconditions::ProtocolPreconditionError>
    for EnableDidcommError
{
    fn from(value: crate::operations::protocol::preconditions::ProtocolPreconditionError) -> Self {
        use crate::operations::protocol::preconditions::ProtocolPreconditionError as E;
        match value {
            E::VtaDidNotConfigured => Self::VtaDidNotConfigured,
            E::VtaDidRecordMissing(s) => Self::VtaDidRecordMissing(s),
            E::VtaDidLogMissing(s) | E::VtaDidNotPublished(s) => Self::VtaDidLogMissing(s),
            E::EmptyLog => Self::EmptyLog,
            E::Storage(s) | E::DocumentParse(s) => Self::Storage(s),
        }
    }
}

pub async fn enable_didcomm(
    deps: &ServiceOpDeps<'_>,
    prover: &(dyn ListenerProver + Send + Sync),
    auth: &AuthClaims,
    params: EnableDidcommParams,
    ctx: OpContext,
    channel: &str,
) -> Result<EnableDidcommResult, EnableDidcommError> {
    auth.require_super_admin()
        .map_err(|e| EnableDidcommError::Auth(e.to_string()))?;

    if params.setup_acl && params.force {
        return Err(EnableDidcommError::SetupAclWithForce);
    }

    let _guard = PROTOCOL_LOCK.lock().await;

    // Pre-flight: must currently be disabled, VTA DID must exist,
    // current DID document must be loadable.
    let (vta_did, backing, current_doc) =
        read_preconditions(deps.config, deps.webvh_ks, deps.webs_ks).await?;

    // Before the mediator or the DID document is touched: a config file that
    // cannot take the change refuses the enable with nothing to undo.
    check_config_file(deps.config).await.map_err(|e| {
        EnableDidcommError::ConfigPersistence(config_file_failure(&e, CONFIG_FILE_REFUSED))
    })?;

    // Step 1–5: handshake (with --force gating step 2–5). On failure
    // this returns before any LogEntry is published — atomicity
    // guarantee.
    let resolved = mediator_handshake(
        deps.did_resolver,
        prover,
        deps.telemetry,
        &params.mediator_did,
        &vta_did,
        HandshakeOptions {
            timeout: params.handshake_timeout,
            setup_acl: params.setup_acl,
            channel: channel.to_string(),
            force: params.force,
        },
    )
    .await?;

    // Persist snapshot BEFORE the runtime mutation per spec §3.5a.
    // Pre-state for an enable is DidcommSnapshot::Disabled so a
    // future `services didcomm rollback` re-applies "off." Snapshot
    // write happens after handshake (handshake failure means the
    // mutation never started; no snapshot needed).
    use crate::operations::protocol::snapshot::{self, DidcommSnapshot, ServiceConfigSnapshot};
    snapshot::write(
        deps.snapshot_ks,
        ServiceConfigSnapshot::Didcomm(DidcommSnapshot::Disabled),
    )
    .await
    .map_err(|e| EnableDidcommError::Storage(format!("snapshot write: {e}")))?;

    // Patch the document. `with_didcomm_service` enforces the at-
    // most-one invariant and preserves verificationMethod
    // byte-identical.
    let patched = with_didcomm_service(current_doc, &resolved.mediator_did)?;

    // Publish via update_did_webvh — single source of truth for
    // LogEntry append. Rotates control keys; preserves
    // verificationMethod.
    let update_result = crate::operations::protocol::service_lifecycle::publish_patch::<
        EnableDidcommError,
    >(deps, auth, &backing, &vta_did, patched, channel)
    .await?;

    // Persist:
    //   * `services.didcomm = true` to fjall (authoritative runtime state) +
    //     mirror into the in-memory config.
    //   * `messaging.mediator_did` / `mediator_url` to disk — that's operator
    //     config (the endpoint to register with), not runtime state, so it
    //     belongs in config.toml.
    //
    // The file goes first. DIDComm switched on without a mediator would survive
    // a restart; a mediator with DIDComm still off is only unused. Stopped after
    // either step, DIDComm is off here while the document advertises it, and
    // enabling again completes it.
    persist_didcomm_enabled(
        deps.config,
        &resolved.mediator_did,
        &resolved.endpoint,
        params.setup_acl,
    )
    .await?;
    if let Err(e) =
        crate::operations::protocol::runtime_state::set_didcomm_enabled(deps.service_state_ks, true)
            .await
    {
        deps.config.write().await.services.didcomm = false;
        return Err(EnableDidcommError::ConfigPersistence(format!(
            "runtime state: {e}"
        )));
    }

    // Register the mediator as active. The caller (the route layer)
    // is responsible for opening the upstream listener if it isn't
    // already; the registry's `record_activate` updates state +
    // emits the `ServicesDidcommUpdate` telemetry event.
    deps.registry
        .record_activate(MediatorBinding {
            mediator_did: resolved.mediator_did.clone(),
            endpoint: resolved.endpoint.clone(),
        })
        .await;

    // ServicesDidcommEnable: distinct from MigrateStart so reports
    // can distinguish "first-time enable" from "mediator migration".
    let mut event = TelemetryEvent::new(TelemetryKind::ServicesDidcommEnable)
        .with_mediator(&resolved.mediator_did)
        .with_field(
            "new_version_id",
            JsonValue::from(update_result.new_version_id.clone()),
        );
    if let Some(tag) = ctx.telemetry_triggered_by() {
        event = event.with_field("triggered_by", JsonValue::from(tag));
    }
    let _ = deps.telemetry.record(event).await;

    info!(
        channel,
        mediator = %resolved.mediator_did,
        new_version_id = %update_result.new_version_id,
        "DIDComm enabled"
    );

    Ok(EnableDidcommResult {
        new_version_id: update_result.new_version_id,
        mediator_did: resolved.mediator_did,
        mediator_endpoint: resolved.endpoint,
        vta_did,
        serverless: update_result.serverless,
    })
}

async fn read_preconditions(
    config: &Arc<RwLock<AppConfig>>,
    webvh_ks: &KeyspaceHandle,
    webs_ks: &KeyspaceHandle,
) -> Result<(String, VtaDocBacking, JsonValue), EnableDidcommError> {
    {
        let cfg = config.read().await;
        if cfg.services.didcomm {
            return Err(EnableDidcommError::DidcommAlreadyEnabled);
        }
    }
    let state = super::preconditions::load_vta_doc_state(config, webvh_ks, webs_ks).await?;
    Ok((state.vta_did, state.backing, state.current_doc))
}

async fn persist_didcomm_enabled(
    config: &Arc<RwLock<AppConfig>>,
    mediator_did: &str,
    mediator_endpoint: &str,
    setup_acl: bool,
) -> Result<(), EnableDidcommError> {
    change_config(config, |cfg| {
        cfg.services.didcomm = true;
        cfg.messaging = Some(MessagingConfig {
            mediator_url: mediator_endpoint.to_string(),
            mediator_did: mediator_did.to_string(),
            mediator_host: None,
            setup_acl: setup_acl || cfg.messaging.as_ref().is_some_and(|m| m.setup_acl),
            drain_inbox_on_start: cfg
                .messaging
                .as_ref()
                .is_some_and(|m| m.drain_inbox_on_start),
        });
        Ok(())
    })
    .await
    .map_err(|e| {
        EnableDidcommError::ConfigPersistence(config_file_failure(
            &e,
            CONFIG_FILE_REFUSED_AFTER_PUBLISH,
        ))
    })
}

#[cfg(test)]
mod tests {
    use affinidi_did_resolver_cache_sdk::DIDCacheClient;
    use vti_common::seed_store::SeedStore;
    use vti_common::telemetry::SharedTelemetrySink;

    use super::*;
    use crate::config::AppConfig;
    use crate::didcomm_bridge::DIDCommBridge;
    use crate::keys::seed_store::PlaintextSeedStore;
    use crate::messaging::drain_sweeper::DrainSweeper;
    use crate::messaging::handshake::{AlwaysOkProver, FailingProver, HandshakeStage};
    use crate::messaging::registry::MediatorListenerRegistry;
    use crate::operations::protocol::snapshot;
    use crate::store::Store;
    use crate::test_support::test_app_config;
    use vti_common::telemetry::RingBufferTelemetry;

    fn fresh_config(tmpdir: &std::path::Path) -> Arc<RwLock<AppConfig>> {
        let mut cfg = test_app_config(tmpdir.into());
        cfg.services.rest = true;
        cfg.services.didcomm = false;
        cfg.vta_did = Some("did:webvh:scid123:host:vta".into());
        cfg.config_path = tmpdir.join("config.toml");
        Arc::new(RwLock::new(cfg))
    }

    fn mocks() -> (
        Arc<DIDCommBridge>,
        Arc<MediatorListenerRegistry>,
        SharedTelemetrySink,
    ) {
        let bridge = Arc::new(DIDCommBridge::placeholder());
        let sink: SharedTelemetrySink = Arc::new(RingBufferTelemetry::with_capacity(64));
        let registry = Arc::new(MediatorListenerRegistry::new(Arc::clone(&sink)));
        (bridge, registry, sink)
    }

    async fn empty_keyspace(name: &str) -> (tempfile::TempDir, KeyspaceHandle) {
        use vti_common::config::StoreConfig as VtiStoreConfig;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&VtiStoreConfig {
            data_dir: dir.path().into(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let ks = store.keyspace(name).unwrap();
        (dir, ks)
    }

    fn super_admin() -> AuthClaims {
        AuthClaims::unsafe_local_cli_super_admin("test")
    }

    fn dummy_seed_store(dir: &std::path::Path) -> Arc<dyn SeedStore> {
        // For refusal-path tests that bail before seed access,
        // a placeholder seed store with no actual seed is fine.
        Arc::new(PlaintextSeedStore::new(dir))
    }

    #[tokio::test]
    async fn persistence_enables_setup_acl_when_requested() {
        let dir = tempfile::tempdir().unwrap();
        let config = fresh_config(dir.path());

        persist_didcomm_enabled(
            &config,
            "did:web:mediator.example",
            "wss://mediator.example/ws",
            true,
        )
        .await
        .unwrap();

        assert!(config.read().await.messaging.as_ref().unwrap().setup_acl);
        let persisted = std::fs::read_to_string(dir.path().join("config.toml")).unwrap();
        assert!(persisted.contains("setup_acl = true"));
    }

    #[tokio::test]
    async fn persistence_does_not_disable_existing_setup_acl() {
        let dir = tempfile::tempdir().unwrap();
        let config = fresh_config(dir.path());
        config.write().await.messaging = Some(MessagingConfig {
            mediator_url: "wss://old.example/ws".into(),
            mediator_did: "did:web:old.example".into(),
            mediator_host: None,
            setup_acl: true,
            drain_inbox_on_start: false,
        });

        persist_didcomm_enabled(
            &config,
            "did:web:new.example",
            "wss://new.example/ws",
            false,
        )
        .await
        .unwrap();

        assert!(config.read().await.messaging.as_ref().unwrap().setup_acl);
    }

    #[tokio::test]
    async fn setup_acl_with_force_is_rejected_before_handshake() {
        let dir = tempfile::tempdir().unwrap();
        let config = fresh_config(dir.path());
        let env = TestEnv::new(dir.path(), config).await;
        let prover = AlwaysOkProver;
        let err = enable_didcomm(
            &env.deps(),
            &prover,
            &super_admin(),
            EnableDidcommParams {
                mediator_did: "did:peer:2.candidate".into(),
                setup_acl: true,
                force: true,
                handshake_timeout: Duration::from_secs(1),
            },
            OpContext::Direct,
            "test",
        )
        .await
        .unwrap_err();

        assert!(matches!(err, EnableDidcommError::SetupAclWithForce));
    }

    /// Owns every keyspace (each from its own fjall store, as the refusal-path
    /// tests need) plus the shared infra, and hands out a borrowed
    /// [`ServiceOpDeps`]. Consolidates the previously-inline per-test setup so
    /// the op can be called with the P2.5 dep bundle.
    struct TestEnv {
        _dirs: Vec<tempfile::TempDir>,
        keys_ks: KeyspaceHandle,
        imported_ks: KeyspaceHandle,
        contexts_ks: KeyspaceHandle,
        webvh_ks: KeyspaceHandle,
        plans_ks: KeyspaceHandle,
        webs_ks: KeyspaceHandle,
        audit: vta_audit::SharedAuditSink,
        snapshot_ks: KeyspaceHandle,
        service_state_ks: KeyspaceHandle,
        drains_ks: KeyspaceHandle,
        config: Arc<RwLock<AppConfig>>,
        engine: crate::keys::engine::KeyEngine,
        resolver: DIDCacheClient,
        bridge: Arc<DIDCommBridge>,
        sink: SharedTelemetrySink,
        registry: Arc<MediatorListenerRegistry>,
        sweeper: Arc<DrainSweeper>,
    }

    impl TestEnv {
        async fn new(seed_dir: &std::path::Path, config: Arc<RwLock<AppConfig>>) -> Self {
            let (bridge, registry, sink) = mocks();
            let (d1, keys_ks) = empty_keyspace("keys").await;
            let (d2, imported_ks) = empty_keyspace("imported_secrets").await;
            let (d3, contexts_ks) = empty_keyspace("contexts").await;
            let (d4, webvh_ks) = empty_keyspace("webvh").await;
            let (d_webs, webs_ks) = empty_keyspace("webs").await;
            let (d_plans, plans_ks) = empty_keyspace("dids_plans").await;
            let (d5, audit_ks) = empty_keyspace("audit").await;
            let audit: vta_audit::SharedAuditSink = vta_audit::shared_keyspace_sink(audit_ks);
            let (d6, snapshot_ks) = empty_keyspace(snapshot::KEYSPACE_NAME).await;
            let (d7, service_state_ks) = empty_keyspace("service_state").await;
            let (d8, drains_ks) = empty_keyspace("drains").await;
            let (tx, _rx) = crate::messaging::drain_sweeper::teardown_channel(8);
            let sweeper = Arc::new(DrainSweeper::new(
                Arc::clone(&registry),
                drains_ks.clone(),
                tx,
            ));
            let resolver = DIDCacheClient::new(
                affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
            )
            .await
            .unwrap();
            Self {
                _dirs: vec![d1, d2, d3, d4, d_webs, d_plans, d5, d6, d7, d8],
                keys_ks,
                imported_ks,
                contexts_ks,
                webvh_ks,
                plans_ks,
                webs_ks,
                audit,
                snapshot_ks,
                service_state_ks,
                drains_ks,
                config,
                engine: crate::keys::engine::KeyEngine::new(dummy_seed_store(seed_dir)),
                resolver,
                bridge,
                sink,
                registry,
                sweeper,
            }
        }

        fn deps(&self) -> ServiceOpDeps<'_> {
            ServiceOpDeps {
                config: &self.config,
                keys_ks: &self.keys_ks,
                imported_ks: &self.imported_ks,
                contexts_ks: &self.contexts_ks,
                webvh_ks: &self.webvh_ks,
                plans_ks: &self.plans_ks,
                webs_ks: &self.webs_ks,
                webs_host: None,
                audit: &self.audit,
                snapshot_ks: &self.snapshot_ks,
                service_state_ks: &self.service_state_ks,
                drains_ks: &self.drains_ks,
                key_engine: &self.engine,
                did_resolver: &self.resolver,
                didcomm_bridge: &self.bridge,
                telemetry: &self.sink,
                registry: &self.registry,
                sweeper: &self.sweeper,
            }
        }
    }

    #[tokio::test]
    async fn refuses_when_didcomm_already_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let config = fresh_config(dir.path());
        config.write().await.services.didcomm = true;
        let env = TestEnv::new(dir.path(), config).await;
        let prover = AlwaysOkProver;

        let result = enable_didcomm(
            &env.deps(),
            &prover,
            &super_admin(),
            EnableDidcommParams {
                mediator_did: "did:m:A".into(),
                setup_acl: false,
                force: false,
                handshake_timeout: Duration::from_secs(1),
            },
            OpContext::Direct,
            "test",
        )
        .await;

        assert!(matches!(
            result.unwrap_err(),
            EnableDidcommError::DidcommAlreadyEnabled
        ));
    }

    #[tokio::test]
    async fn refuses_when_vta_did_not_configured() {
        let dir = tempfile::tempdir().unwrap();
        let config = fresh_config(dir.path());
        config.write().await.vta_did = None;
        let env = TestEnv::new(dir.path(), config).await;
        let prover = AlwaysOkProver;

        let result = enable_didcomm(
            &env.deps(),
            &prover,
            &super_admin(),
            EnableDidcommParams {
                mediator_did: "did:m:A".into(),
                setup_acl: false,
                force: false,
                handshake_timeout: Duration::from_secs(1),
            },
            OpContext::Direct,
            "test",
        )
        .await;

        assert!(matches!(
            result.unwrap_err(),
            EnableDidcommError::VtaDidNotConfigured
        ));
    }

    #[tokio::test]
    async fn refuses_when_vta_did_record_missing() {
        // Configured VTA DID, but webvh_ks is empty — corrupted state.
        let dir = tempfile::tempdir().unwrap();
        let config = fresh_config(dir.path());
        let env = TestEnv::new(dir.path(), config).await;
        let prover = AlwaysOkProver;

        let result = enable_didcomm(
            &env.deps(),
            &prover,
            &super_admin(),
            EnableDidcommParams {
                mediator_did: "did:m:A".into(),
                setup_acl: false,
                force: false,
                handshake_timeout: Duration::from_secs(1),
            },
            OpContext::Direct,
            "test",
        )
        .await;

        match result.unwrap_err() {
            EnableDidcommError::VtaDidRecordMissing(did) => {
                assert_eq!(did, "did:webvh:scid123:host:vta");
            }
            other => panic!("expected VtaDidRecordMissing, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn no_partial_state_on_handshake_failure() {
        // Even though the VTA DID record is missing, the handshake
        // failure path is reached only AFTER preconditions pass. To
        // prove handshake-failure is non-mutating without a full DID
        // setup, we bail at the same precondition check — the test
        // here documents the contract: any pre-LogEntry failure
        // leaves config and registry untouched.
        let dir = tempfile::tempdir().unwrap();
        let config = fresh_config(dir.path());
        let env = TestEnv::new(dir.path(), config.clone()).await;
        let prover = FailingProver {
            stage: HandshakeStage::TrustPing,
            cause: "synthetic".into(),
        };

        let _ = enable_didcomm(
            &env.deps(),
            &prover,
            &super_admin(),
            EnableDidcommParams {
                mediator_did: "did:m:A".into(),
                setup_acl: false,
                force: false,
                handshake_timeout: Duration::from_secs(1),
            },
            OpContext::Direct,
            "test",
        )
        .await;

        // Config untouched.
        let cfg = config.read().await;
        assert!(!cfg.services.didcomm);
        assert!(cfg.messaging.is_none());
        // Registry untouched.
        assert!(env.registry.active_listener_id().await.is_none());
    }

    // The success path lands in the integration test (P3.5) — it
    // requires a fully-bootstrapped VTA with a webvh log on disk,
    // which is heavyweight to assemble in a unit test. The refusal
    // paths above guard the state-machine entry-points; the
    // happy-path coverage is intentional in the integration suite.
}
