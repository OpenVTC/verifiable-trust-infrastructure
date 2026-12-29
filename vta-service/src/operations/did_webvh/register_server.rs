//! `register_did_with_server` — promote a serverless WebVH DID to a
//! server-managed one without re-issuing the DID identifier.
//!
//! Use case: an operator brings up a VTA in serverless mode (so the
//! DID exists locally and they publish `did.jsonl` manually or not
//! at all), then later stands up a webvh hosting server and wants
//! the VTA to publish there. Re-running setup would mint a new DID
//! with a different SCID, breaking every integration that already
//! references the existing DID. This op flips the DID's
//! `server_id` from `"serverless"` to a registered server in place,
//! pushes the existing log to the new host, and leaves the DID
//! identifier untouched.
//!
//! Invariants:
//! - DID must currently be serverless. Re-pointing a server-managed
//!   DID at a different host is a separate operation (would require
//!   coordinating teardown on the old host).
//! - Target server must already be registered via `add_webvh_server`.
//! - Local `did.jsonl` is the source of truth and is pushed
//!   verbatim; the host's prior content (if any) is overwritten.

use didwebvh_rs::url::WebVHURL;
use thiserror::Error;
use tracing::info;

use crate::audit;
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::webvh_store;

use super::{RaceDetected, RecordSnapshot};

/// `server_id` value stored on a DID record that has not yet been
/// associated with a webvh hosting server. Mirrors the literal used
/// in `create_did_webvh` and `update_did_webvh`.
const SERVERLESS_MARKER: &str = "serverless";

#[derive(Debug, Clone)]
pub struct RegisterDidWithServerParams {
    pub did: String,
    pub server_id: String,
    /// When true, asks the host to take this slot even if it is owned
    /// by a different DID. Honoured only when the caller authenticates
    /// to the host as an admin; an owner re-registering their own slot
    /// is always allowed without force (the operation is idempotent in
    /// that case). Maps to the `force` field on the host's
    /// `did/register` request.
    pub force: bool,
    /// Optional explicit hosting domain on the target server. When
    /// the host serves multiple tenant domains, this directs the
    /// register call at a specific one. Defaults to the host's
    /// caller-default → system-default chain when omitted.
    pub domain: Option<String>,
    /// Register as a stranger to the host (`account/register/0.2`, or 0.1 at an older host) instead of
    /// as a DID owner it already knows (`did/register/0.1`): the invite that
    /// admits this VTA. Requires `domain`, and refuses `force` — a stranger
    /// has no standing to take anyone's slot. On success this VTA is an owner
    /// on the host, subject to the self-registration terms the domain sets.
    pub admission: Option<crate::webvh_host::AccountAdmission>,
    /// How this VTA came to the host, sent with `admission` (attribution only).
    pub referral: Option<crate::webvh_host::AccountReferral>,
}

#[derive(Debug, Clone)]
pub struct RegisterDidWithServerResult {
    pub did: String,
    pub server_id: String,
    /// Number of log entries pushed to the host (informational —
    /// equals the local log's entry count).
    pub log_entry_count: u32,
    /// The account the host opened, when this registered by `admission`.
    pub account: Option<crate::webvh_host::HostingAccount>,
    /// What the operator should know of it, in sentences.
    pub warnings: Vec<String>,
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RegisterDidWithServerError {
    #[error("auth: {0}")]
    Auth(String),
    #[error("DID not found: {0}")]
    DidNotFound(String),
    #[error(
        "DID `{did}` is already managed by webvh server `{server_id}`. \
         Re-pointing a server-managed DID at a different host is not supported \
         — only serverless DIDs can be registered."
    )]
    AlreadyServerManaged { did: String, server_id: String },
    #[error(
        "webvh server `{0}` is not registered. \
         Add it first with `pnm did-mgmt servers add --id {0} --did <server-did>` (online) \
         or `vta did-mgmt servers add --id {0} --did <server-did>` (offline, daemon stopped)."
    )]
    ServerNotFound(String),
    #[error("DID `{0}` has no published log on disk (cannot push to server)")]
    LogMissing(String),
    #[error("transport setup failed: {0}")]
    Transport(String),
    /// The hosting server rejected the publish. Carries the typed
    /// [`AppError`] the bridge built from the remote's problem report, so
    /// its status survives to the operator: a remote "invalid path" stays a
    /// 400 and a remote "needs force" stays a 409, instead of every upstream
    /// rejection flattening into a 500 "VTA-side failure". Stringifying this
    /// is what made the real cause unreachable.
    #[error("publish to server failed: {0}")]
    Publish(AppError),
    /// Another party owns the DID's key changes (VTI-KEY-226): the log held
    /// here may be behind the one it publishes, and is not pushed.
    #[error("{0}")]
    NotOwner(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("could not derive URL from DID `{did}`: {reason}")]
    DidUrlParse { did: String, reason: String },
    /// A self-registration request that cannot be sent as asked: no domain,
    /// or `force` alongside an admission.
    #[error("invalid self-registration: {0}")]
    InvalidAdmission(String),
    /// Optimistic-concurrency race: the local DID record changed
    /// between the initial read (where we asserted serverless +
    /// looked up server + fetched log) and the final store (where
    /// we flip server_id + persist mnemonic). Wraps the structured
    /// `RaceDetected` reason from the shared snapshot helper.
    #[error(
        "DID was modified concurrently between read and write — re-run \
         `pnm did-mgmt dids register` after confirming no other operator \
         is registering the same DID. Reason: {0}"
    )]
    Conflict(RaceDetected),
}

impl From<AppError> for RegisterDidWithServerError {
    fn from(value: AppError) -> Self {
        Self::Storage(value.to_string())
    }
}

/// Push an existing serverless DID's log to a registered webvh
/// server and flip the local record's `server_id` so future
/// `update_did_webvh` calls (and therefore future `services`
/// mutations) auto-publish there.
pub async fn register_did_with_server(
    deps: &super::WebvhDeps<'_>,
    auth: &AuthClaims,
    params: RegisterDidWithServerParams,
    vta_did: Option<&str>,
    channel: &str,
) -> Result<RegisterDidWithServerResult, RegisterDidWithServerError> {
    auth.require_super_admin()
        .map_err(|e| RegisterDidWithServerError::Auth(e.to_string()))?;

    // 1. Look up the DID record. Refuse if not found, or if already
    //    server-managed. Snapshot the version-vector fields so we can
    //    detect any concurrent mutation before the final store —
    //    without this, two concurrent calls (e.g. operator + a bot
    //    that just set `server_id`, or a rollback racing the original
    //    register) both pass the serverless check then both write,
    //    and the second `store_did` clobbers the first. The local
    //    record then points at one of two upstream hosts that each
    //    think they own the DID.
    let mut record = webvh_store::get_did(deps.webvh_ks, &params.did)
        .await?
        .ok_or_else(|| RegisterDidWithServerError::DidNotFound(params.did.clone()))?;
    let snapshot = RecordSnapshot::capture(&record);

    // A restore detaches every hosted DID, so this is what an operator runs
    // next: for a DID handed over since the backup, it would put the older log
    // over the new owner's.
    if let Some(owner) =
        crate::operations::dids::holder_record::other_owner(deps.webvh_ks, &record.did).await?
    {
        return Err(RegisterDidWithServerError::NotOwner(
            crate::operations::dids::holder_record::not_owner(&record.did, &owner),
        ));
    }

    if record.server_id != SERVERLESS_MARKER {
        return Err(RegisterDidWithServerError::AlreadyServerManaged {
            did: params.did.clone(),
            server_id: record.server_id.clone(),
        });
    }

    // `force` takes a slot that holds another log. For a log signed elsewhere
    // the party that signs it may still publish there.
    let mut warnings = Vec::new();
    if params.force
        && crate::operations::dids::holder_record::row(deps.webvh_ks, &record.did)
            .await?
            .imported_at
            .is_some()
    {
        tracing::warn!(
            did = %record.did,
            server_id = %params.server_id,
            "registering an imported log with `force`"
        );
        warnings.push(format!(
            "the log of {} was imported and is now registered with `force`: if another party \
             still publishes this DID, its newer log may have been replaced. Record who owns \
             it, offline, with `vta holders set-owner`",
            record.did
        ));
    }

    // 2. Look up the target server.
    let server = webvh_store::get_server(deps.webvh_ks, &params.server_id)
        .await?
        .ok_or_else(|| RegisterDidWithServerError::ServerNotFound(params.server_id.clone()))?;

    // 3. Read the local did.jsonl. Source of truth for the push.
    let did_log = webvh_store::get_did_log(deps.webvh_ks, &params.did)
        .await?
        .ok_or_else(|| RegisterDidWithServerError::LogMissing(params.did.clone()))?;

    // A log that a key of another context than the record's added to is not
    // made the DID's by publishing it.
    if super::log_check::authorized_elsewhere(
        deps.webvh_ks,
        deps.keys_ks,
        deps.contexts_ks,
        &params.did,
        &did_log,
    )
    .await?
    {
        return Err(RegisterDidWithServerError::Publish(AppError::Conflict(
            format!(
                "the stored log of {} was signed with a key of another context than its record's, \
                 so it is not published; `vta did-mgmt dids check-logs` says what to do",
                params.did
            ),
        )));
    }

    // 4. Atomic claim-and-publish on the host (`did/register/0.1`).
    //    Single round-trip equivalent of `request_uri` + `publish_did`,
    //    batched on the host so any in-flight resolver hits either prior
    //    or new content (no empty-404 window).
    //
    //    `WebVHURL::parse_did_url` returns `path` with leading and
    //    trailing slashes (`/glenn-vta/`). The host expects the path
    //    without surrounding slashes.
    let parsed = WebVHURL::parse_did_url(&params.did).map_err(|e| {
        RegisterDidWithServerError::DidUrlParse {
            did: params.did.clone(),
            reason: e.to_string(),
        }
    })?;
    let request_path = parsed.path.trim_matches('/').to_string();

    let vta_did_value = vta_did.ok_or_else(|| {
        RegisterDidWithServerError::Transport(
            "VTA DID is not configured — complete `vta setup` before registering a DID with a \
             webvh hosting server."
                .to_string(),
        )
    })?;
    let (response, account) = match &params.admission {
        // A stranger to the host: the invite admits it, and the registration
        // opens its account and publishes this log in one commit.
        Some(admission) => {
            if params.force {
                return Err(RegisterDidWithServerError::InvalidAdmission(
                    "`force` cannot be combined with an admission: a self-registering VTA \
                     cannot take another DID's slot"
                        .into(),
                ));
            }
            let domain = params.domain.as_deref().ok_or_else(|| {
                RegisterDidWithServerError::InvalidAdmission(
                    "self-registration needs the domain to register on".into(),
                )
            })?;
            let (response, account) = super::register_account_on_server(
                deps,
                auth,
                vta_did_value,
                &server,
                domain,
                &request_path,
                &did_log,
                admission,
                params.referral.as_ref(),
            )
            .await
            .map_err(RegisterDidWithServerError::Publish)?;
            (response, Some(account))
        }
        None => {
            let response = super::register_did_atomic_on_server(
                deps,
                auth,
                vta_did_value,
                &server,
                &request_path,
                &did_log,
                params.force,
                // register-server is a follow-up call on an existing
                // serverless DID — the operator didn't pick a domain at
                // create time. Let the remote resolve via caller-default →
                // system-default. A `pnm did-mgmt dids register --domain`
                // override would flow through here as Some.
                params.domain.as_deref(),
            )
            .await
            .map_err(RegisterDidWithServerError::Publish)?;
            (response, None)
        }
    };

    // 6. Optimistic-concurrency check. Re-load the record and assert
    //    nothing changed between the initial read and now (where we're
    //    about to flip server_id + persist mnemonic). This catches a
    //    second register call (or any concurrent record-mutating op)
    //    that ran while we were doing the host round-trip — without
    //    this, the loser's `store_did` silently overwrites the
    //    winner's, and the local record points at the wrong upstream
    //    while the host actually owning the slot is left orphaned.
    let current = webvh_store::get_did(deps.webvh_ks, &params.did)
        .await?
        .ok_or_else(|| RegisterDidWithServerError::DidNotFound(params.did.clone()))?;
    snapshot
        .assert_unchanged(&current)
        .map_err(RegisterDidWithServerError::Conflict)?;

    // 7. Flip `server_id` on the local record AND persist the
    //    server-issued mnemonic (equals the path for custom-path slots).
    //    From here on, `update_did_webvh` will treat this as a
    //    server-managed DID and auto-publish on every subsequent change
    //    (including the `services` runtime mutations) using this mnemonic.
    record.server_id = params.server_id.clone();
    record.mnemonic = response.mnemonic;
    record.updated_at = crate::clock::now();
    let log_entry_count = record.log_entry_count;
    webvh_store::store_did(deps.webvh_ks, &record).await?;

    // The atomic claim-and-publish above put this exact log on the host, so
    // record its head as confirmed. The DID is only now becoming hosted — it
    // had no marker as a serverless DID and legitimately needed none — and
    // without this it would carry an absent marker into its hosted life. The
    // update path reads the marker to tell a stale caller from a local head it
    // failed to publish; seeding it here means the very first hosted update
    // starts from a known-published version rather than an unknown one.
    // Best-effort: the DID is already registered and the record already
    // flipped, so failing the whole operation over a bookkeeping write would
    // undo nothing and report failure for work that succeeded. An absent
    // marker is a state the update path already handles.
    match super::update::state_from_jsonl_pub(&did_log) {
        Ok(state) => match state.log_entries().last() {
            Some(head) => {
                if let Err(e) = webvh_store::set_published_version(
                    deps.webvh_ks,
                    &record.did,
                    head.get_version_id(),
                )
                .await
                {
                    tracing::warn!(error = %e, did = %record.did,
                        "could not record the published version after register-with-server");
                }
            }
            None => tracing::warn!(did = %record.did, "registered log has no entries"),
        },
        Err(e) => tracing::warn!(error = %e, did = %record.did,
            "could not parse the registered log to record its published version"),
    }

    // 6. Audit. Best-effort; log+swallow on error.
    let resource = format!("did:webvh:{}", record.scid);
    if let Err(e) = audit::record(
        deps.audit,
        "did.register_server",
        &auth.did,
        Some(&resource),
        "success",
        Some(channel),
        Some(&record.context_id),
    )
    .await
    {
        tracing::warn!(error = %e, "audit emission failed for did.register_server");
    }

    info!(
        channel,
        did = %record.did,
        server_id = %record.server_id,
        log_entry_count,
        "did:webvh registered with server"
    );

    Ok(RegisterDidWithServerResult {
        did: record.did,
        server_id: record.server_id,
        log_entry_count,
        account,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use affinidi_did_resolver_cache_sdk::DIDCacheClient;

    use super::*;
    use crate::didcomm_bridge::DIDCommBridge;
    use crate::store::{KeyspaceHandle, Store};
    use crate::test_support::test_app_config;
    use vta_sdk::webvh::{WebvhDidRecord, WebvhServerRecord};
    use vti_common::config::StoreConfig as VtiStoreConfig;

    async fn setup() -> (
        tempfile::TempDir,
        KeyspaceHandle,
        vta_audit::SharedAuditSink,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&VtiStoreConfig {
            data_dir: dir.path().into(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let webvh_ks = store.keyspace(crate::keyspaces::WEBVH).unwrap();
        let audit: vta_audit::SharedAuditSink =
            vta_audit::shared_keyspace_sink(store.keyspace(crate::keyspaces::AUDIT).unwrap());
        // Force the test_app_config helper to be exercised so any
        // future field addition surfaces as a test failure.
        let _ = test_app_config(dir.path().into());
        (dir, webvh_ks, audit)
    }

    fn serverless_record(did: &str) -> WebvhDidRecord {
        let now = crate::clock::now();
        WebvhDidRecord {
            did: did.into(),
            server_id: "serverless".into(),
            mnemonic: "test-mnemonic".into(),
            scid: "scid".into(),
            context_id: "vta".into(),
            portable: true,
            log_entry_count: 1,
            pre_rotation_count: 0,
            next_fragment_id: 1,
            created_at: now,
            updated_at: now,
        }
    }

    fn server_record(id: &str) -> WebvhServerRecord {
        let now = crate::clock::now();
        WebvhServerRecord {
            id: id.into(),
            did: format!("did:web:{id}.example"),
            label: None,
            created_at: now,
            updated_at: now,
        }
    }

    fn super_admin() -> AuthClaims {
        AuthClaims::unsafe_local_cli_super_admin("test")
    }

    fn other_user() -> AuthClaims {
        use vti_common::acl::Role;
        AuthClaims {
            did: "did:key:z6Mk-test".into(),
            role: Role::Admin,
            allowed_contexts: vec!["vta".into()],
            session_id: "test-session".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: Vec::new(),
            acr: String::new(),
        }
    }

    /// Concrete instances aren't used in unit tests because building
    /// a real `DIDCacheClient` requires network/cache state. The
    /// preflight checks (auth, DID lookup, server lookup, log
    /// presence, already-server-managed) all fire before transport
    /// is constructed, so we exercise them here. The transport
    /// happy path is covered by the integration test in
    /// tests/api_integration.rs.
    async fn resolver() -> DIDCacheClient {
        DIDCacheClient::new(
            affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
        )
        .await
        .unwrap()
    }

    fn bridge() -> Arc<DIDCommBridge> {
        Arc::new(DIDCommBridge::placeholder())
    }

    /// Build a [`WebvhDeps`] from the loose test parts. The preflight-path
    /// tests bail before any real key op, so the same `webvh_ks` doubles for
    /// keys / imported / contexts.
    fn deps<'a>(
        webvh_ks: &'a KeyspaceHandle,
        audit: &'a vta_audit::SharedAuditSink,
        key_engine: &'a crate::keys::engine::KeyEngine,
        resolver: &'a DIDCacheClient,
        bridge: &'a Arc<DIDCommBridge>,
    ) -> super::super::WebvhDeps<'a> {
        super::super::WebvhDeps {
            approvers: None,
            acl_ks: None,
            // Registering a DID with a server never deletes one.
            delete_cascade: None,
            keys_ks: webvh_ks,
            imported_ks: webvh_ks,
            contexts_ks: webvh_ks,
            webvh_ks,
            plans_ks: webvh_ks,
            webs_ks: None,
            audit,
            key_engine,
            did_resolver: resolver,
            didcomm_bridge: bridge,
            // Test scaffolding: no mediator socket.
            #[cfg(feature = "tsp")]
            tsp: None,
        }
    }

    #[tokio::test]
    async fn rejects_non_super_admin() {
        let (_dir, webvh_ks, audit) = setup().await;
        let resolver = resolver().await;
        let seed = crate::keys::engine::KeyEngine::new(Arc::new(
            crate::keys::seed_store::PlaintextSeedStore::new(_dir.path()),
        ));
        let bridge = bridge();
        let deps = deps(&webvh_ks, &audit, &seed, &resolver, &bridge);
        let err = register_did_with_server(
            &deps,
            &other_user(),
            RegisterDidWithServerParams {
                did: "did:webvh:scid:host:vta".into(),
                server_id: "primary".into(),
                force: false,
                domain: None,
                admission: None,
                referral: None,
            },
            None,
            "test",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, RegisterDidWithServerError::Auth(_)));
    }

    #[tokio::test]
    async fn rejects_when_did_not_found() {
        let (_dir, webvh_ks, audit) = setup().await;
        let resolver = resolver().await;
        let seed = crate::keys::engine::KeyEngine::new(Arc::new(
            crate::keys::seed_store::PlaintextSeedStore::new(_dir.path()),
        ));
        let bridge = bridge();
        let deps = deps(&webvh_ks, &audit, &seed, &resolver, &bridge);
        let err = register_did_with_server(
            &deps,
            &super_admin(),
            RegisterDidWithServerParams {
                did: "did:webvh:nonexistent:host:vta".into(),
                server_id: "primary".into(),
                force: false,
                domain: None,
                admission: None,
                referral: None,
            },
            None,
            "test",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, RegisterDidWithServerError::DidNotFound(_)));
    }

    #[tokio::test]
    async fn rejects_when_already_server_managed() {
        let (_dir, webvh_ks, audit) = setup().await;
        let did = "did:webvh:scid:host:vta";
        let mut rec = serverless_record(did);
        rec.server_id = "existing-host".into();
        webvh_store::store_did(&webvh_ks, &rec).await.unwrap();

        let resolver = resolver().await;
        let seed = crate::keys::engine::KeyEngine::new(Arc::new(
            crate::keys::seed_store::PlaintextSeedStore::new(_dir.path()),
        ));
        let bridge = bridge();
        let deps = deps(&webvh_ks, &audit, &seed, &resolver, &bridge);
        let err = register_did_with_server(
            &deps,
            &super_admin(),
            RegisterDidWithServerParams {
                did: did.into(),
                server_id: "primary".into(),
                force: false,
                domain: None,
                admission: None,
                referral: None,
            },
            None,
            "test",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            RegisterDidWithServerError::AlreadyServerManaged { .. }
        ));
    }

    #[tokio::test]
    async fn rejects_when_server_not_registered() {
        let (_dir, webvh_ks, audit) = setup().await;
        let did = "did:webvh:scid:host:vta";
        webvh_store::store_did(&webvh_ks, &serverless_record(did))
            .await
            .unwrap();
        webvh_store::store_did_log(&webvh_ks, did, "{}\n")
            .await
            .unwrap();

        let resolver = resolver().await;
        let seed = crate::keys::engine::KeyEngine::new(Arc::new(
            crate::keys::seed_store::PlaintextSeedStore::new(_dir.path()),
        ));
        let bridge = bridge();
        let deps = deps(&webvh_ks, &audit, &seed, &resolver, &bridge);
        let err = register_did_with_server(
            &deps,
            &super_admin(),
            RegisterDidWithServerParams {
                did: did.into(),
                server_id: "missing-host".into(),
                force: false,
                domain: None,
                admission: None,
                referral: None,
            },
            None,
            "test",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, RegisterDidWithServerError::ServerNotFound(_)));
    }

    #[tokio::test]
    async fn rejects_when_log_missing() {
        let (_dir, webvh_ks, audit) = setup().await;
        let did = "did:webvh:scid:host:vta";
        webvh_store::store_did(&webvh_ks, &serverless_record(did))
            .await
            .unwrap();
        webvh_store::store_server(&webvh_ks, &server_record("primary"))
            .await
            .unwrap();
        // Note: no `store_did_log` call.

        let resolver = resolver().await;
        let seed = crate::keys::engine::KeyEngine::new(Arc::new(
            crate::keys::seed_store::PlaintextSeedStore::new(_dir.path()),
        ));
        let bridge = bridge();
        let deps = deps(&webvh_ks, &audit, &seed, &resolver, &bridge);
        let err = register_did_with_server(
            &deps,
            &super_admin(),
            RegisterDidWithServerParams {
                did: did.into(),
                server_id: "primary".into(),
                force: false,
                domain: None,
                admission: None,
                referral: None,
            },
            None,
            "test",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, RegisterDidWithServerError::LogMissing(_)));
    }

    /// The `Conflict` error variant must map cleanly through to the
    /// HTTP 409 / DIDComm `e.p.msg.conflict` boundary. Pin the
    /// constructor wiring so the route + DIDComm error mappers (which
    /// match exhaustively on this enum) stay in sync if a future
    /// edit changes the variant shape.
    ///
    /// Real end-to-end concurrent-call coverage lives at the
    /// integration layer (would need two host clients racing the
    /// same DID); the within-op snapshot mechanism itself is unit-
    /// tested in `super::concurrency::tests`.
    #[test]
    fn conflict_variant_carries_race_reason() {
        use super::super::RaceDetected;
        let err = RegisterDidWithServerError::Conflict(RaceDetected::ServerIdChanged {
            did: "did:webvh:foo".into(),
            expected: "serverless".into(),
            current: "webvh-prod".into(),
        });
        let msg = err.to_string();
        assert!(
            msg.contains("modified concurrently"),
            "user-facing wrapper text missing: {msg}"
        );
        assert!(msg.contains("serverless"), "race reason inlined: {msg}");
        assert!(msg.contains("webvh-prod"), "race reason inlined: {msg}");
        assert!(matches!(err, RegisterDidWithServerError::Conflict(_)));
    }
}
