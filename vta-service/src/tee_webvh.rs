//! Persist the auto-generated serverless VTA did:webvh identity into the
//! `webvh` keyspace.
//!
//! In TEE mode [`vta_tee::did_autogen::maybe_generate_vta_did`] mints the VTA's
//! own did:webvh from the KMS-bootstrapped seed and stores the DID + did.jsonl
//! log under the `KEYS` / `BOOTSTRAP` keyspaces (`tee:vta_did`, `tee:did_log`).
//! It does *not* go through [`crate::operations::did_webvh`]'s create flow, so
//! the `webvh` keyspace — which `list_services`, the self-DID resolver preload
//! ([`crate::server`]'s `preload_self_did_document`) and
//! `/.well-known/did.jsonl` all read via [`crate::webvh_store`] — is left
//! empty. `GET /services` then 500s with `VtaDidRecordMissing` and the VTA's
//! own DID is unresolvable, so no client can authcrypt to it.
//!
//! This module bridges that gap: after auto-generation it idempotently
//! backfills the `webvh` keyspace with the DID *record* (`did:{did}`) and *log*
//! (`log:{did}`) so those read paths work on both fresh generation and restore,
//! without going through the full create flow (which would try to publish to a
//! hosting server the serverless VTA doesn't have).
//!
//! That is the level-1 identity's path, the default for a template (again
//! since 2026-12-17). At key assurance level 2, the explicit choice
//! (`[tee.kms] key_assurance_level = 2`), [`maybe_generate_key_role_vta_did`] mints
//! the identity here instead, through the creation flow `vta setup` runs, which
//! writes the record and the log itself; the backfill leaves such an identity
//! alone.

use std::sync::Arc;

use tracing::{info, warn};

use vta_sdk::webvh::WebvhDidRecord;
use vti_common::error::AppError;

use crate::config::AppConfig;
use crate::first_boot::FirstBootAuthority;
use crate::keys::seed_store::SeedStore;
use crate::operations::did_webvh::key_roles::{KeyRoleCreateError, OWN_IDENTITY_CONTEXT};
use crate::store::{KeyspaceHandle, Store};
use crate::tee::did_autogen::VTA_DID_STORE_KEY;
use crate::webvh_store;

/// The `KEYS`-keyspace key that `vta_tee::did_autogen` writes the encrypted
/// did.jsonl log under.
///
/// Taken from the writer rather than re-typed: this module is `cfg(tee)` and
/// `crate::tee` is already `pub use vta_tee`, so there is no dependency to
/// avoid — only a literal to keep in sync, which is the failure mode.
use crate::tee::did_autogen::DID_LOG_STORE_KEY as TEE_DID_LOG_STORE_KEY;

/// Idempotently persist the serverless VTA did:webvh record + log into the
/// `webvh` keyspace.
///
/// No-op for non-`did:webvh` identities and whenever the records are already
/// present, so it is safe to call unconditionally on every boot after DID
/// auto-generation — a rebuild + reboot repairs an already-generated DID
/// without wiping state (which would rotate the DID).
pub async fn backfill_serverless_webvh_identity(
    store: &Store,
    storage_encryption_key: Option<[u8; 32]>,
    vta_did: &str,
) -> Result<(), AppError> {
    // Only serverless did:webvh identities live in the webvh keyspace.
    if !vta_did.starts_with("did:webvh:") {
        return Ok(());
    }

    let with_enc = |ks: KeyspaceHandle| match storage_encryption_key {
        Some(key) => ks.with_encryption(key),
        None => ks,
    };
    let webvh_ks = with_enc(store.keyspace(crate::keyspaces::WEBVH)?);

    // A key-role identity (minted at level 2, or raised) is committed with its
    // record and log in this keyspace and read strictly from then on. Never
    // backfill it: the `tee:did_log` copy is the first entry, and serving it in
    // place of a lost log would hand boot a document whose keys a later
    // rotation retired. A missing log must refuse the start instead
    // (`own_raise::refuse_boot_if_unreadable`).
    let log_did = crate::self_keys::key_record_did_for(vta_did, Some(&webvh_ks)).await;
    if webvh_store::own_raised(&webvh_ks, &log_did).await? {
        return Ok(());
    }

    let mut persisted = false;

    // Log (`log:{did}`): copy the did.jsonl the autogen wrote under the `KEYS`
    // keyspace. Read by the resolver preload, `list_services`, and well-known.
    if webvh_store::get_did_log(&webvh_ks, vta_did)
        .await?
        .is_none()
    {
        let keys_ks = with_enc(store.keyspace(crate::keyspaces::KEYS)?);
        if let Some(bytes) = keys_ks.get_raw(TEE_DID_LOG_STORE_KEY).await? {
            let log_content = String::from_utf8(bytes).map_err(|e| {
                AppError::Internal(format!("corrupt stored VTA did.jsonl log: {e}"))
            })?;
            refuse_key_role_backfill(vta_did, &log_content)?;
            webvh_store::store_did_log(&webvh_ks, vta_did, &log_content).await?;
            persisted = true;
        }
    }

    // Record (`did:{did}`): required by `list_services` and the did
    // update/rotate ops via `webvh_store::get_did`.
    if webvh_store::get_did(&webvh_ks, vta_did).await?.is_none() {
        let record = build_serverless_webvh_record(vta_did);
        webvh_store::store_did(&webvh_ks, &record).await?;
        persisted = true;
    }

    if persisted {
        store.persist().await?;
        info!(
            did = %vta_did,
            "backfilled serverless webvh DID record + log into the webvh keyspace"
        );
    }

    Ok(())
}

/// Refuse to copy `log` (the `tee:did_log` row) over a lost `webvh` log when
/// its document is a key-role identity, or cannot be read (#3364 review, S1).
///
/// Only a level-1 identity's log may be backfilled: `did_autogen` writes it
/// whole, as one entry. A key-role identity reaches here only when the raise
/// marker is gone too — and the marker is written before such an identity is
/// committed and never removed, so its absence beside a key-role document is a
/// deletion by whoever holds the disk (the parent, in an enclave), never a
/// level-1 VTA. Copying the first entry back would hand boot a document whose
/// keys a later rotation or retirement may have taken out of force, read
/// without the strict check the marker turns on. The refusal is
/// `Forbidden` so `vta-enclave` stops the boot on it whatever the platform.
/// The recovery is a backup restore, which carries the log and the marker.
fn refuse_key_role_backfill(vta_did: &str, log: &str) -> Result<(), AppError> {
    let why = match crate::operations::protocol::document::current_document_from_log(log) {
        Ok(document) if vta_key_roles::is_single_key_identity(&document) => return Ok(()),
        Ok(_) => "its document is a key-role identity, and the raise marker that every such \
                  identity carries is missing"
            .to_string(),
        Err(e) => format!("its document cannot be read ({e})"),
    };
    tracing::error!(
        did = %vta_did,
        security_alert = true,
        "this VTA's own did:webvh log is missing from the webvh keyspace and its stored first \
         entry is not a level-1 identity's; refusing to restore it in place of the log"
    );
    Err(AppError::Forbidden(format!(
        "this VTA's own did:webvh log ({vta_did}) is missing, and the copy kept in \
         `{TEE_DID_LOG_STORE_KEY}` cannot stand in for it: {why}. The store has been altered \
         (the log and the raise marker were removed); the VTA does not start on that copy. \
         Recover by restoring a backup (`vta/backup/*`), which carries the log and the marker"
    )))
}

/// What peers of a level-2 enclave VTA need, as `vta setup` warns
/// (`setup::from_toml::LEVEL_TWO_PEER_WARNING`): logged, never a refusal.
const LEVEL_TWO_PEER_WARNING: &str = "this VTA's credentials and attestations carry an \
    ML-DSA-44 + Ed25519 proof set, which a peer verifies only with vta-sdk 0.112.0 or later \
    (#3328), and its mediator must run such an SDK too. Leaving `[tee.kms] \
    key_assurance_level` out (level 1) keeps the single-key layout every peer verifies. \
    Provisioning an integration from a level-2 VTA needs a super-admin (pnm acl create \
    --did <did> --role admin --claim-by 1h, with no --contexts), and the VTC does \
    not support a level-2 VTA yet.";

/// Mint this enclave's own `did:webvh` at key assurance level 2 on first boot
/// (VTI-KEY-196, VTI-KEY-197, VTI-KEY-223, VTI-KEY-224, VTI-VTA-008), when
/// `[tee.kms] key_assurance_level = 2` asks for it. Level 1 is the default
/// for a `[tee.kms] vta_did_template` again since 2026-12-17 (until peers ship
/// vta-sdk 0.112.0 or later and the VTC runs against a level-2 VTA), and
/// [`vta_tee::did_autogen::maybe_generate_vta_did`] then mints level 1 as it
/// always has.
///
/// `did_autogen` runs first and settles everything but this mint: an identity
/// already in the store wins, a baked `vta_did` is persisted, a template
/// beside a `did:webs` is refused. What is left for here is a first boot that
/// asked for a template at level 2. It mints through the creation `vta setup`
/// runs for a level-2 VTA
/// ([`create_own_identity`](crate::operations::did_webvh::key_roles::create_own_identity):
/// the `vta-key-roles` layout, ML-KEM-1024 in `messaging` when DIDComm is on,
/// pre-rotation on, the raise marker written before the commit), with the
/// services setup gives a level-2 VTA, on the first-boot authority only this
/// function constructs ([`FirstBootAuthority::tee_first_boot`]). It writes
/// `tee:vta_did` and `tee:did_log` (in `KEYS` and `BOOTSTRAP`) where the
/// parent proxy and `routes::attestation` read them, as level 1 does. The log
/// is serverless: the enclave serves it itself.
///
/// Called only from `vta-enclave`'s `main`, before any transport is up; no
/// route, Trust Task or messaging handler reaches it
/// (`first_boot_minter_census`).
///
/// Resumable: a boot that died after the commit but before `tee:vta_did` was
/// written adopts the identity the `vta` context holds rather than minting
/// another — only one this function minted (raise marker present). Sets
/// `config.vta_did` on success.
///
/// # Errors
/// `Config` for a template that is not a `did:webvh` template, or a `vta`
/// context holding an identity no level-2 first boot minted; the creation's
/// refusal otherwise.
pub async fn maybe_generate_key_role_vta_did(
    config: &mut AppConfig,
    seed_store: &Arc<dyn SeedStore>,
    store: &Store,
    storage_encryption_key: Option<[u8; 32]>,
) -> Result<(), AppError> {
    if config.vta_did.is_some() {
        return Ok(());
    }
    let Some(template) = config
        .tee
        .kms
        .as_ref()
        .filter(|kms| kms.key_assurance_level == 2)
        .and_then(|kms| kms.vta_did_template.clone())
    else {
        return Ok(());
    };
    let url = crate::tee::did_autogen::template_to_url(&template)?;

    // The enclave's store is not sealed yet at first boot (D10), so its
    // handles take the storage key here, in this one place.
    let open = |name: &str| -> Result<KeyspaceHandle, AppError> {
        let ks = store.keyspace(name)?;
        Ok(match storage_encryption_key {
            Some(key) => ks.with_encryption(key),
            None => ks,
        })
    };
    let keys_ks = open(crate::keyspaces::KEYS)?;
    let contexts_ks = open(crate::keyspaces::CONTEXTS)?;
    let webvh_ks = open(crate::keyspaces::WEBVH)?;

    let in_progress = crate::contexts::get_context(&contexts_ks, OWN_IDENTITY_CONTEXT)
        .await?
        .and_then(|ctx| ctx.did);
    let (did, log) = match in_progress {
        Some(did) => adopt(&did, &template, &webvh_ks).await?,
        None => {
            mint(
                config,
                &url,
                seed_store,
                &open,
                &keys_ks,
                &contexts_ks,
                &webvh_ks,
            )
            .await?
        }
    };

    // Where the enclave's identity is read from: `did_autogen` restores it on
    // every later boot; the parent proxy serves the log from the bootstrap
    // copy, `GET /attestation/did-log` from the encrypted one.
    keys_ks
        .insert_raw_if_absent(VTA_DID_STORE_KEY, did.as_bytes().to_vec())
        .await?;
    keys_ks
        .insert_raw(TEE_DID_LOG_STORE_KEY, log.as_bytes().to_vec())
        .await?;
    store
        .keyspace(crate::keyspaces::BOOTSTRAP)?
        .insert_raw(TEE_DID_LOG_STORE_KEY, log.as_bytes().to_vec())
        .await?;
    store.persist().await?;
    config.vta_did = Some(did);
    Ok(())
}

/// The identity an interrupted level-2 first boot committed: its DID and log.
///
/// The identity is adopted whatever the template says now, as `did_autogen`
/// keeps a stored identity over a changed configuration (store wins): it is
/// committed, with keys minted for it, and minting a second would leave two.
/// A template changed since the interrupted boot is logged with both values.
async fn adopt(
    did: &str,
    template: &str,
    webvh_ks: &KeyspaceHandle,
) -> Result<(String, String), AppError> {
    let log_did = crate::self_keys::key_record_did_for(did, Some(webvh_ks)).await;
    if !webvh_store::own_raised(webvh_ks, &log_did).await? {
        return Err(AppError::Config(format!(
            "the vta context already holds {did}, which no level-2 first boot of this VTA \
             minted, and the store names no identity (`{VTA_DID_STORE_KEY}`): refusing to \
             adopt it or to mint another"
        )));
    }
    let log = webvh_store::get_did_log(webvh_ks, &log_did)
        .await?
        .ok_or_else(|| {
            AppError::Internal(format!(
                "the vta context holds {did}, and its log is not in the store"
            ))
        })?;
    if !did_matches_template(did, template) {
        warn!(
            did = %did,
            template = %template,
            "adopting the level-2 did:webvh an earlier first boot minted, which the current \
             [tee.kms] vta_did_template no longer names; the stored identity is kept"
        );
    }
    info!(did = %did, "adopting the level-2 did:webvh an earlier first boot minted");
    Ok((did.to_string(), log))
}

/// Whether `did` is what `template` mints: the same method-specific id after
/// the SCID (host, port and path).
fn did_matches_template(did: &str, template: &str) -> bool {
    let Some(after) = template.strip_prefix("did:webvh:{SCID}:") else {
        return false;
    };
    did.strip_prefix("did:webvh:")
        .and_then(|rest| rest.split_once(':'))
        .is_some_and(|(_scid, tail)| tail == after)
}

/// The mint itself: `CreateDidWebvhDeps` built by hand, before any `AppState`
/// exists (as `tee_webs` builds its deps), offline.
async fn mint(
    config: &AppConfig,
    url: &str,
    seed_store: &Arc<dyn SeedStore>,
    open: &dyn Fn(&str) -> Result<KeyspaceHandle, AppError>,
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    webvh_ks: &KeyspaceHandle,
) -> Result<(String, String), AppError> {
    use crate::operations::did_webvh::key_roles::{
        OwnKeyRoleIdentity, create_own_identity, own_level2_services,
    };

    let imported_ks = open(crate::keyspaces::IMPORTED_SECRETS)?;
    let did_templates_ks = open(crate::keyspaces::DID_TEMPLATES)?;
    let plans_ks = open(crate::keyspaces::DIDS_PLANS)?;
    let audit = vta_audit::shared_keyspace_sink(open(crate::keyspaces::AUDIT)?);
    let key_engine = crate::keys::engine::KeyEngine::new(seed_store.clone());
    // Local mode, never asked: the serverless create publishes nothing and
    // resolves no peer.
    let did_resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
        vta_sdk::resolver::build_did_cache_config(None),
    )
    .await
    .map_err(|e| AppError::Internal(format!("build a DID resolver: {e}")))?;
    let no_bridge = Arc::new(crate::didcomm_bridge::DIDCommBridge::placeholder());
    let deps = crate::operations::did_webvh::CreateDidWebvhDeps {
        approvers: None,
        keys_ks,
        imported_ks: &imported_ks,
        contexts_ks,
        webvh_ks,
        did_templates_ks: &did_templates_ks,
        audit: &audit,
        key_engine: &key_engine,
        config,
        did_resolver: &did_resolver,
        didcomm_bridge: &no_bridge,
        acl_ks: None,
        #[cfg(feature = "tsp")]
        tsp: None,
    };

    // The services `vta setup` gives a level-2 VTA, from the same settings.
    let mediator = config.messaging.as_ref().map(|m| m.mediator_did.as_str());
    let didcomm = mediator.is_some() && config.services.didcomm;
    let services = own_level2_services(
        &config.services,
        config.public_url.as_deref(),
        mediator,
        didcomm,
        didcomm && config.crypto.pq_hybrid_didcomm,
    );
    info!(url = %url, "minting this VTA's did:webvh at key assurance level 2");
    let created = create_own_identity(
        &deps,
        &plans_ks,
        &FirstBootAuthority::tee_first_boot(),
        OwnKeyRoleIdentity::new(url, services, didcomm),
    )
    .await
    .map_err(|e| match e {
        KeyRoleCreateError::App(e) => e,
        e => AppError::Config(format!(
            "could not mint this VTA's level-2 did:webvh from [tee.kms] vta_did_template: {e}"
        )),
    })?;
    let log = webvh_store::get_did_log(webvh_ks, &created.webvh_did)
        .await?
        .unwrap_or_else(|| created.log_entry.clone());
    info!(
        did = %created.did,
        store_key = TEE_DID_LOG_STORE_KEY,
        "VTA did:webvh minted at key assurance level 2 — retrieve did.jsonl via \
         GET /attestation/did-log or from the bootstrap keyspace key in `store_key`"
    );
    warn!("{LEVEL_TWO_PEER_WARNING}");
    Ok((created.did, log))
}

/// Build the [`WebvhDidRecord`] for the auto-generated serverless VTA DID.
///
/// Mirrors the production serverless builder in
/// `operations::did_webvh::create_did_webvh`: `create` mints `#key-0`
/// (signing) and `#key-1` (key-agreement) so the next `#key-{n}` fragment is
/// `2`, and TEE autogen commits exactly one pre-rotation key. Any drift is
/// self-healing — the next did update/rotate re-scans the log and persists the
/// corrected `log_entry_count` / `pre_rotation_count` / `next_fragment_id`.
fn build_serverless_webvh_record(did: &str) -> WebvhDidRecord {
    // did:webvh:{SCID}:{host}… — the SCID is the third colon-segment.
    let scid = did.split(':').nth(2).unwrap_or_default().to_string();
    let now = crate::clock::now();
    WebvhDidRecord {
        did: did.to_string(),
        server_id: "serverless".to_string(),
        mnemonic: String::new(),
        scid,
        context_id: "vta".to_string(),
        portable: true,
        log_entry_count: 1,
        pre_rotation_count: 1,
        next_fragment_id: 2,
        created_at: now,
        updated_at: now,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use didwebvh_rs::log_entry::LogEntryMethods;
    use vta_sdk::protocol::matching::ServiceCapabilities;
    use vta_tee::did_autogen::maybe_generate_vta_did;

    use crate::operations::did_webvh::state_from_jsonl_pub;
    use crate::test_support::{TestSeedStore, test_app_config};

    const STORAGE_KEY: [u8; 32] = [42; 32];
    const PUBLIC_URL: &str = "https://api.example.com:8443/tenant/vta/";

    struct AutogenFixture {
        _dir: tempfile::TempDir,
        store: Store,
        config: vta_config::AppConfig,
        seed: TestSeedStore,
    }

    impl AutogenFixture {
        async fn new(rest: bool, public_url: Option<&str>) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let mut config = test_app_config(dir.path().into());
            config.services.rest = rest;
            config.public_url = public_url.map(str::to_owned);
            config.tee.kms = Some(
                serde_json::from_value(serde_json::json!({
                    "region": "ap-southeast-1",
                    "key_arn": "unused-in-did-generation",
                    "vta_did_template": "did:webvh:{SCID}:identity.example.com:logs:vta",
                    // The level-1 identity `did_autogen` mints.
                    "key_assurance_level": 1
                }))
                .unwrap(),
            );
            let store = Store::open(&config.store)
                .unwrap()
                .with_layouts(crate::keyspaces::layouts::LAYOUTS);
            let seed = TestSeedStore(vec![7; 64]);
            maybe_generate_vta_did(&mut config, &seed, &store, Some(STORAGE_KEY))
                .await
                .unwrap();
            backfill_serverless_webvh_identity(
                &store,
                Some(STORAGE_KEY),
                config.vta_did.as_deref().unwrap(),
            )
            .await
            .unwrap();
            Self {
                _dir: dir,
                store,
                config,
                seed,
            }
        }

        fn keyspace(&self, name: &str) -> KeyspaceHandle {
            self.store
                .keyspace(name)
                .unwrap()
                .with_encryption(STORAGE_KEY)
        }

        async fn log(&self) -> String {
            webvh_store::get_did_log(
                &self.keyspace(crate::keyspaces::WEBVH),
                self.config.vta_did.as_deref().unwrap(),
            )
            .await
            .unwrap()
            .unwrap()
        }
    }

    fn verified_document(log: &str) -> serde_json::Value {
        let state = state_from_jsonl_pub(log).expect("SCID and signed chain must validate");
        state
            .log_entries()
            .last()
            .unwrap()
            .log_entry
            .get_state()
            .clone()
    }

    #[tokio::test]
    async fn tee_generated_log_supports_bootstrap_rest_discovery() {
        for (rest, url, expected) in [
            (true, Some(PUBLIC_URL), Some(PUBLIC_URL)),
            (
                true,
                Some("  https://api.example.com:8443/vta/  "),
                Some("https://api.example.com:8443/vta/"),
            ),
            (false, Some(PUBLIC_URL), None),
            (true, None, None),
            (true, Some("  "), None),
        ] {
            let fx = AutogenFixture::new(rest, url).await;
            let log = fx.log().await;
            let doc = verified_document(&log);
            assert_eq!(doc["id"].as_str(), fx.config.vta_did.as_deref());
            // This is the exact service-by-type discovery used by PNM connect,
            // not a synthetic document with a hand-injected REST endpoint.
            let endpoint = ServiceCapabilities::from_did_document(&doc).rest;
            assert_eq!(endpoint.as_deref(), expected);
            if let Some(endpoint) = endpoint {
                vta_sdk::http::guard_vta_endpoint(
                    &endpoint,
                    vta_sdk::http::EndpointPolicy::public_only(),
                )
                .unwrap();
            }
            // Whatever else it advertises must be callable too — a service
            // built from an untrimmed `public_url` is not.
            for svc in doc["service"].as_array().into_iter().flatten() {
                let advertised = svc["serviceEndpoint"].as_str().unwrap_or_default();
                assert_eq!(advertised.trim(), advertised, "{svc}");
            }
            for ks in [
                fx.keyspace(crate::keyspaces::KEYS),
                fx.store.keyspace(crate::keyspaces::BOOTSTRAP).unwrap(),
            ] {
                assert_eq!(
                    ks.get_raw(TEE_DID_LOG_STORE_KEY).await.unwrap().unwrap(),
                    log.as_bytes()
                );
            }
        }
    }

    #[tokio::test]
    async fn tee_existing_identity_rest_repair_appends_signed_update() {
        use crate::operations::did_webvh::{UpdateDidWebvhOptions, WebvhDeps, update_did_webvh};
        use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
        use std::sync::Arc;

        // Generate the legacy no-REST shape by leaving public_url unset.
        // Never edit a signed genesis to construct (or repair) this fixture.
        let mut fx = AutogenFixture::new(true, None).await;
        let genesis = fx.log().await;
        let original = verified_document(&genesis);
        assert!(
            ServiceCapabilities::from_did_document(&original)
                .rest
                .is_none()
        );
        let did = fx.config.vta_did.clone().unwrap();
        fx.config.public_url = Some(PUBLIC_URL.into());
        maybe_generate_vta_did(&mut fx.config, &fx.seed, &fx.store, Some(STORAGE_KEY))
            .await
            .unwrap();
        assert_eq!(fx.log().await, genesis, "reboot must not rewrite genesis");
        assert_eq!(
            fx.keyspace(crate::keyspaces::KEYS)
                .get_raw(TEE_DID_LOG_STORE_KEY)
                .await
                .unwrap()
                .unwrap(),
            genesis.as_bytes(),
        );

        let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        let bridge = Arc::new(crate::didcomm_bridge::DIDCommBridge::placeholder());
        let audit = vta_audit::shared_keyspace_sink(fx.keyspace(crate::keyspaces::AUDIT));
        let deps = WebvhDeps {
            approvers: None,
            acl_ks: None,
            keys_ks: &fx.keyspace(crate::keyspaces::KEYS),
            imported_ks: &fx.keyspace(crate::keyspaces::IMPORTED_SECRETS),
            contexts_ks: &fx.keyspace(crate::keyspaces::CONTEXTS),
            webvh_ks: &fx.keyspace(crate::keyspaces::WEBVH),
            plans_ks: &fx.keyspace(crate::keyspaces::DIDS_PLANS),
            // Never compares a host's listing.
            webs_ks: None,
            delete_cascade: None,
            audit: &audit,
            key_engine: &crate::keys::engine::KeyEngine::new(Arc::new(TestSeedStore(vec![7; 64]))),
            did_resolver: &resolver,
            didcomm_bridge: &bridge,
            // Offline: no mediator socket to lend, so the seam cannot choose
            #[cfg(feature = "tsp")]
            tsp: None,
        };
        // The same document patch + signed update engine as services rest enable.
        let patched =
            crate::operations::protocol::document::with_rest_service(original.clone(), PUBLIC_URL)
                .unwrap();
        // No sleep: even a repair immediately after TEE genesis must validate.
        let result = update_did_webvh(
            &deps,
            &crate::test_support::super_admin_claims(),
            &did,
            UpdateDidWebvhOptions {
                document: Some(patched),
                ..Default::default()
            },
            Some(&did),
            "test",
        )
        .await
        .unwrap();
        assert!(result.new_version_id.starts_with("2-"));
        let updated_log = fx.log().await;
        assert_eq!(updated_log.lines().count(), 2);
        assert_eq!(updated_log.lines().next(), genesis.lines().next());
        let updated = verified_document(&updated_log);
        assert_eq!(updated["id"], original["id"]);
        assert_eq!(
            updated["verificationMethod"],
            original["verificationMethod"]
        );
        assert_eq!(
            ServiceCapabilities::from_did_document(&updated)
                .rest
                .as_deref(),
            Some(PUBLIC_URL)
        );

        backfill_serverless_webvh_identity(&fx.store, Some(STORAGE_KEY), &did)
            .await
            .unwrap();
        assert_eq!(
            fx.log().await,
            updated_log,
            "backfill must not restore the older genesis"
        );
    }

    const TEMPLATE: &str = "did:webvh:{SCID}:identity.example.com:logs:vta";
    const MEDIATOR: &str = "did:webvh:QmMediator:mediator.example";

    /// An enclave's store and the config its operator bakes: a template, a
    /// mediator (DIDComm and TSP on), REST at a public URL, and `level` under
    /// `[tee.kms]` when given (absent is the default).
    struct Enclave {
        _dir: tempfile::TempDir,
        store: Store,
        seed: Arc<dyn SeedStore>,
        config: AppConfig,
    }

    impl Enclave {
        fn new(level: Option<u8>) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let mut config = test_app_config(dir.path().into());
            config.services.rest = true;
            config.services.didcomm = true;
            config.services.tsp = true;
            config.public_url = Some(PUBLIC_URL.into());
            config.messaging = Some(
                serde_json::from_value(serde_json::json!({ "mediator_did": MEDIATOR })).unwrap(),
            );
            let mut kms = serde_json::json!({
                "region": "ap-southeast-1",
                "key_arn": "unused-in-did-generation",
                "vta_did_template": TEMPLATE,
            });
            if let Some(level) = level {
                kms["key_assurance_level"] = level.into();
            }
            config.tee.kms = Some(serde_json::from_value(kms).unwrap());
            let store = Store::open(&config.store)
                .unwrap()
                .with_layouts(crate::keyspaces::layouts::LAYOUTS);
            Self {
                _dir: dir,
                store,
                seed: Arc::new(TestSeedStore(vec![7; 64])),
                config,
            }
        }

        fn keyspace(&self, name: &str) -> KeyspaceHandle {
            self.store
                .keyspace(name)
                .unwrap()
                .with_encryption(STORAGE_KEY)
        }

        /// One boot's identity steps, in `vta-enclave`'s order, from the
        /// config as delivered (no `vta_did`).
        async fn boot(&self) -> Result<AppConfig, AppError> {
            let mut config = self.config.clone();
            maybe_generate_vta_did(&mut config, &*self.seed, &self.store, Some(STORAGE_KEY))
                .await?;
            crate::tee_webs::maybe_generate_webs_vta_did(
                &mut config,
                &self.seed,
                &self.store,
                Some(STORAGE_KEY),
            )
            .await?;
            maybe_generate_key_role_vta_did(
                &mut config,
                &self.seed,
                &self.store,
                Some(STORAGE_KEY),
            )
            .await?;
            if let Some(did) = config.vta_did.clone() {
                backfill_serverless_webvh_identity(&self.store, Some(STORAGE_KEY), &did).await?;
            }
            Ok(config)
        }

        async fn raw(&self, ks: &KeyspaceHandle, key: &str) -> Option<String> {
            ks.get_raw(key)
                .await
                .unwrap()
                .map(|b| String::from_utf8(b).unwrap())
        }

        async fn webvh_log(&self, did: &str) -> String {
            webvh_store::get_did_log(&self.keyspace(crate::keyspaces::WEBVH), did)
                .await
                .unwrap()
                .expect("the log is in the webvh keyspace")
        }
    }

    /// The ids `doc` lists under `relationship`.
    fn ids(doc: &serde_json::Value, relationship: &str) -> Vec<String> {
        doc[relationship]
            .as_array()
            .unwrap_or_else(|| panic!("{relationship}: {doc}"))
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    }

    /// VTI-KEY-196, VTI-KEY-197, VTI-KEY-223, VTI-KEY-224: with
    /// `key_assurance_level = 2`, an enclave's first boot mints its did:webvh
    /// at level 2 through
    /// the creation `vta setup` runs — role keys (two attestation keys,
    /// Ed25519 + ML-DSA-44, an operational key, X25519 + ML-KEM-1024 in
    /// messaging), pre-rotation on, setup's services, a verifier establishing
    /// level 2 from the log — marked raised, and written where the parent
    /// proxy and `/attestation/did-log` read it. A boot with a readable log
    /// starts; the next boot restores the same DID and mints nothing.
    #[tokio::test]
    async fn an_enclave_first_boot_mints_level_two_when_configured() {
        let enclave = Enclave::new(Some(2));
        let config = enclave.boot().await.expect("first boot");
        let did = config.vta_did.clone().expect("an identity");
        assert!(did.starts_with("did:webvh:"), "{did}");
        assert!(did.ends_with(":identity.example.com:logs:vta"), "{did}");

        let keys = enclave.keyspace(crate::keyspaces::KEYS);
        let webvh = enclave.keyspace(crate::keyspaces::WEBVH);
        assert_eq!(
            enclave.raw(&keys, VTA_DID_STORE_KEY).await.as_deref(),
            Some(did.as_str())
        );
        let log = enclave.webvh_log(&did).await;
        assert_eq!(
            enclave.raw(&keys, TEE_DID_LOG_STORE_KEY).await.as_deref(),
            Some(log.as_str())
        );
        let bootstrap = enclave.store.keyspace(crate::keyspaces::BOOTSTRAP).unwrap();
        assert_eq!(
            enclave
                .raw(&bootstrap, TEE_DID_LOG_STORE_KEY)
                .await
                .as_deref(),
            Some(log.as_str()),
            "the parent proxy serves the log from the bootstrap copy"
        );
        assert!(
            webvh_store::own_raised(&webvh, &did).await.unwrap(),
            "read strictly from the first boot"
        );

        let doc = verified_document(&log);
        assert_eq!(doc["keyAssurance"]["level"], 2, "{doc}");
        let state = crate::operations::did_webvh::state_from_jsonl_pub(&log).unwrap();
        let history = vta_sdk::key_assurance::webvh::history(&state).expect("a verified history");
        assert_eq!(
            vta_sdk::key_assurance::establish_levels(&history)
                .last()
                .map(|l| l.level().number()),
            Some(2),
            "a verifier establishes level 2"
        );
        let first: serde_json::Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
        assert_eq!(
            first["parameters"]["nextKeyHashes"]
                .as_array()
                .map(Vec::len),
            Some(1),
            "pre-rotation is on"
        );
        assert_eq!(
            ids(&doc, "assertionMethod").len(),
            2,
            "Ed25519 + ML-DSA-44 attestation keys: {doc}"
        );
        assert_eq!(ids(&doc, "authentication").len(), 1, "{doc}");
        assert_eq!(
            ids(&doc, "keyAgreement").len(),
            2,
            "X25519 + ML-KEM-1024 in messaging: {doc}"
        );
        assert!(
            !doc.to_string().contains("#key-0"),
            "no level-1 layout: {doc}"
        );
        let types: Vec<&str> = doc["service"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["type"].as_str().unwrap())
            .collect();
        assert_eq!(types, ["TSPTransport", "DIDCommMessaging", "VTARest"]);
        let accept = doc["service"][1]["serviceEndpoint"][0]["accept"].to_string();
        assert!(accept.contains("didcomm/v2;env=pq-hybrid"), "{accept}");
        assert_eq!(
            ServiceCapabilities::from_did_document(&doc).rest.as_deref(),
            Some(PUBLIC_URL)
        );

        // The VTA finds its keys by role in its own document, as boot does.
        crate::operations::did_webvh::own_raise::refuse_boot_if_unreadable(
            &did,
            Some(&webvh),
            None,
        )
        .await
        .expect("a readable level-2 identity starts");
        let (own, _) = crate::self_keys::self_keys_strict(&did, Some(&webvh), None)
            .await
            .expect("read strictly");
        assert_eq!(own.authentication.vm_id, ids(&doc, "authentication")[0]);

        // The next boot restores it and mints nothing.
        let again = enclave.boot().await.expect("second boot");
        assert_eq!(again.vta_did.as_deref(), Some(did.as_str()));
        assert_eq!(enclave.webvh_log(&did).await, log, "nothing appended");
        assert_eq!(
            crate::contexts::get_context(&enclave.keyspace(crate::keyspaces::CONTEXTS), "vta")
                .await
                .unwrap()
                .and_then(|c| c.did)
                .as_deref(),
            Some(did.as_str())
        );
    }

    /// The user's decision of 2026-12-17: with `[tee.kms]
    /// key_assurance_level` left out (or `= 1`), an enclave's first boot
    /// mints the level-1 identity `did_autogen` mints: `#key-0` signs and
    /// updates, no raise marker, and the level-2 mint does nothing.
    #[tokio::test]
    async fn an_enclave_first_boot_mints_level_one_by_default() {
        for level in [None, Some(1)] {
            let enclave = Enclave::new(level);
            assert_eq!(
                enclave.config.tee.kms.as_ref().unwrap().key_assurance_level,
                1,
                "{level:?}"
            );
            let did = enclave.boot().await.unwrap().vta_did.expect("an identity");
            let webvh = enclave.keyspace(crate::keyspaces::WEBVH);
            assert!(
                !webvh_store::own_raised(&webvh, &did).await.unwrap(),
                "{level:?}"
            );
            let doc = verified_document(&enclave.webvh_log(&did).await);
            assert_eq!(ids(&doc, "authentication"), [format!("{did}#key-0")]);
            assert!(doc.get("keyAssurance").is_none(), "{level:?}: {doc}");
        }
    }

    /// Only 1 and 2 are levels a VTA's own did:webvh is minted at; anything
    /// else refuses the boot before anything is minted.
    #[tokio::test]
    async fn another_level_is_refused() {
        let enclave = Enclave::new(Some(3));
        let err = enclave.boot().await.expect_err("refused");
        assert!(err.to_string().contains("key_assurance_level = 3"), "{err}");
        let keys = enclave.keyspace(crate::keyspaces::KEYS);
        assert_eq!(enclave.raw(&keys, VTA_DID_STORE_KEY).await, None);
    }

    /// HARD REQUIREMENT (ii) for an enclave: a level-2 identity whose log is
    /// lost refuses to start. The backfill never restores the first entry
    /// from the `tee:did_log` copy in its place, and nothing falls back to
    /// `#key-0`.
    #[tokio::test]
    async fn a_level_two_enclave_with_an_unreadable_log_refuses_to_start() {
        let enclave = Enclave::new(Some(2));
        let did = enclave.boot().await.unwrap().vta_did.unwrap();
        let webvh = enclave.keyspace(crate::keyspaces::WEBVH);
        webvh.remove(format!("log:{did}")).await.unwrap();

        // The next boot: the stored identity is restored, the backfill leaves
        // the log out, and the strict read refuses.
        let again = enclave.boot().await.expect("the identity steps run");
        assert_eq!(again.vta_did.as_deref(), Some(did.as_str()));
        assert!(
            webvh_store::get_did_log(&webvh, &did)
                .await
                .unwrap()
                .is_none(),
            "the backfill must not restore the first entry from the tee copy"
        );
        let refused = crate::operations::did_webvh::own_raise::refuse_boot_if_unreadable(
            &did,
            Some(&webvh),
            None,
        )
        .await
        .expect_err("a level-2 enclave does not start on an unreadable log");
        assert!(refused.to_string().contains("level 2"), "{refused}");
        let keys = crate::self_keys::self_keys(&did, Some(&webvh), None).await;
        assert!(
            !keys.authentication.vm_id.ends_with("#key-0"),
            "fell back to the convention: {}",
            keys.authentication.vm_id
        );
    }

    /// A first boot that died after the commit but before `tee:vta_did` was
    /// written adopts what it minted (R2.1): one identity per enclave, and
    /// both TEE rows written.
    #[tokio::test]
    async fn an_interrupted_level_two_first_boot_adopts_what_it_minted() {
        let enclave = Enclave::new(Some(2));
        let did = enclave.boot().await.unwrap().vta_did.unwrap();
        let keys = enclave.keyspace(crate::keyspaces::KEYS);
        keys.remove(VTA_DID_STORE_KEY).await.unwrap();
        keys.remove(TEE_DID_LOG_STORE_KEY).await.unwrap();

        let config = enclave.boot().await.expect("resumed boot");
        assert_eq!(config.vta_did.as_deref(), Some(did.as_str()));
        assert_eq!(
            enclave.raw(&keys, VTA_DID_STORE_KEY).await.as_deref(),
            Some(did.as_str())
        );
        assert_eq!(
            enclave.raw(&keys, TEE_DID_LOG_STORE_KEY).await,
            Some(enclave.webvh_log(&did).await)
        );
        assert_eq!(
            webvh_store::list_dids(&enclave.keyspace(crate::keyspaces::WEBVH))
                .await
                .unwrap()
                .len(),
            1,
            "one identity"
        );
    }

    /// #3385 review, S1: a level-1 first boot that died after setting the
    /// `vta` context's DID but before `tee:vta_did` (separate keyspaces, so
    /// no one batch) left no raise marker and published nothing: the next
    /// level-1 boot mints again rather than refusing, and the new identity
    /// is the one recorded everywhere.
    #[tokio::test]
    async fn an_interrupted_level_one_first_boot_mints_again() {
        let enclave = Enclave::new(None);
        let first = enclave.boot().await.unwrap().vta_did.unwrap();
        // Back to the state of a boot that died between the context write
        // and the stored identity: the context names `first`, the store and
        // both log copies do not.
        let keys = enclave.keyspace(crate::keyspaces::KEYS);
        keys.remove(VTA_DID_STORE_KEY).await.unwrap();
        keys.remove(TEE_DID_LOG_STORE_KEY).await.unwrap();
        let bootstrap = enclave.store.keyspace(crate::keyspaces::BOOTSTRAP).unwrap();
        bootstrap.remove(TEE_DID_LOG_STORE_KEY).await.unwrap();
        let webvh = enclave.keyspace(crate::keyspaces::WEBVH);
        assert!(!webvh_store::own_raised(&webvh, &first).await.unwrap());

        let config = enclave
            .boot()
            .await
            .expect("an interrupted level-1 first boot is not refused");
        let did = config.vta_did.expect("an identity");
        assert_eq!(
            enclave.raw(&keys, VTA_DID_STORE_KEY).await.as_deref(),
            Some(did.as_str())
        );
        assert_eq!(
            crate::contexts::get_context(&enclave.keyspace(crate::keyspaces::CONTEXTS), "vta")
                .await
                .unwrap()
                .and_then(|c| c.did)
                .as_deref(),
            Some(did.as_str()),
            "the context names the identity the store records"
        );
        let log = enclave.webvh_log(&did).await;
        assert_eq!(
            enclave.raw(&keys, TEE_DID_LOG_STORE_KEY).await,
            Some(log.clone())
        );
        assert_eq!(
            enclave.raw(&bootstrap, TEE_DID_LOG_STORE_KEY).await,
            Some(log.clone()),
            "the parent proxy serves the new identity's log"
        );
        let doc = verified_document(&log);
        assert_eq!(ids(&doc, "authentication"), [format!("{did}#key-0")]);

        // And the boot after restores it.
        let again = enclave.boot().await.expect("third boot");
        assert_eq!(again.vta_did.as_deref(), Some(did.as_str()));
    }

    /// #3382 review, L1: a level-2 first boot that died after the commit but
    /// before `tee:vta_did` was written, then boots with the level left out
    /// (the default, 1), is refused: `did_autogen` does not mint a level-1
    /// identity over the one the `vta` context names (it carries the raise
    /// marker), and the refusal names the recovery. Setting the level back to
    /// 2 adopts what was minted.
    #[tokio::test]
    async fn an_interrupted_level_two_first_boot_is_not_reminted_at_level_one() {
        let level_two = Enclave::new(Some(2));
        let did = level_two.boot().await.unwrap().vta_did.unwrap();
        let keys = level_two.keyspace(crate::keyspaces::KEYS);
        keys.remove(VTA_DID_STORE_KEY).await.unwrap();
        keys.remove(TEE_DID_LOG_STORE_KEY).await.unwrap();

        // The same store, booted under the level-1 default (what an absent
        // `key_assurance_level` reads as).
        let mut level_one = level_two;
        level_one
            .config
            .tee
            .kms
            .as_mut()
            .unwrap()
            .key_assurance_level = Enclave::new(None)
            .config
            .tee
            .kms
            .unwrap()
            .key_assurance_level;
        assert_eq!(
            level_one
                .config
                .tee
                .kms
                .as_ref()
                .unwrap()
                .key_assurance_level,
            1
        );
        let refused = level_one.boot().await.expect_err("refused, not re-minted");
        assert!(matches!(refused, AppError::Config(_)), "{refused:?}");
        let text = refused.to_string();
        assert!(text.contains(&did), "{text}");
        assert!(text.contains("key_assurance_level = 2"), "{text}");
        assert_eq!(level_one.raw(&keys, VTA_DID_STORE_KEY).await, None);
        assert_eq!(
            crate::contexts::get_context(&level_one.keyspace(crate::keyspaces::CONTEXTS), "vta")
                .await
                .unwrap()
                .and_then(|c| c.did)
                .as_deref(),
            Some(did.as_str()),
            "the vta context still names the level-2 identity"
        );
        assert_eq!(
            webvh_store::list_dids(&level_one.keyspace(crate::keyspaces::WEBVH))
                .await
                .unwrap()
                .len(),
            1,
            "no second identity"
        );

        // The named recovery: back at level 2, the boot adopts it.
        level_one
            .config
            .tee
            .kms
            .as_mut()
            .unwrap()
            .key_assurance_level = 2;
        let config = level_one.boot().await.expect("resumed at level 2");
        assert_eq!(config.vta_did.as_deref(), Some(did.as_str()));
    }

    /// #3385 review, L1: when `[dids]` presents the identity as `did:scid`,
    /// the `vta` context names the did:scid while the raise marker is on the
    /// log DID. An interrupted level-2 first boot booted at level 1 is still
    /// refused: `did_autogen` maps the did:scid to its log DID first, as
    /// `adopt` does.
    #[tokio::test]
    async fn an_interrupted_level_two_scid_first_boot_is_not_reminted_at_level_one() {
        let mut level_two = Enclave::new(Some(2));
        level_two.config.dids.default_did_method = vta_sdk::did_scid::DidMethod::Scid;
        level_two.config.dids.scid_also_known_as = true;
        let did = level_two.boot().await.unwrap().vta_did.unwrap();
        let contexts = level_two.keyspace(crate::keyspaces::CONTEXTS);
        let context_did = crate::contexts::get_context(&contexts, "vta")
            .await
            .unwrap()
            .and_then(|c| c.did)
            .unwrap();
        assert!(
            vta_sdk::did_scid::is_scid(&context_did),
            "presented as did:scid: {context_did}"
        );
        let webvh = level_two.keyspace(crate::keyspaces::WEBVH);
        assert!(
            !webvh_store::own_raised(&webvh, &context_did).await.unwrap(),
            "the marker is not on the did:scid"
        );
        let keys = level_two.keyspace(crate::keyspaces::KEYS);
        keys.remove(VTA_DID_STORE_KEY).await.unwrap();
        keys.remove(TEE_DID_LOG_STORE_KEY).await.unwrap();

        let mut level_one = level_two;
        level_one
            .config
            .tee
            .kms
            .as_mut()
            .unwrap()
            .key_assurance_level = 1;
        let refused = level_one.boot().await.expect_err("refused, not re-minted");
        assert!(matches!(refused, AppError::Config(_)), "{refused:?}");
        assert!(refused.to_string().contains(&context_did), "{refused}");
        assert_eq!(level_one.raw(&keys, VTA_DID_STORE_KEY).await, None);
        assert_eq!(
            webvh_store::list_dids(&level_one.keyspace(crate::keyspaces::WEBVH))
                .await
                .unwrap()
                .len(),
            1,
            "no second identity"
        );
        let _ = did;
    }

    /// #3385 review, nit: a level-1 re-mint after an interrupted first boot
    /// retires the first attempt's key records, so no key of an identity
    /// never recorded or published stays usable.
    #[tokio::test]
    async fn a_level_one_re_mint_retires_the_interrupted_attempts_keys() {
        let enclave = Enclave::new(None);
        let first = enclave.boot().await.unwrap().vta_did.unwrap();
        let keys = enclave.keyspace(crate::keyspaces::KEYS);
        keys.remove(VTA_DID_STORE_KEY).await.unwrap();
        keys.remove(TEE_DID_LOG_STORE_KEY).await.unwrap();
        let first_keys = |ks: KeyspaceHandle, did: String| async move {
            let prefix = format!("key:{did}#");
            ks.prefix_iter_raw("key:")
                .await
                .unwrap()
                .into_iter()
                .filter(|(k, _)| k.starts_with(prefix.as_bytes()))
                .map(|(_, v)| serde_json::from_slice::<vta_sdk::keys::KeyRecord>(&v).unwrap())
                .collect::<Vec<_>>()
        };
        let before = first_keys(keys.clone(), first.clone()).await;
        assert!(before.len() >= 3, "#key-0, #key-1, #sealed-transfer-0, …");
        assert!(
            before
                .iter()
                .all(|r| r.status == vta_sdk::keys::KeyStatus::Active)
        );

        let did = enclave.boot().await.unwrap().vta_did.unwrap();
        assert_ne!(did, first);
        let after = first_keys(keys.clone(), first.clone()).await;
        assert_eq!(after.len(), before.len());
        assert!(
            after
                .iter()
                .all(|r| r.status == vta_sdk::keys::KeyStatus::Revoked),
            "every key of the interrupted attempt is retired"
        );
        assert!(
            first_keys(keys, did)
                .await
                .iter()
                .all(|r| r.status == vta_sdk::keys::KeyStatus::Active),
            "the new identity's keys are active"
        );
    }

    /// #3364 review, S1: a parent that deletes both the log and the raise
    /// marker of a level-2 enclave does not get the first entry restored from
    /// `tee:did_log` in their place: the backfill refuses (`Forbidden`, which
    /// `vta-enclave` stops the boot on), and writes nothing.
    #[tokio::test]
    async fn deleting_the_log_and_the_marker_of_a_level_two_enclave_refuses_boot() {
        let enclave = Enclave::new(Some(2));
        let did = enclave.boot().await.unwrap().vta_did.unwrap();
        let webvh = enclave.keyspace(crate::keyspaces::WEBVH);
        webvh.remove(format!("log:{did}")).await.unwrap();
        webvh.remove(format!("own_raised:{did}")).await.unwrap();

        let refused = enclave.boot().await.expect_err("the backfill refuses");
        assert!(matches!(refused, AppError::Forbidden(_)), "{refused:?}");
        assert!(refused.to_string().contains("backup"), "{refused}");
        assert!(
            webvh_store::get_did_log(&webvh, &did)
                .await
                .unwrap()
                .is_none(),
            "the first entry is not restored in place of the log"
        );
        assert!(!webvh_store::own_raised(&webvh, &did).await.unwrap());
        // Nor does the convention load a key: a level-2 identity has no
        // `#key-0` record.
        let keys = crate::self_keys::self_keys(&did, Some(&webvh), None).await;
        assert!(
            crate::server::find_vta_key_records(&keys, &enclave.keyspace(crate::keyspaces::KEYS))
                .await
                .is_err()
        );
    }

    /// #3364 review, S1: a key-role document whose raise marker is gone is
    /// tampering, never level 1 — boot refuses, the strict read refuses, and
    /// the VTA's own keys are unusable rather than read from it.
    #[tokio::test]
    async fn a_key_role_document_without_its_marker_refuses() {
        let enclave = Enclave::new(Some(2));
        let did = enclave.boot().await.unwrap().vta_did.unwrap();
        let webvh = enclave.keyspace(crate::keyspaces::WEBVH);
        webvh.remove(format!("own_raised:{did}")).await.unwrap();

        // The log is still there, so the backfill has nothing to do.
        enclave.boot().await.expect("the identity steps run");
        let refused = crate::operations::did_webvh::own_raise::refuse_boot_if_unreadable(
            &did,
            Some(&webvh),
            None,
        )
        .await
        .expect_err("a key-role document without its marker refuses the start");
        assert!(refused.to_string().contains("marker"), "{refused}");
        assert!(
            crate::self_keys::self_keys_strict(&did, Some(&webvh), None)
                .await
                .is_err()
        );
        let keys = crate::self_keys::self_keys(&did, Some(&webvh), None).await;
        assert_eq!(keys.authentication.vm_id, format!("{did}#"), "unusable");
        assert!(keys.attestation.is_empty());
    }

    /// The reviewer's question on S1: the ids `SelfKeys::from_ids` names are
    /// only names; a key is loaded from its record, and a retired record
    /// (`role_keys` revokes it in the batch that retires it) is refused by
    /// every loader. So no retired key loads, whatever document names it —
    /// and the deletion that would hand boot an older document is refused
    /// before any document is read.
    #[tokio::test]
    async fn no_retired_own_key_loads() {
        let enclave = Enclave::new(Some(2));
        let did = enclave.boot().await.unwrap().vta_did.unwrap();
        let webvh = enclave.keyspace(crate::keyspaces::WEBVH);
        let keys_ks = enclave.keyspace(crate::keyspaces::KEYS);
        let own = crate::self_keys::self_keys(&did, Some(&webvh), None).await;
        crate::server::find_vta_key_records(&own, &keys_ks)
            .await
            .expect("the active keys load");

        // Retire the operational key as `role_keys` does: its record revoked.
        let store_key = crate::keys::store_key(&own.authentication.record_id);
        let mut record: crate::keys::KeyRecord =
            keys_ks.get(store_key.clone()).await.unwrap().unwrap();
        record.status = vta_sdk::keys::KeyStatus::Revoked;
        keys_ks.insert(store_key, &record).await.unwrap();

        let refused = crate::server::find_vta_key_records(&own, &keys_ks)
            .await
            .expect_err("a retired record is never loaded as the VTA's key");
        assert!(refused.to_string().contains("not active"), "{refused}");

        // With the log and the marker deleted on top, the boot stops first.
        webvh.remove(format!("log:{did}")).await.unwrap();
        webvh.remove(format!("own_raised:{did}")).await.unwrap();
        assert!(matches!(enclave.boot().await, Err(AppError::Forbidden(_))));
    }

    /// #3364 review, N1: what an adopted identity is compared with.
    #[test]
    fn a_did_matches_the_template_that_minted_it() {
        let did = "did:webvh:QmScid:identity.example.com:logs:vta";
        assert!(did_matches_template(did, TEMPLATE));
        assert!(!did_matches_template(
            did,
            "did:webvh:{SCID}:other.example.com:logs:vta"
        ));
        assert!(!did_matches_template(
            did,
            "did:webvh:{SCID}:identity.example.com"
        ));
        assert!(!did_matches_template(
            "did:webs:identity.example.com",
            TEMPLATE
        ));
    }

    #[test]
    fn record_scid_is_third_colon_segment() {
        let record = build_serverless_webvh_record("did:webvh:QmScidValue:example.com:vta");
        assert_eq!(record.scid, "QmScidValue");
        assert_eq!(record.did, "did:webvh:QmScidValue:example.com:vta");
        assert_eq!(record.server_id, "serverless");
        assert_eq!(record.next_fragment_id, 2);
        assert_eq!(record.pre_rotation_count, 1);
        assert_eq!(record.log_entry_count, 1);
        assert!(record.portable);
    }
}
