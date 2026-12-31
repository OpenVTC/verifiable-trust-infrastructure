//! `serve`: build the door from the configuration and run it.
//!
//! Task 1b serves the `/v1/trust-tasks` door and `/health`; task 1d merges the
//! OIDC endpoints ([`crate::op::router`]) into the same router.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use ipnetwork::IpNetwork;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::HolderKey;

use crate::admission::{Admission, AllowList};
use crate::config::{AdmissionSource, ProviderConfig};
use crate::http::{Door, router};
use crate::keys::ProviderKeyring;
use crate::oob_host::{HostSettings, OnlyAudience, ProviderOobHost};
use crate::op::{OpSettings, OpState};
use crate::probes::{AdmissionReadiness, Probes};
use crate::signer::TokenKeys;
use crate::signin::{SigninState, routes as signin_routes};
use crate::store::ProviderStore;
use crate::vtc::{ClientSource, VtcMembers, VtcSettings};

/// How often expired rows are swept.
const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// Check the configuration at `path`, then serve until interrupted.
pub async fn run(path: &Path) -> anyhow::Result<()> {
    let config = ProviderConfig::load(path)?;
    crate::check::check_config(&config).await?;

    let seeds = vti_secrets::create_seed_store(&config.secrets, &config.store.data_dir)
        .map_err(|e| anyhow::anyhow!("open the secret store: {e}"))?;
    let ring = ProviderKeyring::load(&*seeds)
        .await?
        .ok_or_else(|| anyhow::anyhow!("the secret store holds no provider keys"))?;
    let signing = ring
        .service_signing_key()
        .ok_or_else(|| anyhow::anyhow!("the stored keys hold no service identity key"))?;
    let key = HolderKey::new(
        signing.key_id.clone(),
        signing.private_key_multibase.clone(),
    )
    .map_err(|e| anyhow::anyhow!("the service identity key: {e}"))?;

    let resolver = DIDCacheClient::new(vta_sdk::resolver::build_did_cache_config(
        config
            .identity
            .did_resolver
            .as_ref()
            .map(|r| r.url.as_str()),
    ))
    .await
    .map_err(|e| anyhow::anyhow!("build the DID resolver: {e}"))?;

    let store = ProviderStore::open(&config.store.data_dir)?;
    let (admission, readiness) = build_admission(&config, &ring, &store).await?;
    let token_keys = TokenKeys::from_keyring(&ring)?;
    let signers_loaded = ["ES256", "EdDSA"]
        .iter()
        .all(|alg| token_keys.signer(alg).is_some());
    let probes = Arc::new(Probes::new(
        store.oob_records().clone(),
        signers_loaded,
        readiness,
    ));
    // A serverless DID: nobody else holds its log.
    let did_log = crate::did_log::router(
        ring.did(),
        &config.server.public_url,
        &config.store.data_dir,
    );
    if did_log.is_some() {
        let file = crate::did_log::log_file(&config.store.data_dir);
        let checked = std::fs::read_to_string(&file)
            .map_err(anyhow::Error::from)
            .and_then(|log| crate::did_log::check_log(&log, &ring));
        if let Err(e) = checked {
            tracing::warn!(
                path = %file.display(),
                error = %e,
                "wallets cannot verify this provider until its DID log is right"
            );
        }
    }
    let subject_secret = ring.subject_secret().clone();
    let op_store = store.clone();
    let op_admission = admission.clone();
    let host = ProviderOobHost::new(
        HostSettings {
            service_did: config.identity.service_did.clone(),
            service_name: config.identity.service_name.clone(),
            public_url: config.server.public_url.clone(),
            session_max_secs: config.tokens.session_max_secs,
        },
        store,
        admission,
        key,
        TrustTaskVmResolver::new(resolver),
    );
    let proxies = config
        .server
        .trusted_proxies
        .iter()
        .map(|p| p.parse::<IpNetwork>())
        .collect::<Result<Vec<_>, _>>()?;
    let door = Arc::new(
        Door::new(host.clone(), proxies)
            .map_err(|e| anyhow::anyhow!("server.trusted_proxies: {e}"))?,
    );
    let signin = Arc::new(SigninState::new(
        door.clone(),
        config.server.link_host.clone(),
    ));
    let metrics = host.metrics().clone();
    let op_state = Arc::new(
        OpState::new(
            OpSettings::from_config(&config),
            op_store,
            op_admission,
            token_keys,
            subject_secret,
            door.clone(),
        )
        .with_metrics(metrics.clone()),
    );
    if let Some(listen) = &config.metrics.listen {
        // Its own socket, never the public one (`check` refuses the same address).
        let addr: SocketAddr = listen.parse()?;
        tokio::spawn(async move {
            if let Err(e) = crate::metrics::serve(addr, metrics).await {
                tracing::error!(error = %e, "the metrics listener stopped");
            }
        });
    }
    tokio::spawn(sweep_loop(host, op_state.clone()));
    // Back-channel logout: decides from `Admission::standing`, delivers with
    // bounded retry (plan step 5).
    tokio::spawn(Arc::new(crate::logout::LogoutSweeper::with_http(op_state.clone())).run());

    let addr: SocketAddr = config.server.listen.parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, issuer = %config.server.public_url, "serving");
    let mut app = router(door)
        .merge(crate::probes::router(probes))
        .merge(signin_routes(signin))
        .merge(crate::op::router(op_state));
    if let Some(did_log) = did_log {
        app = app.merge(did_log);
    }
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}

/// The configured admission source. With the VTC, the member list is read at
/// once and then on its interval; until the first read succeeds nobody passes
/// `Gate::Known` (`decide` still asks the VTC live).
async fn build_admission(
    config: &ProviderConfig,
    ring: &ProviderKeyring,
    store: &ProviderStore,
) -> anyhow::Result<(Arc<dyn Admission>, AdmissionReadiness)> {
    match (config.admission.source, &config.vtc) {
        (AdmissionSource::AllowList, _) => {
            let list = Arc::new(AllowList::new(config.admission.allow_file.clone()));
            Ok((list.clone(), list.into()))
        }
        (AdmissionSource::Vtc, Some(vtc)) => {
            let source = ClientSource::new(vtc, ring.bundle().clone());
            let entries = match &vtc.continuity_file {
                Some(path) => crate::vtc::load_continuity_file(path)
                    .map_err(|e| anyhow::anyhow!("[vtc] continuity_file: {e}"))?,
                None => Vec::new(),
            };
            let ledger = crate::vtc::ContinuityStore::new(store.vtc_subjects().clone(), entries);
            ledger
                .probe()
                .await
                .map_err(|e| anyhow::anyhow!("open the continuity ledger: {e}"))?;
            let members = Arc::new(VtcMembers::new(
                Box::new(source),
                VtcSettings::from_config(vtc),
                ledger,
            ));
            tokio::spawn(members.clone().run_refresh_loop());
            Ok((members.clone(), members.into()))
        }
        (AdmissionSource::Vtc, None) => anyhow::bail!("admission.source = \"vtc\" needs [vtc]"),
    }
}

/// Remove ended `auth/oob` requests and expired accepted document ids.
async fn sweep_loop(host: ProviderOobHost, ops: Arc<OpState>) {
    use vti_oob_server::OobHost;
    loop {
        tokio::time::sleep(SWEEP_EVERY).await;
        if let Err(e) = vti_oob_server::sweep::<OnlyAudience>(host.records()).await {
            tracing::warn!(error = %e, "could not sweep auth/oob requests");
        }
        if let Err(e) = ops.sweep().await {
            tracing::warn!(error = %e, "could not sweep expired OIDC rows");
        }
        if let Err(e) = vti_trust_task_server::accepted_store::sweep_expired(
            host.store().oob_accepted_ids(),
            SystemTime::now(),
        )
        .await
        {
            tracing::warn!(error = %e, "could not sweep accepted document ids");
        }
    }
}
