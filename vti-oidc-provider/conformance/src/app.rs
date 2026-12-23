//! Build the production provider, in-process, behind the wallet layer.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::HolderKey;
use vti_oidc_provider::admission::{AllowList, parse_allow_list};
use vti_oidc_provider::config::TokensConfig;
use vti_oidc_provider::http::{Door, router};
use vti_oidc_provider::keys::ProviderKeyring;
use vti_oidc_provider::logout::{HttpTransport, LogoutSweeper, LogoutTransport};
use vti_oidc_provider::oob_host::{HostSettings, ProviderOobHost};
use vti_oidc_provider::op::{self, OpSettings, OpState};
use vti_oidc_provider::signer::TokenKeys;
use vti_oidc_provider::signin::{SigninState, routes as signin_routes};
use vti_oidc_provider::store::ProviderStore;

use crate::config::HarnessConfig;
use crate::fixtures::{Fixtures, random_bundle};
use crate::trigger::{END_SESSION_PATH, Trigger, discovery, end_session};
use crate::wallet::{Wallet, authorize};

/// The running harness: the router and what keeps its files alive.
pub struct Built {
    pub router: Router,
    pub person_did: String,
    pub state: Arc<OpState>,
    /// The production back-channel logout sweeper (run it with `run`).
    pub sweeper: Arc<LogoutSweeper>,
    _dir: tempfile::TempDir,
}

/// Build the provider and the layer from `cfg`.
///
/// # Errors
///
/// A bad configuration, or an allow list naming a DID this process did not
/// generate (the harness then refuses to start).
pub async fn build(cfg: &HarnessConfig) -> anyhow::Result<Built> {
    build_with(cfg, Arc::new(HttpTransport::process_default())).await
}

/// [`build`], with the transport the sweeper delivers logout tokens through
/// (tests give a fake app).
///
/// # Errors
///
/// As [`build`].
pub async fn build_with(
    cfg: &HarnessConfig,
    transport: Arc<dyn LogoutTransport>,
) -> anyhow::Result<Built> {
    let host = cfg.host()?;
    let dir = tempfile::tempdir()?;
    let fixtures = Fixtures::generate();

    // The allow list: the generated person, plus whatever `extra_allow_dids`
    // names; written as the production file and read back through the
    // production parser, so the guard checks the file the provider will read.
    let mut text = format!("[[allow]]\ndid = {:?}\n", fixtures.person.did);
    for did in &cfg.extra_allow_dids {
        text.push_str(&format!("\n[[allow]]\ndid = {did:?}\n"));
    }
    let allow_path = dir.path().join("allow.toml");
    std::fs::write(&allow_path, &text)?;
    let entries = parse_allow_list(&std::fs::read_to_string(&allow_path)?)
        .map_err(|e| anyhow::anyhow!("the allow list: {e}"))?;
    fixtures.check_allow_list(entries.iter().flat_map(|e| {
        std::iter::once(e.did.as_str()).chain(e.previous_dids.iter().map(String::as_str))
    }))?;

    let service_did = format!("did:webvh:QmHarness:{host}");
    let ring = ProviderKeyring::new(random_bundle(&service_did))?;
    let signing = ring
        .service_signing_key()
        .ok_or_else(|| anyhow::anyhow!("the generated bundle has no service key"))?;
    let key = HolderKey::new(
        signing.key_id.clone(),
        signing.private_key_multibase.clone(),
    )
    .map_err(|e| anyhow::anyhow!("the service key: {e}"))?;

    let store = ProviderStore::open(dir.path())?;
    let admission = Arc::new(AllowList::new(Some(allow_path.clone())));
    let tokens = TokensConfig::default();
    let provider_host = ProviderOobHost::new(
        HostSettings {
            service_did: service_did.clone(),
            service_name: cfg.service_name.clone(),
            public_url: cfg.issuer.clone(),
            session_max_secs: tokens.session_max_secs,
        },
        store.clone(),
        admission.clone(),
        key,
        TrustTaskVmResolver::default(),
    );
    // The per-address limits are lifted: one suite run makes hundreds of
    // authorizations from one address (assumption H4).
    let door = Arc::new(Door::with_limits(
        provider_host,
        Vec::new(),
        affinidi_rate_limit::KeyedRateLimiterState::new(0, 0),
        affinidi_rate_limit::KeyedRateLimiterState::new(0, 0),
        vti_oidc_provider::http::MAX_PENDING_REQUESTS,
    )?);
    let session_secs = tokens.session_max_secs.min(3600);
    let state = Arc::new(OpState::new(
        OpSettings {
            issuer: cfg.issuer.clone(),
            tokens,
            clients: cfg.clients.iter().map(|c| c.to_client()).collect(),
            service_did: service_did.clone(),
            service_name: cfg.service_name.clone(),
            link_host: cfg.link_host.clone(),
        },
        store,
        admission,
        TokenKeys::from_keyring(&ring)?,
        ring.subject_secret().clone(),
        door.clone(),
    ));
    let signin = Arc::new(SigninState::new(door.clone(), cfg.link_host.clone()));
    let production = router(door)
        .merge(signin_routes(signin))
        .merge(op::router(state.clone()));

    let sweeper = Arc::new(LogoutSweeper::new(state.clone(), transport));
    let wallet = Arc::new(Wallet {
        inner: production.clone(),
        person: fixtures.person.clone(),
        origin: cfg.issuer.clone(),
        host,
        service_did,
        session_secs,
    });
    // `/authorize` goes through the layer; everything else is the production router.
    let mut router = Router::new()
        .route("/authorize", get(authorize).post(authorize))
        .with_state(wallet);
    // The harness-only logout trigger, only when the configuration asks.
    if let Some(t) = &cfg.logout_trigger {
        let trigger = Arc::new(Trigger {
            inner: production.clone(),
            state: state.clone(),
            issuer: cfg.issuer.clone(),
            person_did: fixtures.person.did.clone(),
            allow_path: allow_path.clone(),
            post_logout_redirect_uris: t.post_logout_redirect_uris.clone(),
            wait: std::time::Duration::from_secs(t.wait_secs),
        });
        router = router.merge(
            Router::new()
                .route(END_SESSION_PATH, get(end_session))
                .route("/.well-known/openid-configuration", get(discovery))
                .with_state(trigger),
        );
    }
    let router = router.fallback_service(production);
    Ok(Built {
        router,
        person_did: fixtures.person.did,
        state,
        sweeper,
        _dir: dir,
    })
}

/// Serve `built` on `addr` until interrupted.
pub async fn serve(built: Built, addr: SocketAddr) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::warn!("{}", crate::BANNER);
    tracing::info!(%addr, "serving");
    tokio::spawn(built.sweeper.clone().run());
    let sweep = built.state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            if let Err(e) = sweep.sweep().await {
                tracing::warn!(error = %e, "could not sweep expired OIDC rows");
            }
        }
    });
    axum::serve(
        listener,
        built
            .router
            .into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}
