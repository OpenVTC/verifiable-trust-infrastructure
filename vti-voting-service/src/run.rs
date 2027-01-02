//! `vti-voting-service run`: serve the ballot box until the process is told to stop — over TSP
//! and DIDComm through the identity's mediator session, and over HTTPS for sessionless casts.

use std::sync::Arc;
use std::time::Duration;

use crate::boxes::Boxes;
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::config::VotingConfig;
use crate::dispatch::AppState;
use crate::identity::{Identity, load_keys};
use crate::journal::FileJournal;
use crate::messaging::{BallotBoxResponder, IdentitySession, Shared, supervise_reporting};

/// The keyspace this service's TSP relationships are kept in, under `<data_dir>/store`.
const TSP_RELATIONSHIPS: &str = "tsp_relationships";

/// How often lapsed accepted-id records are dropped.
const ACCEPTED_IDS_SWEEP: Duration = Duration::from_secs(300);

/// How long a stop waits for the mediator session to close its socket.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(15);

/// Serve `config` until SIGINT or SIGTERM.
///
/// # Errors
/// If the identity's keys are missing, the journal cannot be restored, or the listener cannot
/// bind.
pub async fn run(config: VotingConfig) -> anyhow::Result<()> {
    let did_resolver = DIDCacheClient::new(vta_sdk::resolver::build_did_cache_config(
        config.resolver_url.as_deref(),
    ))
    .await
    .map_err(|e| anyhow::anyhow!("build the DID resolver: {e}"))?;

    // The identity: provisioned, or the test did:key. A provisioned identity whose keys are
    // missing is refused rather than run half-configured.
    let (identity, session_keys) = match &config.identity {
        Some(provisioned) => {
            let store = vti_secrets::create_seed_store(&config.secrets, &config.data_dir)
                .map_err(|e| anyhow::anyhow!("open the secret store: {e}"))?;
            let bundle = load_keys(&*store).await?.ok_or_else(|| {
                anyhow::anyhow!(
                    "{} has no keys in the configured secret store; run `vti-voting-service \
                     setup`",
                    provisioned.did
                )
            })?;
            if bundle.did != provisioned.did {
                anyhow::bail!(
                    "the secret store holds keys for {}, not the configured {}",
                    bundle.did,
                    provisioned.did
                );
            }
            let secrets = vta_sdk::did_key::secrets_from_bundle(&bundle)
                .map_err(|e| anyhow::anyhow!("identity keys: {e}"))?;
            (
                Identity::from_bundle(&bundle)?,
                Some((provisioned.mediator_did.clone(), secrets)),
            )
        }
        None => {
            warn!(
                "no [identity] configured: serving as a did:key over HTTPS only. A community \
                 cannot reach this service over TSP or DIDComm; provision one with \
                 `vti-voting-service setup`"
            );
            (Identity::load_or_mint(&config.data_dir)?, None)
        }
    };
    // Printed, not only logged: it is what a community names as `ballotBox`.
    println!("ballot box DID: {}", identity.did);

    let journal_dir = config.data_dir.join("journal");
    let journal = Arc::new(FileJournal::open(&journal_dir)?);
    let restored = journal.load()?;
    let elections = restored.elections.len();
    let ballot_boxes = Boxes::restore(&identity.did, journal, restored)
        .map_err(|f| restore_failed(&f, &journal_dir))?;

    if !config.communities.allow_any && config.communities.allowed.is_empty() {
        warn!(
            "no [communities] configured: every registration is refused. Name the communities \
             this box serves in [communities] allowed"
        );
    }
    // The service's store: the accepted-document-id record (VTI-OPS-025 … 029), and the TSP
    // relationships when the identity reaches a mediator.
    let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
        data_dir: config.data_dir.join("store"),
    })
    .map_err(|e| anyhow::anyhow!("open the service store: {e}"))?;
    let accepted_ids = store
        .keyspace(crate::dispatch::ACCEPTED_IDS_KEYSPACE)
        .map_err(|e| {
            anyhow::anyhow!(
                "open keyspace {}: {e}",
                crate::dispatch::ACCEPTED_IDS_KEYSPACE
            )
        })?;
    let mut state = AppState::new(
        ballot_boxes,
        identity,
        vti_common::auth::TrustTaskVmResolver::new(did_resolver.clone()),
        config.communities.clone(),
        accepted_ids,
    );
    // Reported by the session's supervisor; read by `GET /health` and `GET /health/ready`.
    let (connected, connected_rx) = watch::channel(false);
    if session_keys.is_some() {
        state = state.with_messaging(connected_rx);
    }
    let state = Arc::new(state);

    let (stop, stopped) = watch::channel(false);
    // TSP relationships are kept on disk: a community that formed one keeps its half across
    // our restart and sends without re-inviting, and TSP §7.2.2 has us drop — unanswered —
    // every frame from a VID we hold no relationship with. Kept in memory, a restart (or a
    // reconnect, which builds a fresh ATM) silently stopped every registration.
    let relationships = match &session_keys {
        Some(_) => {
            let keyspace = store
                .keyspace(TSP_RELATIONSHIPS)
                .map_err(|e| anyhow::anyhow!("open keyspace {TSP_RELATIONSHIPS}: {e}"))?;
            let relationships = vti_common::relationship_store::build_relationship_store(keyspace);
            // Once per process, never per session.
            tokio::spawn(vti_common::relationship_store::maintenance_loop(
                relationships.clone(),
            ));
            Some(relationships)
        }
        None => None,
    };
    // The accepted-id record is read-through-expiry; the sweep only bounds the keyspace.
    {
        let state = state.clone();
        let mut stopped = stopped.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(ACCEPTED_IDS_SWEEP);
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        if let Err(e) = state.sweep_accepted_ids().await {
                            warn!(error = %e, "could not sweep the accepted-id record");
                        }
                    }
                    _ = stopped.changed() => break,
                }
            }
        });
    }
    let session = session_keys.map(|(mediator_did, secrets)| {
        let shared = Arc::new(Shared {
            did_resolver: did_resolver.clone(),
            resolver_url: config.resolver_url.clone(),
            held: Default::default(),
        });
        let mut session = IdentitySession::new(
            BallotBoxResponder::new(state.clone()),
            mediator_did,
            secrets,
        );
        if let Some(relationships) = relationships {
            session = session.with_relationship_store(relationships);
        }
        tokio::spawn(supervise_reporting(
            session,
            shared,
            stopped.clone(),
            connected,
        ))
    });

    let listener = tokio::net::TcpListener::bind(&config.listen).await?;
    info!(
        did = %state.identity.did,
        mediator = config.identity.as_ref().map_or("none (HTTPS only)", |i| i.mediator_did.as_str()),
        listen = %config.listen,
        data_dir = %config.data_dir.display(),
        elections,
        messaging = session.is_some(),
        "voting service ready — holding ballots it cannot attribute"
    );
    let mut http_stopped = stopped.clone();
    // With the peer's address: the cast door's per-address limit is keyed on it.
    let clients =
        vti_common::rate_limit::TrustedProxyKeyExtractor::new(config.trust_xff_cidrs.clone())
            .map_err(|e| anyhow::anyhow!("trust_xff_cidrs: {e}"))?;
    let app = crate::http::serving_router(state, &config.rate_limits, clients)
        .into_make_service_with_connect_info::<std::net::SocketAddr>();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            tokio::select! {
                () = shutdown_signal() => {}
                _ = http_stopped.changed() => {}
            }
        })
        .await?;

    info!("stopping: closing the mediator session");
    let _ = stop.send(true);
    if let Some(task) = session
        && tokio::time::timeout(SHUTDOWN_GRACE, task).await.is_err()
    {
        warn!("the mediator session did not close within {SHUTDOWN_GRACE:?}");
    }
    did_resolver.stop();
    Ok(())
}

use vti_common::runtime::shutdown_signal;

/// The startup error for a journal that cannot be restored, with the remedy when the cause is an
/// earlier key format.
fn restore_failed(
    f: &vti_voting::service::Failure,
    journal_dir: &std::path::Path,
) -> anyhow::Error {
    if f.local == vti_voting::service::RESTORE_EARLIER_FORMAT {
        anyhow::anyhow!(
            "restoring the journal: {}.\n\
             This journal was written by an earlier release, before voting moved to PCS 0.2; its \
             elections, and the voters' credentials for them, cannot be carried forward. Stop \
             here if any of them still matter. Otherwise move the journal aside, start the \
             service, and register the elections again from the community:\n    \
             mv {} {}.pcs-0.1",
            f.reason,
            journal_dir.display(),
            journal_dir.display(),
        )
    } else {
        anyhow::anyhow!("restoring the journal: {} ({})", f.reason, f.local)
    }
}
