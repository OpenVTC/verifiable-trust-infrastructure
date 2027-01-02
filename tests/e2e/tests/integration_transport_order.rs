//! `vta_sdk::integration` reaches the VTA over TSP, then DIDComm, then REST.
//!
//! Drives `startup` and `authenticate`, the entry points of every service whose
//! keys a VTA holds, against a whole VTA on a real mediator
//! (`MockVta::start_with_transports`), and checks which transport was used, that
//! a dead route costs only its share of the time, and that with REST ruled out
//! nothing connects to the VTA's URL.
//!
//! The mock's own `did:peer` is too small to name a mediator DID for TSP, so
//! each test gives the integration a resolver holding a document that does.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use affinidi_did_resolver_cache_sdk::{
    DIDCacheClient, config::DIDCacheConfigBuilder, network_resolvers::HostPolicy,
};
use affinidi_messaging_test_mediator::TestMediator;
use ed25519_dalek::SigningKey;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vta_sdk::client::{CreateDidWebvhRequest, SurfaceTransport, VtaClient};
use vta_sdk::credentials::CredentialBundle;
use vta_sdk::did_key::ed25519_multibase_pubkey;
use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};
use vta_sdk::error::VtaError;
use vta_sdk::integration::{
    CachedKeys, FallbackReason, KeptSecrets, KeyRelease, SecretCache, SecretSource, StartupResult,
    TransportPreference, VtaIntegrationError, VtaServiceConfig, authenticate, startup,
    startup_with_reason,
};
use vta_sdk::keys::KeyType;
use vta_sdk::protocols::did_management::update::{RotateDidWebvhKeysBody, UpdateDidWebvhBody};
use vta_test_support::MockVta;

mod common;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

struct NoCache;

impl SecretCache for NoCache {
    async fn store(&self, _: &KeptSecrets) -> Result<(), BoxError> {
        Ok(())
    }
    async fn load(&self) -> Result<Option<KeptSecrets>, BoxError> {
        Ok(None)
    }
    async fn clear(&self) -> Result<(), BoxError> {
        Ok(())
    }
}

/// Holds keys from an earlier start.
struct Cached;

impl SecretCache for Cached {
    async fn store(&self, _: &KeptSecrets) -> Result<(), BoxError> {
        Ok(())
    }
    async fn load(&self) -> Result<Option<KeptSecrets>, BoxError> {
        let (did, key) = did_key_from_seed(0x01);
        let bundle = DidSecretsBundle {
            secrets: vec![SecretEntry {
                key_id: format!("{did}#key"),
                key_type: KeyType::Ed25519,
                private_key_multibase: key,
            }],
            did,
        };
        Ok(Some(bundle.into()))
    }
    async fn clear(&self) -> Result<(), BoxError> {
        Ok(())
    }
}

/// Deterministic `did:key` + matching multibase private key from a seed byte.
fn did_key_from_seed(seed_byte: u8) -> (String, String) {
    let seed = [seed_byte; 32];
    let sk = SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key().to_bytes();
    let did = format!("did:key:{}", ed25519_multibase_pubkey(&pk));
    let mut buf = vec![0x80, 0x26];
    buf.extend_from_slice(&seed);
    let priv_mb = multibase::encode(multibase::Base::Base58Btc, &buf);
    (did, priv_mb)
}

/// The VTA's URL, as something that must not be connected to.
struct RestApi {
    url: String,
    listener: tokio::net::TcpListener,
}

impl RestApi {
    async fn listen() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        Self { url, listener }
    }

    /// The kernel queues a connection until it is accepted, so one made
    /// earlier is seen here.
    async fn was_contacted(&self) -> bool {
        tokio::time::timeout(Duration::from_millis(200), self.listener.accept())
            .await
            .is_ok()
    }
}

struct Setup {
    mock: MockVta,
    config: VtaServiceConfig,
}

/// Make `call`, and again while the test mediator refuses it for coming too fast:
/// its limit is per IP address, which every party here shares, and the test
/// builder cannot set it. Any other error is the answer.
///
/// Safe for a call that must not run twice: the limiter refuses a message before
/// the mediator takes it, so the VTA never saw the one it refused.
async fn unhurried<T, E: std::fmt::Display>(
    mut call: impl AsyncFnMut() -> Result<T, E>,
) -> Result<T, E> {
    for _ in 0..30 {
        let result = call().await;
        let refusal = match &result {
            Err(e) => e.to_string(),
            Ok(_) => return result,
        };
        // `VtaError::RateLimited`, alone or within another error's text.
        if !refusal.contains("rate limited by the mediator") {
            return result;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    call().await
}

/// A client of `config`'s VTA, which is up.
async fn connected(config: &VtaServiceConfig) -> VtaClient {
    unhurried(async || authenticate(config).await)
        .await
        .expect("connects")
}

/// [`startup_with_reason`] with the VTA and its mediator up.
async fn started(
    config: &VtaServiceConfig,
    cache: &impl SecretCache,
) -> Result<(StartupResult, Option<FallbackReason>), VtaIntegrationError> {
    for _ in 0..30 {
        let result = unhurried(async || startup_with_reason(config, cache).await).await;
        // With keys in the cache a start does not return the mediator's refusal,
        // only that the VTA was not reached. Nothing else keeps it away here.
        if !matches!(result, Ok((_, Some(FallbackReason::Unreachable)))) {
            return result;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    startup_with_reason(config, cache).await
}

/// A VTA, a credential it accepts, and a resolver whose document for the VTA
/// names these mediators.
async fn setup(
    seed: u8,
    allow: &str,
    vta_url: Option<String>,
    mediators: impl FnOnce(&MockVta) -> (Option<String>, Option<String>),
) -> Setup {
    common::init_tracing();
    let mock = MockVta::start_with_transports().await;
    let (did, key) = did_key_from_seed(seed);
    mock.register_mediator_account(&did).await;
    mock.grant_super_admin(&did).await;

    let (tsp, didcomm) = mediators(&mock);
    let mut services = Vec::new();
    for (id, kind, mediator) in [
        ("tsp", "TSPTransport", tsp),
        ("didcomm", "DIDCommMessaging", didcomm),
    ] {
        if let Some(mediator) = mediator {
            services.push(json!({
                "id": format!("{}#{id}", mock.vta_did()),
                "type": kind,
                "serviceEndpoint": { "uri": mediator },
            }));
        }
    }
    let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .unwrap();
    let mut doc =
        serde_json::to_value(resolver.resolve(mock.vta_did()).await.unwrap().doc).unwrap();
    doc["service"] = json!(services);
    resolver
        .add_did_document(mock.vta_did(), serde_json::from_value(doc).unwrap())
        .await;

    let mut credential = CredentialBundle::new(did, key, mock.vta_did());
    credential.vta_url = vta_url;
    let mut config = VtaServiceConfig::new(
        credential,
        "no-such-context",
        // The DID these tests mint is served nowhere.
        KeyRelease::UnsealedForSelfServedDid,
    );
    config.context.did_resolver = Some(Arc::new(resolver));
    config.context.transport_preference = match allow {
        "auto" => TransportPreference::Auto,
        list => TransportPreference::Allow(list.parse().unwrap()),
    };
    Setup { mock, config }
}

/// A mediator DID nothing answers at any more.
async fn dead_mediator() -> String {
    let mediator = TestMediator::spawn().await.unwrap();
    let did = mediator.did().to_string();
    mediator.shutdown();
    let _ = mediator.join().await;
    did
}

fn live(mock: &MockVta) -> Option<String> {
    Some(mock.mediator_did().to_string())
}

/// Which transport `authenticate` settles on.
async fn chosen(setup: &Setup) -> SurfaceTransport {
    let client = connected(&setup.config).await;
    let transport = client.trust_task_transport();
    client.shutdown().await;
    transport
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tsp_is_used_when_the_vta_advertises_it() {
    let rest = RestApi::listen().await;
    let s = setup(0x31, "auto", Some(rest.url.clone()), |m| (live(m), live(m))).await;
    assert_eq!(chosen(&s).await, SurfaceTransport::Tsp);
    assert!(!rest.was_contacted().await);
    s.mock.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn didcomm_is_used_when_the_vta_does_not_advertise_tsp() {
    let s = setup(0x32, "auto", None, |m| (None, live(m))).await;
    assert_eq!(chosen(&s).await, SurfaceTransport::Didcomm);
    s.mock.shutdown().await;
}

/// The TSP mediator is gone: DIDComm takes over, well within the timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dead_tsp_route_steps_down_to_didcomm() {
    let dead = dead_mediator().await;
    let s = setup(0x33, "tsp,didcomm", None, |m| (Some(dead), live(m))).await;
    let started = Instant::now();
    assert_eq!(chosen(&s).await, SurfaceTransport::Didcomm);
    assert!(
        started.elapsed() < Duration::from_secs(25),
        "took {:?} of 30 s",
        started.elapsed()
    );
    s.mock.shutdown().await;
}

/// Both mediators are gone: REST takes over when it is allowed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dead_mediators_step_down_to_rest() {
    let dead = dead_mediator().await;
    let mut s = setup(0x34, "auto", None, |_| (Some(dead.clone()), Some(dead))).await;
    s.config.auth.url_override = Some(s.mock.base_url().to_string());
    assert_eq!(chosen(&s).await, SurfaceTransport::Rest);
    s.mock.shutdown().await;
}

/// The same with REST ruled out: an error within the timeout, and no
/// connection to the VTA's URL, from either entry point.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_rest_the_vtas_url_is_never_contacted() {
    let dead = dead_mediator().await;
    let rest = RestApi::listen().await;
    let mut s = setup(0x35, "tsp,didcomm", Some(rest.url.clone()), |_| {
        (Some(dead.clone()), Some(dead))
    })
    .await;
    s.config.auth.url_override = Some(rest.url.clone());
    s.config.auth.timeout = Some(Duration::from_secs(12));

    let started = Instant::now();
    assert!(authenticate(&s.config).await.is_err());
    assert!(startup(&s.config, &NoCache).await.is_err());
    assert!(
        started.elapsed() < Duration::from_secs(40),
        "two timeouts of 12 s, and closing their sessions: took {:?}",
        started.elapsed()
    );
    assert!(!rest.was_contacted().await, "REST is ruled out");
    s.mock.shutdown().await;
}

/// The VTA is behind a live mediator but reads nothing: the mediator accepting
/// the message is not an answer, so the next transport is tried.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vta_that_does_not_answer_steps_down() {
    let s = setup(0x36, "auto", None, |m| (live(m), live(m))).await;
    let mut config = s.config.clone();
    // Another VTA's DID, with an account at the mediator and nobody reading it.
    let (silent, _) = did_key_from_seed(0x37);
    s.mock.register_mediator_account(&silent).await;
    let mut resolver = (**config.context.did_resolver.as_ref().unwrap()).clone();
    let doc = resolver.resolve(s.mock.vta_did()).await.unwrap().doc;
    resolver.add_did_document(&silent, doc).await;
    config.context.did_resolver = Some(Arc::new(resolver));
    config.auth.credential.vta_did = silent;
    let rest = RestApi::listen().await;
    config.auth.url_override = Some(rest.url.clone());
    config.auth.timeout = Some(Duration::from_secs(20));

    let attempt = tokio::spawn(async move { authenticate(&config).await.map(|_| ()) });
    let reached = tokio::time::timeout(Duration::from_secs(30), rest.listener.accept()).await;
    assert!(
        reached.is_ok(),
        "TSP and DIDComm went unanswered: REST is next"
    );
    drop((reached, rest));
    assert!(attempt.await.unwrap().is_err());
    s.mock.shutdown().await;
}

/// The context the mock starts with.
const CONTEXT: &str = "ctx1";

/// Give [`CONTEXT`] a DID, whose keys the VTA then releases to a service.
async fn mint_service_did(client: &VtaClient) -> String {
    mint_service_did_at(client, "https://example.com/integration").await
}

async fn mint_service_did_at(client: &VtaClient, url: &str) -> String {
    let minted = unhurried(async || {
        client
            .create_did_webvh(CreateDidWebvhRequest {
                context_id: CONTEXT.into(),
                server_id: None,
                url: Some(url.into()),
                path: None,
                path_mode: None,
                domain: None,
                label: None,
                portable: true,
                add_mediator_service: false,
                add_tsp_service: false,
                additional_services: None,
                pre_rotation_count: 1,
                did_document: None,
                did_log: None,
                set_primary: true,
                signing_key_id: None,
                ka_key_id: None,
                template: None,
                template_context: None,
                template_vars: Default::default(),
            })
            .await
    })
    .await;
    minted.expect("mint the service's DID").did
}

/// Everything a service asks of the VTA holding its keys works with TSP alone:
/// its DID rotates, its keys are released, and once they are, the refusal to
/// rotate a DID whose keys are held elsewhere arrives as the same
/// [`VtaError::Conflict`] as on the other transports.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotation_and_key_release_work_over_tsp() {
    let mut s = setup(0x38, "tsp", None, |m| (live(m), None)).await;

    let client = connected(&s.config).await;
    assert_eq!(client.trust_task_transport(), SurfaceTransport::Tsp);
    let context = CONTEXT;
    let did = mint_service_did(&client).await;
    unhurried(async || {
        client
            .rotate_did_webvh_keys_by_did(&did, Default::default())
            .await
    })
    .await
    .expect("rotates while only the VTA holds the keys");
    client.shutdown().await;

    s.config.context.id = context.into();
    let (result, _) = started(&s.config, &NoCache).await.expect("the bundle");
    assert_eq!(result.source, SecretSource::Vta);
    assert_eq!(result.did, did);
    assert!(!result.bundle.secrets.is_empty());

    let client = connected(&s.config).await;
    let refused = unhurried(async || {
        client
            .rotate_did_webvh_keys_by_did(&did, Default::default())
            .await
    })
    .await
    .expect_err("the service holds the keys now");
    client.shutdown().await;
    assert!(matches!(refused, VtaError::Conflict(_)), "{refused:?}");
    s.mock.shutdown().await;
}

/// A cache in memory.
#[derive(Default)]
struct Memory(Mutex<Option<KeptSecrets>>);

impl SecretCache for Memory {
    async fn store(&self, secrets: &KeptSecrets) -> Result<(), BoxError> {
        *self.0.lock().unwrap() = Some(secrets.clone());
        Ok(())
    }
    async fn load(&self) -> Result<Option<KeptSecrets>, BoxError> {
        Ok(self.0.lock().unwrap().clone())
    }
    async fn clear(&self) -> Result<(), BoxError> {
        *self.0.lock().unwrap() = None;
        Ok(())
    }
}

/// Serves the log of one DID over HTTP on a loopback port.
#[derive(Clone)]
struct LogHost {
    log: Arc<Mutex<String>>,
    port: u16,
}

impl LogHost {
    async fn start() -> Self {
        let log = Arc::new(Mutex::new(String::new()));
        let served = log.clone();
        let app = axum::Router::new().fallback(move || {
            let log = served.lock().unwrap().clone();
            async move { log }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { log, port }
    }

    /// Serve `did`'s log as the VTA has it now. Its latest document.
    async fn publish(&self, client: &VtaClient, did: &str) -> serde_json::Value {
        let served = unhurried(async || client.get_did_webvh_log(did).await).await;
        let log = served.unwrap().log.unwrap();
        let last: serde_json::Value =
            serde_json::from_str(log.lines().last().expect("an entry")).unwrap();
        *self.log.lock().unwrap() = log;
        last["state"].clone()
    }
}

fn private_keys(bundle: &DidSecretsBundle) -> Vec<String> {
    let keys = bundle.secrets.iter();
    keys.map(|k| k.private_key_multibase.clone()).collect()
}

/// A service's life with sealed keys (`vta/contexts/secrets/2.0`) against a
/// whole VTA, with a DID whose log is really served: the first start, a
/// rotation before and after its publication, a key the VTA does not have, and
/// the end of the DID.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_service_lives_on_sealed_keys() {
    let mut s = setup(0x3a, "tsp", None, |m| (live(m), None)).await;
    let host = LogHost::start().await;

    // The same view of the VTA, with a resolver that may ask this machine.
    let known = s.config.context.did_resolver.take().unwrap();
    let vta_doc = known.resolve(s.mock.vta_did()).await.unwrap().doc;
    let mut resolver = DIDCacheClient::new(
        DIDCacheConfigBuilder::default()
            .with_host_policy(HostPolicy::AllowPrivate)
            .build(),
    )
    .await
    .unwrap();
    resolver.add_did_document(s.mock.vta_did(), vta_doc).await;
    s.config.context.did_resolver = Some(Arc::new(resolver));
    s.config.context.id = CONTEXT.into();
    s.config.context.key_release = KeyRelease::Sealed;
    let cache = Memory::default();
    let kept = || cache.0.lock().unwrap().clone();

    let client = connected(&s.config).await;
    let url = format!("http://localhost:{}/service", host.port);
    let did = mint_service_did_at(&client, &url).await;
    client.shutdown().await;

    // Nothing is taken on trust: without the document there is no first start.
    let unpublished = started(&s.config, &cache).await.map(|_| ()).unwrap_err();
    assert!(unpublished.to_string().contains(&did), "{unpublished}");
    assert!(kept().is_none());

    let client = connected(&s.config).await;
    host.publish(&client, &did).await;
    client.shutdown().await;
    let (first, reason) = started(&s.config, &cache).await.unwrap();
    assert_eq!((first.source, reason), (SecretSource::Vta, None));
    assert_eq!(first.did, did);
    assert!(first.missing.is_empty());
    let loaded = first.loaded.expect("loaded whole");
    assert_eq!(kept().unwrap().bundle_version, Some(loaded.bundle_version));
    let old = private_keys(&first.bundle);
    assert!(!old.is_empty());

    // The VTA rotates. Until the new log is served, the new keys are not the
    // document's, and the service goes on with the old ones.
    let client = connected(&s.config).await;
    let rotate = || RotateDidWebvhKeysBody {
        acknowledge_holder_break: Some(true),
        ..Default::default()
    };
    unhurried(async || client.rotate_did_webvh_keys_by_did(&did, rotate()).await)
        .await
        .expect("rotates");
    client.shutdown().await;
    let (early, reason) = started(&s.config, &cache).await.unwrap();
    assert_eq!(reason, Some(FallbackReason::NotInstalled));
    assert_eq!(early.source, SecretSource::Cache);
    assert_eq!(private_keys(&early.bundle), old);

    let client = connected(&s.config).await;
    host.publish(&client, &did).await;
    client.shutdown().await;
    let rotated = started(&s.config, &cache).await.unwrap().0;
    assert!(rotated.missing.is_empty(), "{:?}", rotated.missing);
    let newer = rotated.loaded.expect("loaded whole");
    assert!(newer.bundle_version > loaded.bundle_version);
    let new = private_keys(&rotated.bundle);
    assert!(!new.is_empty() && new.iter().all(|k| !old.contains(k)));
    let stored = kept().unwrap();
    assert!(
        stored
            .held()
            .all(|k| !old.contains(&k.private_key_multibase.to_string()))
    );

    // A key the service holds and the document lists, and the VTA does not
    // have: a release that lacks it does not end it.
    let client = connected(&s.config).await;
    let (extra_did, extra) = did_key_from_seed(0x3b);
    let extra_id = format!("{did}#extra");
    let mut document = host.publish(&client, &did).await;
    document["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": extra_id,
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": extra_did.strip_prefix("did:key:").unwrap(),
        }));
    document["capabilityInvocation"] = json!([extra_id]);
    let update = || UpdateDidWebvhBody {
        document: Some(document.clone()),
        // The service holds this DID's keys, and the VTA cannot give it this one.
        acknowledge_holder_break: Some(true),
        ..Default::default()
    };
    unhurried(async || client.update_did_webvh_by_did(&did, update()).await)
        .await
        .expect("lists the key");
    host.publish(&client, &did).await;
    client.shutdown().await;
    let mut held = kept().unwrap();
    held.bundle.secrets.push(SecretEntry {
        key_id: extra_id.clone(),
        key_type: KeyType::Ed25519,
        private_key_multibase: extra.clone(),
    });
    cache.store(&held).await.unwrap();
    let lacking = started(&s.config, &cache).await.unwrap().0;
    assert_eq!(lacking.source, SecretSource::Vta);
    assert_eq!(lacking.missing, [extra_id]);
    assert!(lacking.loaded.is_none(), "not loaded whole");
    assert!(private_keys(&lacking.bundle).contains(&extra));
    let stored = kept().unwrap();
    assert_eq!(stored.bundle_version, Some(newer.bundle_version));
    assert!(private_keys(&stored.bundle).contains(&extra));

    // The DID ends, and with it every key the service has.
    let client = connected(&s.config).await;
    unhurried(async || client.clear_context_did(CONTEXT).await)
        .await
        .expect("cleared");
    unhurried(async || client.delete_did_webvh(&did).await)
        .await
        .expect("deleted");
    client.shutdown().await;
    let ended = started(&s.config, &cache).await.map(|_| ()).unwrap_err();
    assert!(
        matches!(
            ended,
            VtaIntegrationError::KeysWithdrawn {
                cached: CachedKeys::Destroyed,
                ..
            }
        ),
        "{ended:?}"
    );
    assert!(kept().is_none(), "nothing is left to start on");
    s.mock.shutdown().await;
}

/// A context that has another DID than the service's, as when its settings name
/// another service's: nothing of it is stored or used, whichever task gave the
/// keys, unless the service names that DID as its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_services_context_changes_nothing() {
    let mut s = setup(0x3c, "tsp", None, |m| (live(m), None)).await;
    s.config.context.id = CONTEXT.into();
    let client = authenticate(&s.config).await.expect("connects");
    let theirs = mint_service_did(&client).await;
    client.shutdown().await;

    let own = "did:web:service.example";
    let (_, key) = did_key_from_seed(0x3d);
    let held = KeptSecrets::from(DidSecretsBundle {
        did: own.into(),
        secrets: vec![SecretEntry {
            key_id: format!("{own}#key-0"),
            key_type: KeyType::Ed25519,
            private_key_multibase: key.clone(),
        }],
    });
    let cache = Memory::default();
    let kept = || cache.0.lock().unwrap().clone();
    let refused = |e: VtaIntegrationError| {
        let text = e.to_string();
        assert!(matches!(e, VtaIntegrationError::OtherDid { .. }), "{e:?}");
        for named in [CONTEXT, own, &theirs] {
            assert!(text.contains(named), "{named}: {text}");
        }
    };
    for release in [KeyRelease::Sealed, KeyRelease::UnsealedForSelfServedDid] {
        s.config.context.key_release = release;
        // By the cached keys, and without them by the DID the service names.
        for (cached, expected) in [(Some(&held), None), (None, Some(own))] {
            *cache.0.lock().unwrap() = cached.cloned();
            s.config.context.expected_did = expected.map(str::to_string);
            let e = startup(&s.config, &cache).await.map(|_| ()).unwrap_err();
            refused(e);
            let left = kept().map(|kept| private_keys(&kept.bundle));
            assert_eq!(left, cached.map(|_| vec![key.clone()]));
        }
    }

    // On purpose.
    *cache.0.lock().unwrap() = Some(held);
    s.config.context.expected_did = Some(theirs.clone());
    let changed = startup(&s.config, &cache).await.expect("starts");
    assert_eq!(
        (changed.did.as_str(), changed.source),
        (theirs.as_str(), SecretSource::Vta)
    );
    assert_eq!(kept().unwrap().bundle.did, theirs);

    // The cached keys of another DID than the expected one are not used either.
    s.config.context.expected_did = Some(own.into());
    s.config.context.id = "no-such-context".into();
    let e = startup(&s.config, &cache).await.map(|_| ()).unwrap_err();
    assert!(matches!(e, VtaIntegrationError::Vta(_)), "{e:?}");
    s.mock.shutdown().await;
}

/// Stands between the clients and a mediator, at the address its DID names, to
/// count the websockets open to it and to stop answering on them.
struct Front {
    /// Websockets open now. Not every connection: an HTTP client keeps idle
    /// ones for a while, and those are no session.
    open: Arc<AtomicUsize>,
    /// Upgraded connections (websockets) made so far.
    websockets: Arc<AtomicUsize>,
    /// Forward nothing to the mediator once a websocket is up, on any
    /// connection: sessions are accepted, and nothing sent on them arrives.
    mute_after_upgrade: Arc<AtomicBool>,
    /// Drop every connection, then accept new ones and never answer: a mediator
    /// that went away behind a load balancer.
    gone: Arc<AtomicBool>,
    /// Answer this many more HTTP requests with a 429 that asks for one second,
    /// as the mediator's rate limiter does.
    refuse: Arc<AtomicUsize>,
    /// Requests refused so far.
    refused: Arc<AtomicUsize>,
}

impl Front {
    /// A mediator behind a front, and its DID.
    async fn spawn() -> (Self, affinidi_messaging_test_mediator::TestMediatorHandle) {
        // The DID names the first instance's address, which the front takes
        // over; the replica answers for the same DID behind it.
        let first = TestMediator::spawn().await.unwrap();
        let (address, identity) = (first.bound_addr(), first.replica_identity());
        first.shutdown();
        let _ = first.join().await;
        let mediator = TestMediator::builder()
            .replica_of(identity)
            // As `MockVta`'s: without it a TSP invite is refused.
            .local_direct_delivery(true, false)
            .spawn()
            .await
            .unwrap();
        let front = Self {
            open: Arc::default(),
            websockets: Arc::default(),
            mute_after_upgrade: Arc::default(),
            gone: Arc::default(),
            refuse: Arc::default(),
            refused: Arc::default(),
        };
        let listener = tokio::net::TcpListener::bind(address).await.unwrap();
        let behind = mediator.bound_addr();
        let (open, websockets, mute) = (
            front.open.clone(),
            front.websockets.clone(),
            front.mute_after_upgrade.clone(),
        );
        let gone = front.gone.clone();
        let (refuse, refused) = (front.refuse.clone(), front.refused.clone());
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                // Only this loop counts down.
                let left = refuse.load(SeqCst);
                if left > 0 {
                    refuse.store(left - 1, SeqCst);
                    refused.fetch_add(1, SeqCst);
                    tokio::spawn(too_many_requests(client));
                    continue;
                }
                let (open, websockets, mute) = (open.clone(), websockets.clone(), mute.clone());
                let gone = gone.clone();
                tokio::spawn(async move {
                    if gone.load(SeqCst) {
                        tokio::time::sleep(Duration::from_secs(600)).await;
                    }
                    if let Ok(mut server) = tokio::net::TcpStream::connect(behind).await
                        && relay(&mut client, &mut server, &websockets, &open, &mute, &gone).await
                    {
                        open.fetch_sub(1, SeqCst);
                    }
                });
            }
        });
        (front, mediator)
    }

    fn open(&self) -> usize {
        self.open.load(SeqCst)
    }

    /// Wait until every websocket is closed, and see that it stays so: a
    /// session left behind reconnects.
    async fn stays_closed(&self, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while self.open() > 0 {
            assert!(Instant::now() < deadline, "{what}: {} open", self.open());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(self.open(), 0, "{what}: a session reconnected");
        }
    }
}

/// Refuse the one request on this connection as the mediator's limiter does.
async fn too_many_requests(mut client: tokio::net::TcpStream) {
    let mut request = Vec::new();
    let mut part = [0; 4096];
    let body_starts = loop {
        match client.read(&mut part).await {
            Ok(n) if n > 0 => request.extend_from_slice(&part[..n]),
            _ => return,
        }
        if let Some(at) = request.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
    };
    // Read the whole body first: closing with data unread resets the connection
    // and may take the answer with it.
    let head = String::from_utf8_lossy(&request[..body_starts]).to_lowercase();
    let length: usize = head
        .split("content-length:")
        .nth(1)
        .and_then(|rest| rest.lines().next()?.trim().parse().ok())
        .unwrap_or(0);
    while request.len() < body_starts + length {
        match client.read(&mut part).await {
            Ok(n) if n > 0 => request.extend_from_slice(&part[..n]),
            _ => return,
        }
    }
    let _ = client
        .write_all(
            b"HTTP/1.1 429 Too Many Requests\r\nx-rate-limit-source: mediator\r\n\
              retry-after: 1\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        )
        .await;
    let _ = client.shutdown().await;
}

/// Copy both ways until either side closes. Whether it became a websocket.
async fn relay(
    client: &mut tokio::net::TcpStream,
    server: &mut tokio::net::TcpStream,
    websockets: &AtomicUsize,
    open: &AtomicUsize,
    mute: &AtomicBool,
    gone: &AtomicBool,
) -> bool {
    let mut is_up = false;
    let (mut from_client, mut to_client) = client.split();
    let (mut from_server, mut to_server) = server.split();
    let (mut up, mut down) = (vec![0; 16_384], vec![0; 16_384]);
    loop {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(50)) => {
                if gone.load(SeqCst) { return is_up }
            }
            n = from_client.read(&mut up) => match n {
                Ok(n) if n > 0 => {
                    if mute.load(SeqCst) && websockets.load(SeqCst) > 0 {
                        continue;
                    }
                    if to_server.write_all(&up[..n]).await.is_err() { return is_up }
                }
                _ => return is_up,
            },
            n = from_server.read(&mut down) => match n {
                Ok(n) if n > 0 => {
                    if down[..n].starts_with(b"HTTP/1.1 101") {
                        websockets.fetch_add(1, SeqCst);
                        open.fetch_add(1, SeqCst);
                        is_up = true;
                    }
                    if to_client.write_all(&down[..n]).await.is_err() { return is_up }
                }
                _ => return is_up,
            },
        }
    }
}

/// A credential for a VTA that nobody runs, behind `mediator`.
async fn nobody_behind(
    mediator: &affinidi_messaging_test_mediator::TestMediatorHandle,
    seed: u8,
    allow: &str,
) -> VtaServiceConfig {
    let (did, key) = did_key_from_seed(seed);
    let (vta_did, _) = did_key_from_seed(seed + 1);
    for did in [&did, &vta_did] {
        mediator.register_local_did(did).await.unwrap();
    }
    let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .unwrap();
    let mut doc = serde_json::to_value(resolver.resolve(&vta_did).await.unwrap().doc).unwrap();
    doc["service"] = json!([
        { "id": format!("{vta_did}#tsp"), "type": "TSPTransport",
          "serviceEndpoint": { "uri": mediator.did() } },
        { "id": format!("{vta_did}#didcomm"), "type": "DIDCommMessaging",
          "serviceEndpoint": { "uri": mediator.did() } },
    ]);
    resolver
        .add_did_document(&vta_did, serde_json::from_value(doc).unwrap())
        .await;
    let mut config = VtaServiceConfig::new(
        CredentialBundle::new(did, key, vta_did),
        "ctx1",
        KeyRelease::UnsealedForSelfServedDid,
    );
    config.context.did_resolver = Some(Arc::new(resolver));
    config.context.transport_preference = TransportPreference::Allow(allow.parse().unwrap());
    config
}

/// The deadline passes part way through a connect, at many points of it: no
/// session is left reconnecting for the credential's DID, whether it is the
/// step's own deadline or the caller that stops waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connect_cut_short_leaves_no_session() {
    common::init_tracing();
    for (seed, transport) in [(0x50, "tsp"), (0x60, "didcomm")] {
        let (front, mediator) = Front::spawn().await;
        let config = nobody_behind(&mediator, seed, transport).await;
        // Until the session is up, then into waiting for the answer.
        for ms in (0..400).step_by(20).chain([600, 1_000, 2_000]) {
            let mut cut = config.clone();
            cut.auth.timeout = Some(Duration::from_millis(ms));
            startup(&cut, &NoCache).await.map(|_| ()).unwrap_err();
            let dropped = startup(&config, &NoCache);
            let _ = tokio::time::timeout(Duration::from_millis(ms), dropped).await;
        }
        assert!(
            front.websockets.load(SeqCst) > 2,
            "{transport}: some were cut after the session was up"
        );
        front.stays_closed(transport).await;
        mediator.shutdown();
    }
}

/// The mediator accepts the TSP session and then goes quiet, so neither the
/// relationship nor a request ever completes: an error in time, and nothing
/// left connected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mediator_that_goes_quiet_leaves_no_session() {
    common::init_tracing();
    let (front, mediator) = Front::spawn().await;
    front.mute_after_upgrade.store(true, SeqCst);
    let mut config = nobody_behind(&mediator, 0x70, "tsp").await;
    config.auth.timeout = Some(Duration::from_secs(4));
    for _ in 0..2 {
        front.websockets.store(0, SeqCst);
        let started = Instant::now();
        startup(&config, &NoCache).await.map(|_| ()).unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(front.websockets.load(SeqCst), 1, "the session was accepted");
    }
    front.stays_closed("tsp").await;
    mediator.shutdown();
}

/// A TSP mediator that accepts connections and never says anything costs TSP's
/// share of the time, and DIDComm still answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_tsp_mediator_leaves_time_for_didcomm() {
    let mute = TestMediator::spawn().await.unwrap();
    let (address, did) = (mute.bound_addr(), mute.did().to_string());
    mute.shutdown();
    let _ = mute.join().await;
    let silent = tokio::net::TcpListener::bind(address).await.unwrap();
    let held = tokio::spawn(async move {
        let mut connections = Vec::new();
        while let Ok((connection, _)) = silent.accept().await {
            connections.push(connection);
        }
    });
    let s = setup(0x3a, "tsp,didcomm", None, |m| (Some(did), live(m))).await;
    let started = Instant::now();
    assert_eq!(chosen(&s).await, SurfaceTransport::Didcomm);
    assert!(started.elapsed() < Duration::from_secs(25));
    held.abort();
    s.mock.shutdown().await;
}

/// A mediator that refuses the first requests as coming too fast works: the
/// service waits and gets its session there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rate_limited_mediator_is_waited_for() {
    common::init_tracing();
    for (seed, transport) in [(0x90, "tsp"), (0x92, "didcomm")] {
        let (front, mediator) = Front::spawn().await;
        // More than the messaging SDK's own login retries take up.
        front.refuse.store(5, SeqCst);
        let mut config = nobody_behind(&mediator, seed, transport).await;
        config.auth.timeout = Some(Duration::from_secs(60));
        // The only transport, so no answer from the VTA is needed.
        let client = authenticate(&config).await.expect(transport);
        assert_eq!(front.refused.load(SeqCst), 5, "{transport}: all were met");
        client.shutdown().await;
        mediator.shutdown();
    }
}

/// Refusals without end cost a start its time and no more, and the error says
/// that it was a rate limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_rate_limits_ends_the_start_in_time() {
    common::init_tracing();
    for (seed, transport) in [(0x94, "tsp"), (0x96, "didcomm")] {
        let (front, mediator) = Front::spawn().await;
        front.refuse.store(usize::MAX, SeqCst);
        let mut config = nobody_behind(&mediator, seed, transport).await;
        let time = Duration::from_secs(12);
        config.auth.timeout = Some(time);
        let started = Instant::now();
        let e = startup(&config, &NoCache).await.map(|_| ()).unwrap_err();
        // Closing takes a moment; a flood adds nothing to it.
        assert!(
            started.elapsed() < time + Duration::from_secs(6),
            "{transport}"
        );
        assert!(
            matches!(&e, VtaIntegrationError::Vta(e) if e.is_rate_limited()),
            "{transport}: {e:?}"
        );
        let refused = front.refused.load(SeqCst);
        assert!(
            (2..=30).contains(&refused),
            "{transport}: {refused} requests"
        );
        mediator.shutdown();
    }
}

/// The mediator goes away after accepting the session. Closing a DIDComm
/// session then takes until its transport gives up dialling, about half a
/// minute; REST is still tried, and the whole start ends in its time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mediator_gone_after_the_connect_leaves_time_for_rest() {
    common::init_tracing();
    for (seed, transport) in [(0x80, "tsp"), (0x82, "didcomm")] {
        let (front, mediator) = Front::spawn().await;
        let rest = RestApi::listen().await;
        let mut config = nobody_behind(&mediator, seed, &format!("{transport},rest")).await;
        config.auth.url_override = Some(rest.url.clone());
        config.auth.timeout = Some(Duration::from_secs(12));
        let started = Instant::now();
        let start = tokio::spawn(async move { startup(&config, &NoCache).await.map(|_| ()) });
        while front.websockets.load(SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        front.gone.store(true, SeqCst);

        let e = start.await.unwrap().unwrap_err();
        let took = started.elapsed();
        assert!(took < Duration::from_secs(14), "{transport}: took {took:?}");
        assert!(
            rest.was_contacted().await,
            "{transport}: REST was not tried"
        );
        let VtaIntegrationError::Vta(VtaError::NotReached { attempts }) = e else {
            panic!("{transport}: {e:?}");
        };
        assert_eq!(attempts.len(), 2, "each transport's error is kept");
        mediator.shutdown();
    }
}

/// The session of a mediator that went away is still closing in the
/// background. A start for the same DID through a working mediator does not
/// wait for it, and one through the same mediator ends in its time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_still_closing_does_not_starve_the_next_connect() {
    let s = setup(0x84, "didcomm", None, |m| (None, live(m))).await;
    let (front, mediator) = Front::spawn().await;
    mediator
        .register_local_did(&s.config.auth.credential.did)
        .await
        .unwrap();
    mediator.register_local_did(s.mock.vta_did()).await.unwrap();
    let mut through_gone = s.config.clone();
    through_gone.context.mediator_did = Some(mediator.did().to_string());
    through_gone.auth.timeout = Some(Duration::from_secs(8));

    let config = through_gone.clone();
    let start = tokio::spawn(async move { startup(&config, &NoCache).await.map(|_| ()) });
    while front.websockets.load(SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    front.gone.store(true, SeqCst);
    start.await.unwrap().unwrap_err();

    let started = Instant::now();
    assert_eq!(chosen(&s).await, SurfaceTransport::Didcomm);
    let took = started.elapsed();
    assert!(took < Duration::from_secs(5), "waited for it: {took:?}");

    let started = Instant::now();
    startup(&through_gone, &NoCache)
        .await
        .map(|_| ())
        .unwrap_err();
    let took = started.elapsed();
    assert!(took < Duration::from_secs(10), "took {took:?}");
    mediator.shutdown();
    s.mock.shutdown().await;
}

/// The VTA releases keys over TSP and DIDComm only. With its mediator down, its
/// refusal over REST is not a refused credential, and the error names both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_over_rest_after_silence_is_not_a_refused_credential() {
    let mut s = setup(0x88, "didcomm", None, |m| (None, live(m))).await;
    let client = connected(&s.config).await;
    mint_service_did(&client).await;
    client.shutdown().await;

    s.config.context.id = CONTEXT.into();
    s.config.context.mediator_did = Some(dead_mediator().await);
    s.config.context.transport_preference = TransportPreference::Auto;
    s.config.auth.url_override = Some(s.mock.base_url().to_string());

    let e = startup(&s.config, &NoCache).await.map(|_| ()).unwrap_err();
    let VtaIntegrationError::Vta(VtaError::NotReached { attempts }) = &e else {
        panic!("the cause is the error, not the missing cache: {e:?}");
    };
    let (last, refusal) = attempts.last().unwrap();
    assert_eq!(last.as_str(), "rest");
    assert!(refusal.is_auth(), "{refusal:?}");

    let (result, reason) = startup_with_reason(&s.config, &Cached).await.unwrap();
    assert_eq!(result.source, SecretSource::Cache);
    assert_eq!(reason, Some(FallbackReason::Unreachable));

    // Over REST alone it is the VTA's own answer.
    s.config.context.transport_preference = TransportPreference::PreferRest;
    let (_, reason) = startup_with_reason(&s.config, &Cached).await.unwrap();
    assert_eq!(reason, Some(FallbackReason::AuthDenied));
    s.mock.shutdown().await;
}
