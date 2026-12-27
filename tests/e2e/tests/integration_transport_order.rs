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

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
use affinidi_messaging_test_mediator::TestMediator;
use ed25519_dalek::SigningKey;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vta_sdk::client::{CreateDidWebvhRequest, SurfaceTransport};
use vta_sdk::credentials::CredentialBundle;
use vta_sdk::did_key::ed25519_multibase_pubkey;
use vta_sdk::did_secrets::DidSecretsBundle;
use vta_sdk::error::VtaError;
use vta_sdk::integration::{
    SecretCache, SecretSource, TransportPreference, VtaServiceConfig, authenticate, startup,
};
use vta_test_support::MockVta;

mod common;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

struct NoCache;

impl SecretCache for NoCache {
    async fn store(&self, _: &DidSecretsBundle) -> Result<(), BoxError> {
        Ok(())
    }
    async fn load(&self) -> Result<Option<DidSecretsBundle>, BoxError> {
        Ok(None)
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
    let mut config = VtaServiceConfig::new(credential, "no-such-context");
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
    let client = authenticate(&setup.config).await.expect("the VTA is up");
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

/// Everything a service asks of the VTA holding its keys works with TSP alone:
/// its DID rotates, its keys are released, and once they are, the refusal to
/// rotate a DID whose keys are held elsewhere arrives as the same
/// [`VtaError::Conflict`] as on the other transports.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotation_and_key_release_work_over_tsp() {
    let mut s = setup(0x38, "tsp", None, |m| (live(m), None)).await;

    let client = authenticate(&s.config).await.expect("connects");
    assert_eq!(client.trust_task_transport(), SurfaceTransport::Tsp);
    // The context the mock starts with.
    let context = "ctx1";
    let did = client
        .create_did_webvh(CreateDidWebvhRequest {
            context_id: context.into(),
            server_id: None,
            url: Some("https://example.com/integration".into()),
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
        .expect("mint the service's DID")
        .did;
    client
        .rotate_did_webvh_keys_by_did(&did, Default::default())
        .await
        .expect("rotates while only the VTA holds the keys");
    client.shutdown().await;

    s.config.context.id = context.into();
    let result = startup(&s.config, &NoCache).await.expect("the bundle");
    assert_eq!(result.source, SecretSource::Vta);
    assert_eq!(result.did, did);
    assert!(!result.bundle.secrets.is_empty());

    let client = authenticate(&s.config).await.expect("connects again");
    let refused = client
        .rotate_did_webvh_keys_by_did(&did, Default::default())
        .await
        .expect_err("the service holds the keys now");
    client.shutdown().await;
    assert!(matches!(refused, VtaError::Conflict(_)), "{refused:?}");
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
            .spawn()
            .await
            .unwrap();
        let front = Self {
            open: Arc::default(),
            websockets: Arc::default(),
            mute_after_upgrade: Arc::default(),
        };
        let listener = tokio::net::TcpListener::bind(address).await.unwrap();
        let behind = mediator.bound_addr();
        let (open, websockets, mute) = (
            front.open.clone(),
            front.websockets.clone(),
            front.mute_after_upgrade.clone(),
        );
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let (open, websockets, mute) = (open.clone(), websockets.clone(), mute.clone());
                tokio::spawn(async move {
                    if let Ok(mut server) = tokio::net::TcpStream::connect(behind).await
                        && relay(&mut client, &mut server, &websockets, &open, &mute).await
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

/// Copy both ways until either side closes. Whether it became a websocket.
async fn relay(
    client: &mut tokio::net::TcpStream,
    server: &mut tokio::net::TcpStream,
    websockets: &AtomicUsize,
    open: &AtomicUsize,
    mute: &AtomicBool,
) -> bool {
    let mut is_up = false;
    let (mut from_client, mut to_client) = client.split();
    let (mut from_server, mut to_server) = server.split();
    let (mut up, mut down) = (vec![0; 16_384], vec![0; 16_384]);
    loop {
        tokio::select! {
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
    let mut config = VtaServiceConfig::new(CredentialBundle::new(did, key, vta_did), "ctx1");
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
