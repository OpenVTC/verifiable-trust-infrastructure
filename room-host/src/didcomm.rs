//! Being reachable at a mediator, so a member with no route to a URL can still be served.
//!
//! # What this changes, and what it deliberately does not
//!
//! Nothing about authorization. A host takes the presenter from the request document's own
//! `eddsa-jcs-2022` proof and the authority from the chain the room issued, and neither
//! comes from the carrier. So a request arriving over DIDComm is exactly as authorized as
//! the same bytes arriving over a POST — the transport authenticating its sender confers
//! *nothing*, which is what lets [`crate::dispatch`] be one function rather than one per
//! wire.
//!
//! What it changes is who can reach the host at all. A `?at=<url>` address needs the host to
//! be at a URL a member's network can open — a public hostname, a certificate, an origin the
//! browser is allowed to talk to. A `?at=<did>` address needs none of that: the member and
//! the host both dial a mediator, and neither has to be able to reach the other. A host
//! behind NAT, on a laptop, or on an origin no browser would be permitted to call is
//! reachable the same way a phone is.
//!
//! # Off unless an operator asks
//!
//! Behind the `didcomm` feature and a `--mediator-did` flag, both off by default. This crate
//! makes every capability a decision rather than an inheritance — network DID resolution is
//! off, browser origins are off — and opening a standing outbound connection to a third
//! party is a larger decision than either. A host that is not told to be reachable at a
//! mediator opens no socket and needs no identity.
//!
//! # The identity is persistent, and that is load-bearing
//!
//! A host's DID is what a member's saved address names. If it changed on restart, every link
//! anybody had kept would point at a host that no longer exists — and the failure would be a
//! timeout, which reads as "the host is down" rather than "the host is now somebody else".
//! So it is minted once and read back thereafter.
//!
//! # Where it is kept, and why not here
//!
//! Through [`vti_secrets::create_seed_store`] — the same `[secrets]` config and the same
//! backends the VTA and the VTC take: keyring, AWS, GCP, Azure, Vault, Kubernetes, or a
//! plaintext file. This crate used to write its own JSON beside the records and harden the
//! file mode, which is defensible on a laptop and wrong the moment a host is deployed: a
//! private key on a container volume, with no path to the secret manager the rest of the
//! deployment already uses.
//!
//! Nothing here knows which backend it got. That is the point of the trait, and it is why
//! adding a backend is a feature flag rather than a change to this file.

use std::sync::Arc;

use affinidi_messaging_core::{MessageTransport, Protocol};
use affinidi_messaging_sdk::DidCommTransport;
use affinidi_secrets_resolver::SecretsResolver as _;
use affinidi_secrets_resolver::secrets::Secret;
use affinidi_tdk::common::TDKSharedState;
use affinidi_tdk::common::config::TDKConfig;
use affinidi_tdk::didcomm::Message;
use affinidi_tdk::dids::{DID, KeyType, PeerKeyRole};
use affinidi_tdk::messaging::ATM;
use affinidi_tdk::messaging::config::ATMConfig;
use affinidi_tdk::messaging::profiles::ATMProfile;
use futures_util::StreamExt as _;
use serde::{Deserialize, Serialize};

use crate::HostState;

/// The largest DID any `DIDCacheClient` will parse (`max_did_size_in_bytes`, default 1000).
///
/// Checked at mint because **neither end says so** when it is exceeded. The caller fails its
/// websocket connect as `isActive? command timed out`, which reads as a hang; the mediator
/// answers `403 authcrypt requires sender public key`, which reads as a key problem. Only
/// `affinidi_did_authentication` logs the real reason, and only on one side.
///
/// A `did:peer:2` carries its services *inside* the identifier, so each one costs roughly the
/// base64 of the mediator DID it names. Two of them against a `did:webvh` mediator is about
/// 460 bytes and fine; against a `did:peer` mediator it is about 1685, and every caller that
/// tries to resolve it fails. The same trap the transport harness hit — see CHANGELOG,
/// "Watch the DID size" — and it was closed there the same way.
const MAX_DID_BYTES: usize = 1000;

/// The DIDComm `type` a Trust-Task envelope rides under.
///
/// From the crate that defines the binding rather than written out here. Four hand-written
/// copies of this URI across the workspace is what let a push go out under the *task* type
/// instead of the envelope type — which a conformant peer drops silently, because "not an
/// envelope" and "not addressed to me" look identical from the outside.
use trust_tasks_didcomm::{DidcommHandler, ENVELOPE_TYPE};
use trust_tasks_rs::{RejectReason, TransportHandler, TrustTask};
use trust_tasks_tsp::TspHandler;

/// The host's own identity: the key it is reached by, and the `did:peer:2` naming it.
///
/// `Debug` is hand-written rather than derived, and deliberately: a derived one prints the
/// secrets, and the places a `Debug` reaches — a log line, a panic message, a test failure —
/// are exactly the places key material must not turn up. The identifier is public and is the
/// only part worth seeing.
pub struct HostIdentity {
    pub did: String,
    secrets: Vec<Secret>,
}

impl std::fmt::Debug for HostIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostIdentity")
            .field("did", &self.did)
            .field(
                "secrets",
                &format_args!("<{} redacted>", self.secrets.len()),
            )
            .finish()
    }
}

/// The stored form. **Key material** — see the module docs.
#[derive(Serialize, Deserialize)]
struct IdentityFile {
    did: String,
    /// The mediator this identity was minted to advertise.
    ///
    /// Recorded rather than re-derived from the DID. The first cut rebuilt the service
    /// block's base64 and looked for it in the identifier, which fails whenever the encoder
    /// orders or omits a field differently from the guess — and it did, so a host refused to
    /// start against the very mediator it had been minted for. A fact you can write down is
    /// not a fact to reconstruct.
    mediator: String,
    /// The secrets, as the resolver serialises them.
    secrets: Vec<Secret>,
}

impl HostIdentity {
    /// The identity a VTA holds for this host, rather than one minted here.
    ///
    /// The DID is a `did:webvh` the VTA minted into the host's context and the keys are the
    /// ones it published under it, so what a member resolves and what this host seals with
    /// are the same by construction rather than by agreement.
    ///
    /// No mediator is recorded because none is encoded: a `did:peer:2` carries its mediator
    /// in the identifier, which is why [`load_or_mint`](Self::load_or_mint) checks the two
    /// agree. A `did:webvh` carries a service block instead, and the mediator named there is
    /// the VTA's business — it published the document. Checking it here would be this host
    /// second-guessing the party that issued its identity.
    #[must_use]
    pub fn from_vta(did: String, secrets: Vec<Secret>) -> Self {
        Self { did, secrets }
    }

    /// Load this host's identity from `secrets`, minting one on first use.
    ///
    /// `did:peer:2`, so the identifier carries both its keys **and** the mediator it is
    /// reached at. That is what makes `?at=<did>` a complete address: a member resolves it
    /// by computation — no network, no registry — and learns where to dial and what to seal
    /// to. A `did:key` could not say the second thing, and a `did:webvh` would make every
    /// member fetch a log to talk to a host that is already telling them everything.
    pub async fn load_or_mint(
        store: &dyn vti_common::seed_store::SeedStore,
        mediator_did: &str,
    ) -> anyhow::Result<Self> {
        if let Some(stored) = store
            .get()
            .await
            .map_err(|e| anyhow::anyhow!("read the host identity: {e}"))?
        {
            let file: IdentityFile = serde_json::from_slice(&stored)?;
            // A `did:peer` encodes its keys *and its services* in the identifier, so an
            // identity minted against one mediator names that mediator forever. Pointed at a
            // different one, the stored DID would advertise somewhere this host no longer
            // listens — and a member who resolved it would dial the old mediator and wait.
            // Refuse rather than serve a lie about where we are.
            if file.mediator != mediator_did {
                anyhow::bail!(
                    "the stored host identity advertises {}, not {}. A did:peer names its \
                     services in its identifier, so changing mediator means a new identity \
                     and a new address — clear the stored secret to mint one, and expect \
                     saved links to stop resolving.",
                    file.mediator,
                    mediator_did
                );
            }
            return Ok(Self {
                did: file.did,
                secrets: file.secrets,
            });
        }

        let (did, secrets) = DID::generate_did_peer_with_services(
            vec![
                (PeerKeyRole::Verification, KeyType::Ed25519),
                (PeerKeyRole::Encryption, KeyType::X25519),
            ],
            Some(services(mediator_did)),
        )
        .map_err(|e| anyhow::anyhow!("mint the host identity: {e}"))?;

        // Refused here, where it can be explained, rather than at every caller that tries to
        // resolve it. A host that minted an over-long identity would come up, log that it was
        // reachable, and be unreachable — with the failure appearing at the other end as a
        // timeout.
        if did.len() > MAX_DID_BYTES {
            anyhow::bail!(
                "the identity this host would mint is {} bytes, past the {MAX_DID_BYTES}-byte \
                 limit every DID resolver enforces — so no member could resolve it, and the \
                 failure would surface at them as a websocket timeout rather than here. A \
                 `did:peer:2` carries its services inside the identifier, so each one costs \
                 about the length of `{mediator_did}` again. Use a mediator with a short DID: \
                 a `did:webvh` leaves this around 460 bytes, which is what production mints.",
                did.len()
            );
        }

        let file = serde_json::to_vec(&IdentityFile {
            did: did.clone(),
            mediator: mediator_did.to_string(),
            secrets: secrets.clone(),
        })?;
        store
            .set(&file)
            .await
            .map_err(|e| anyhow::anyhow!("store the host identity: {e}"))?;

        // A backend that does not survive a restart cannot hold this. The DID is a member's
        // saved address, so an identity that evaporates makes every kept link point at a host
        // that no longer exists — and it would present as a timeout, long after the choice
        // that caused it.
        if !store.set_persists_across_restart() {
            tracing::warn!(
                did = %did,
                "this host's identity is in a store that does not survive a restart — every \
                 saved address for it will stop resolving when this process ends"
            );
        }

        Ok(Self { did, secrets })
    }
}

/// Signs this host's answers as its DID: `eddsa-jcs-2022`, `proofPurpose: authentication`
/// for a response (the purpose follows the document's type —
/// `vta_sdk::trust_task_sign::sign_in_place_with`), with the Ed25519 key the identity
/// publishes under its own DID.
///
/// `Debug` is hand-written, as [`HostIdentity`]'s is: the key is a private key.
struct AnswerSigner {
    key: vta_sdk::trust_task_sign::HolderKey,
}

impl std::fmt::Debug for AnswerSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnswerSigner")
            .field("verification_method", &self.key.verification_method())
            .finish()
    }
}

impl AnswerSigner {
    /// The identity's Ed25519 key published under its own DID, or `None` if it holds none.
    fn from_identity(identity: &HostIdentity) -> Option<Self> {
        let own = format!("{}#", identity.did);
        identity
            .secrets
            .iter()
            .filter(|s| s.id.starts_with(&own))
            .filter(|s| {
                matches!(
                    s.get_key_type(),
                    affinidi_secrets_resolver::secrets::KeyType::Ed25519
                )
            })
            .find_map(|s| {
                let private = s.get_private_keymultibase().ok()?;
                vta_sdk::trust_task_sign::HolderKey::new(s.id.clone(), private).ok()
            })
            .map(|key| Self { key })
    }
}

#[async_trait::async_trait]
impl vti_trust_task_server::ResponseSigner for AnswerSigner {
    async fn sign_response_document(
        &self,
        doc: &mut serde_json::Value,
    ) -> Result<(), vti_common::error::AppError> {
        use vti_common::error::AppError;
        // A document that is not a Trust Task (an unrouted refusal of an unreadable body)
        // has no shape to sign; it goes unsigned, as it has no one to be attributed to.
        let mut typed: TrustTask<serde_json::Value> = serde_json::from_value(doc.clone())
            .map_err(|e| AppError::Internal(format!("not a Trust Task document: {e}")))?;
        // The answer is this host's whatever the request named.
        typed.issuer = Some(self.key.holder_did().to_string());
        vta_sdk::trust_task_sign::sign_in_place_with(&mut typed, &self.key)
            .await
            .map_err(|e| AppError::Internal(format!("sign the answer: {e}")))?;
        *doc = serde_json::to_value(typed)
            .map_err(|e| AppError::Internal(format!("serialise the signed answer: {e}")))?;
        Ok(())
    }
}

/// The services this host advertises: reach me here, over either of these.
///
/// Both, because a member must not have to guess. A mediator carries TSP and DIDComm on the
/// one socket it permits per DID, so a client that assumed TSP would usually be right — and
/// would break against a host that served only DIDComm, with nothing in the document having
/// changed to warn it. What a host serves is a thing it says.
fn services(mediator_did: &str) -> Vec<affinidi_tdk::dids::PeerService> {
    use affinidi_tdk::dids::{
        OneOrMany, PeerService, PeerServiceEndpoint, PeerServiceEndpointLong,
    };

    let at_mediator = |type_: &str, accept: Vec<String>| PeerService {
        type_: type_.into(),
        endpoint: PeerServiceEndpoint::Long(OneOrMany::One(PeerServiceEndpointLong {
            uri: mediator_did.to_string(),
            accept,
            routing_keys: vec![],
        })),
        id: None,
    };

    vec![
        // `accept` names DIDComm's media types and only DIDComm's; asserting them on the TSP
        // service would advertise something untrue.
        at_mediator("DIDCommMessaging", vec!["didcomm/v2".into()]),
        at_mediator("TSPTransport", vec![]),
    ]
}

/// Bind `state` to `identity`: its DID becomes the `recipient` every document must carry
/// (framework SPEC §7.2 item 5), and its key signs every answer (SPEC §7.3 item 7,
/// VTI-KEY-106) — over DIDComm, TSP and HTTP alike.
///
/// Called by the binary **before** the HTTP listener or the mediator task starts, so no
/// carrier ever answers while the host is unbound; [`serve`] calls it again, which is a
/// no-op for the same identity and refused for a different one.
pub fn bind_identity(
    state: &HostState,
    identity: &HostIdentity,
) -> Result<(), vti_common::error::AppError> {
    state.set_host_did(&identity.did)?;
    match AnswerSigner::from_identity(identity) {
        Some(signer) => state.set_answer_signer(Arc::new(signer)),
        None => tracing::warn!(
            host_did = %identity.did,
            "this host's identity holds no Ed25519 key of its own DID, so its answers go \
             unsigned — and a caller that acts only on signed answers will refuse them"
        ),
    }
    Ok(())
}

/// Connect to `mediator_did` as this host, and serve Trust Tasks until the process ends.
///
/// One socket, both protocols: a mediator permits one websocket per DID and sniffs the TSP
/// magic byte to route what arrives, so this listens through the delivery layer's transport
/// — whose inbound stream surfaces both, tagged — rather than the DIDComm-only pickup.
/// Opening a second socket for TSP is not an alternative; the mediator evicts one of the
/// pair as a duplicate channel.
pub async fn serve(
    state: Arc<HostState>,
    identity: HostIdentity,
    mediator_did: String,
) -> anyhow::Result<()> {
    // Normally already done by the binary before any listener started; idempotent for the
    // same identity, and refused for a different one.
    bind_identity(&state, &identity)?;

    let tdk = TDKSharedState::new(TDKConfig::builder().build()?).await?;
    for secret in &identity.secrets {
        tdk.secrets_resolver().insert(secret.clone()).await;
    }

    let atm = ATM::new(ATMConfig::builder().build()?, Arc::new(tdk)).await?;
    let atm = Arc::new(atm);

    let profile =
        ATMProfile::new(&atm, None, identity.did.clone(), Some(mediator_did.clone())).await?;
    // Registered with the ATM rather than held loose, so a shutdown can actually stop this
    // socket: the ATM stops websockets by walking its own profile map, and an unregistered
    // profile outlives every teardown and keeps reconnecting.
    let profile = atm.profile_add(&profile, false).await?;
    atm.profile_enable_websocket(&profile).await?;

    // The watches' outbound leg (`rooms/changed/0.1`): this socket, and nothing else.
    state.set_signals(Arc::new(MediatorSignals {
        atm: atm.clone(),
        profile: profile.clone(),
        host_did: identity.did.clone(),
        mediator_did: mediator_did.clone(),
    }));

    let transport = DidCommTransport::new((*atm).clone(), profile.clone()).await?;
    tracing::info!(
        host_did = %identity.did,
        mediator = %mediator_did,
        "reachable at a mediator — serving Trust Tasks over DIDComm and TSP"
    );

    let mut inbound = transport.inbound();
    let mut budget = SenderBudget::new(SENDER_FRAMES_PER_WINDOW, SENDER_BUDGET_WINDOW);
    while let Some(frame) = inbound.next().await {
        // Handling is its own scope so that every way out of it — answered,
        // refused, unreadable — reaches the ack below. It used to `continue`
        // past the ack on three of them, and an unacked frame is not dropped:
        // the mediator keeps its copy and re-pushes the whole undelivered inbox
        // on every live-delivery activation and every socket replacement. One
        // frame this host would never accept therefore came back on every
        // reconnect, forever, and the deletes that would have ended it are the
        // traffic that gets a node rate-limited.
        //
        // Nothing here is a reason to keep a frame: a refusal is this host's
        // final answer to it, and redelivery cannot change that.
        async {
            // A frame with no authenticated sender has nobody to answer. It is not a refusal —
            // the sender is not who a request is authorized by — but a reply needs a recipient,
            // and there is none.
            let Some(sender) = frame.message.sender.clone() else {
                tracing::debug!("inbound frame has no authenticated sender — nothing to answer");
                return;
            };
            if !frame.message.verified {
                tracing::debug!(from = %sender, "inbound frame failed verification — refused");
                return;
            }
            // One sender cannot monopolise the serial loop (VTI-B020): past its
            // per-window budget a frame is acked and dropped unanswered, before
            // the unwrap, the proof check and dispatch — the work a flood would
            // otherwise buy. Answering would cost a send per dropped frame.
            match budget.admit(&sender, std::time::Instant::now()) {
                Admit::Yes => {}
                Admit::FirstRefusal => {
                    tracing::warn!(
                        from = %sender,
                        budget = SENDER_FRAMES_PER_WINDOW,
                        window_secs = SENDER_BUDGET_WINDOW.as_secs(),
                        "sender over its inbound frame budget — dropping its frames for the rest of this window"
                    );
                    return;
                }
                Admit::No => return,
            }

            let Some(Request { envelope, thread }) =
                unwrap_request(frame.message.protocol, &frame.message.payload)
            else {
                tracing::debug!(from = %sender, "inbound frame is not a request this host serves");
                return;
            };
            let reply_thread = thread;

            // The binding's consistency check comes before anything else reads the
            // document: one whose `issuer` or `recipient` disagrees with what the carrier
            // authenticated is refused here, and never reaches `dispatch`.
            let reply =
                match identity_refusal(frame.message.protocol, &identity.did, &sender, &envelope) {
                    Some(mut refusal) => {
                        crate::sign_answer(&state, &mut refusal).await;
                        refusal
                    }
                    // The document is the answer, and it is self-describing. The status
                    // `dispatch` derived is HTTP's way of saying the same thing and is dropped
                    // here.
                    //
                    // The carrier's sender goes with it: the spine requires a messaging
                    // document to carry a proof, and that proof to be the sender's
                    // (VTI-OPS-021/093).
                    None => {
                        crate::dispatch_from(
                            &state,
                            &carrier(frame.message.protocol, &sender),
                            &envelope,
                        )
                        .await
                        .document
                    }
                };

            let sent = match frame.message.protocol {
                Protocol::TSP => send_tsp(&atm, &profile, &mediator_did, &sender, &reply).await,
                _ => {
                    send_didcomm(
                        &atm,
                        &profile,
                        &identity.did,
                        &mediator_did,
                        &sender,
                        reply,
                        &reply_thread,
                    )
                    .await
                }
            };
            if let Err(e) = sent {
                tracing::warn!(to = %sender, error = %e, "could not return an answer");
            }
        }
        .await;

        // Acked after the answer is away, never before: the ack is what makes the mediator
        // drop its copy, so acking first would lose a request whose answer never left.
        if let Err(e) = transport.ack(frame.ack.clone()).await {
            tracing::debug!(error = %e, "could not ack an inbound frame");
        }
    }

    Ok(())
}

/// Frames one sender may have handled per [`SENDER_BUDGET_WINDOW`]. Generous: ten a second
/// sustained covers a member streaming file chunks, and still stops one sender from holding
/// the serial loop for everybody else (VTI-B020).
const SENDER_FRAMES_PER_WINDOW: u32 = 600;
const SENDER_BUDGET_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Debug, PartialEq, Eq)]
enum Admit {
    Yes,
    /// The first frame past the budget in this window: worth one log line.
    FirstRefusal,
    No,
}

/// A fixed-window per-sender frame budget for the inbound loop.
///
/// The whole map is dropped when the window rolls, so it never holds more senders than
/// the loop handled in one window — the loop is serial, so that is bounded by its own
/// throughput, and needs no pruning pass.
struct SenderBudget {
    limit: u32,
    window: std::time::Duration,
    started: std::time::Instant,
    counts: std::collections::HashMap<String, u32>,
}

impl SenderBudget {
    fn new(limit: u32, window: std::time::Duration) -> Self {
        Self {
            limit,
            window,
            started: std::time::Instant::now(),
            counts: std::collections::HashMap::new(),
        }
    }

    fn admit(&mut self, sender: &str, now: std::time::Instant) -> Admit {
        if now.saturating_duration_since(self.started) >= self.window {
            self.started = now;
            self.counts.clear();
        }
        // Keyed by the DID, not the key: one sender's keys share one budget.
        let did = sender.split('#').next().unwrap_or(sender);
        let n = self.counts.entry(did.to_string()).or_insert(0);
        *n = n.saturating_add(1);
        match (*n).cmp(&self.limit) {
            std::cmp::Ordering::Less | std::cmp::Ordering::Equal => Admit::Yes,
            std::cmp::Ordering::Greater if *n == self.limit.saturating_add(1) => {
                Admit::FirstRefusal
            }
            std::cmp::Ordering::Greater => Admit::No,
        }
    }
}

/// How this host signals a watch's address (`rooms/changed/0.1`): over the one mediator
/// session it already holds, by the transport the address's DID document advertises — TSP
/// before DIDComm (`vta_sdk::protocol::matching::select_protocol`), never REST, which this
/// host does not send. One-way: the signal has no response, and a send the delivery layer
/// refused is not retried (`rooms/changed/0.1` Producer item 5).
struct MediatorSignals {
    atm: Arc<ATM>,
    profile: Arc<ATMProfile>,
    host_did: String,
    mediator_did: String,
}

impl MediatorSignals {
    /// The transport both sides speak, by service `type`, or `None`.
    async fn select(&self, address: &str) -> Option<vta_sdk::protocol::matching::ProtocolMatch> {
        use vta_sdk::protocol::matching::{ServiceCapabilities, select_protocol};
        let resolved = self
            .atm
            .get_tdk()
            .did_resolver()
            .resolve(address)
            .await
            .ok()?;
        let doc = serde_json::to_value(&resolved.doc).ok()?;
        let theirs = ServiceCapabilities::from_did_document(&doc);
        let ours = ServiceCapabilities {
            tsp: Some(self.host_did.clone()),
            didcomm: Some(self.host_did.clone()),
            rest: None,
        };
        select_protocol(&ours, &theirs, address).ok()
    }
}

#[async_trait::async_trait]
impl vti_rooms::watch::Signals for MediatorSignals {
    async fn reachable(&self, address: &str) -> bool {
        self.select(address).await.is_some()
    }

    async fn send_changed(&self, address: &str, payload: serde_json::Value) -> Result<(), String> {
        use vta_sdk::protocol::matching::Protocol as Wire;
        let matched = self
            .select(address)
            .await
            .ok_or_else(|| format!("{address} advertises no transport this host speaks"))?;
        let doc = vti_common::capability_client::build_document(
            &self.host_did,
            address,
            vti_rooms::watch::CHANGED_TYPE,
            payload,
        );
        let doc = serde_json::to_value(&doc).map_err(|e| e.to_string())?;
        match matched.protocol {
            Wire::Tsp => {
                let body = serde_json::to_vec(&doc).map_err(|e| e.to_string())?;
                vti_common::tsp_route::send_reestablishing(
                    &self.atm,
                    &self.profile,
                    &self.mediator_did,
                    address,
                    Some(matched.peer_endpoint.as_str()),
                    &vta_sdk::tsp_binding::wrap_envelope(&body),
                )
                .await
                .map_err(|e| format!("TSP send: {e}"))
            }
            Wire::Didcomm => {
                let thread = doc["id"].as_str().unwrap_or_default().to_string();
                send_didcomm(
                    &self.atm,
                    &self.profile,
                    &self.host_did,
                    &self.mediator_did,
                    address,
                    doc,
                    &thread,
                )
                .await
                .map_err(|e| e.to_string())
            }
            other => Err(format!("{other} is not a transport this host signals over")),
        }
    }
}

/// One inbound frame, reduced to what answering it needs.
#[derive(Debug, PartialEq, Eq)]
struct Request {
    /// The Trust-Task document, exactly as `dispatch` and the HTTP route take it.
    envelope: Vec<u8>,
    /// What to thread the reply on, so the caller can recognise it.
    thread: String,
}

/// Take the request out of a frame, whichever carrier brought it.
///
/// `None` for anything that is not a request: a problem report, a forward that arrived
/// un-unwrapped, a DIDComm message under some other type. Answering those would either spin
/// against the mediator's own policy or reply to a message nobody sent.
///
/// # The thread is the document's, never the frame's
///
/// A caller correlates on the id it put on the **document** — the only id it ever saw. A
/// frame's id is the transport's handle for one delivery and means nothing on the other side.
/// Threading on it produces a reply that is sent, accepted by the mediator, and matched by
/// nobody: the caller waits out its whole timeout while the answer sits unclaimed, and
/// neither end logs anything wrong. That was a real bug here, found only by running it.
///
/// DIDComm has an id of its own on the envelope and a caller correlates on that, so the two
/// carriers read it from different places — which is the reason this is one function and not
/// an `if` at the call site.
fn unwrap_request(protocol: Protocol, payload: &[u8]) -> Option<Request> {
    let json: serde_json::Value = serde_json::from_slice(payload).ok()?;

    match protocol {
        // TSP carries the document as its payload, with no wrapper at all — byte-identical to
        // the HTTP body. Nothing to unwrap, and the id can only come from the document.
        Protocol::TSP => Some(Request {
            envelope: payload.to_vec(),
            thread: json.get("id")?.as_str()?.to_string(),
        }),
        // DIDComm wraps it: one reserved envelope `type`, whose `body` is the document.
        _ => {
            let type_ = json.get("type")?.as_str()?;
            if type_ != ENVELOPE_TYPE {
                tracing::debug!(
                    got = type_,
                    expected = ENVELOPE_TYPE,
                    "ignoring a DIDComm message that is not a Trust-Task envelope"
                );
                return None;
            }
            Some(Request {
                envelope: serde_json::to_vec(json.get("body")?).ok()?,
                thread: json.get("id")?.as_str()?.to_string(),
            })
        }
    }
}

/// The spine's view of a frame's carrier: the transport, and the sender it authenticated —
/// DIDComm's as the bare DID (a `sender_kid` names a key), TSP's VID exactly.
fn carrier(protocol: Protocol, sender: &str) -> vti_trust_task_server::ArrivalCtx {
    match protocol {
        Protocol::TSP => vti_trust_task_server::ArrivalCtx {
            transport: vti_trust_task_server::Transport::Tsp,
            sender_did: Some(sender.to_string()),
            verified_signer: None,
        },
        _ => vti_trust_task_server::ArrivalCtx::didcomm(
            sender.split('#').next().unwrap_or(sender).to_string(),
        ),
    }
}

/// The binding's refusal of a document whose parties disagree with the carrier's, if any.
///
/// # A carrier that authenticates its sender is a cross-check, not a bystander
///
/// Authorization here comes from the document's proof, never the carrier — that is what
/// lets one `dispatch` serve HTTP, DIDComm and TSP. It does **not** follow that the carrier's
/// sender can be ignored. The DIDComm (0.2 §3) and TSP (0.1 §3) bindings both require an
/// in-band `issuer` to equal the authenticated sender, and an in-band `recipient` the party
/// the message was sealed to, and a disagreement is `identityMismatch` (framework SPEC §7.2
/// item 6). This host used to skip the comparison and answer whoever sent the frame, so a
/// document signed by one party could be delivered by another and the answer handed to the
/// deliverer. The VTC refuses that; so does this host now.
///
/// The comparison is the bindings' own ([`DidcommHandler`], [`TspHandler`]): DIDComm on
/// the bare DID (a `sender_kid` names a key, so its fragment goes), TSP on the VID exactly.
/// Absent in-band members take the carrier's values, which the bindings permit.
///
/// The refusal goes to the authenticated sender and does not echo the document's `id`
/// (SPEC §8.1): the in-band `issuer` is the contested party, and the sender did not
/// necessarily compose the document.
///
/// `None` also for a body that is not a Trust-Task document: `dispatch` answers that one,
/// as it does over HTTP.
fn identity_refusal(
    protocol: Protocol,
    host_did: &str,
    sender: &str,
    envelope: &[u8],
) -> Option<serde_json::Value> {
    let doc: TrustTask<serde_json::Value> = serde_json::from_slice(envelope).ok()?;
    match protocol {
        Protocol::TSP => refuse_mismatch(
            &TspHandler::new(host_did.to_string(), sender.to_string()),
            &doc,
        ),
        _ => {
            let sender = sender.split('#').next().unwrap_or(sender);
            refuse_mismatch(
                &DidcommHandler::new(host_did.to_string(), sender.to_string()),
                &doc,
            )
        }
    }
}

fn refuse_mismatch<H: TransportHandler>(
    handler: &H,
    doc: &TrustTask<serde_json::Value>,
) -> Option<serde_json::Value> {
    let mismatch = handler.resolve_parties(doc).err()?;
    tracing::warn!(
        binding = handler.binding_uri(),
        error = %mismatch,
        "inbound document's parties disagree with the carrier's — refused identityMismatch"
    );
    let refusal = handler.reject(
        doc,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        RejectReason::IdentityMismatch(mismatch),
    )?;
    serde_json::to_value(refusal).ok()
}

/// Return an answer over DIDComm: authcrypt to the caller, then forward through the mediator.
///
/// Two hops, because a mediator refuses direct delivery of inner messages. It unwraps the
/// outer envelope, sees the next hop, and queues the inner one for the caller's pickup —
/// having held the plaintext of neither.
async fn send_didcomm(
    atm: &Arc<ATM>,
    profile: &Arc<ATMProfile>,
    host_did: &str,
    mediator_did: &str,
    sender: &str,
    reply: serde_json::Value,
    thread: &str,
) -> anyhow::Result<()> {
    let reply_id = uuid::Uuid::new_v4().to_string();
    let message = Message::build(reply_id.clone(), ENVELOPE_TYPE.to_string(), reply)
        .from(host_did.to_string())
        .to(sender.to_string())
        .thid(thread.to_string())
        .finalize();

    let inner = vti_common::didcomm_pack::pack_authcrypt(atm, &message, sender, host_did)
        .await
        .map_err(|e| anyhow::anyhow!("pack the answer: {e}"))?;

    atm.forward_and_send_message(
        profile,
        false, // authcrypt the forward envelope
        &inner,
        Some(&reply_id),
        mediator_did,
        sender,
        None,
        None,
        false,
    )
    .await
    .map_err(|e| anyhow::anyhow!("send the answer: {e}"))?;
    Ok(())
}

/// Return an answer over TSP: sealed end-to-end to the caller, routed through the mediator.
///
/// # No wrapper, because the document already threads itself
///
/// TSP has no headers, so it is tempting to conclude correlation must be added around the
/// document. It must not: a routed Trust-Task response carries its own `threadId`, set to the
/// request's `id`, and that is what a caller matches on. Wrapping it says the same thing
/// twice — and disagrees with the other host of this protocol.
///
/// This did wrap it, as `{ thid, document }`, which made a `room-host` reply unreadable to a
/// client written against `vtc-service` and the reverse. Both now send the document and
/// nothing else, byte-identical to the HTTP body in either direction.
async fn send_tsp(
    atm: &Arc<ATM>,
    profile: &Arc<ATMProfile>,
    mediator_did: &str,
    sender: &str,
    reply: &serde_json::Value,
) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec(reply)?;
    atm.tsp()
        .send_routed(
            profile,
            &[mediator_did.to_string(), sender.to_string()],
            &bytes,
        )
        .await
        .map_err(|e| anyhow::anyhow!("send the TSP answer: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// VTI-B020: one sender past its budget is refused for the rest of the window, other
    /// senders are not, its keys share its budget, and the window rolling restores it.
    #[test]
    fn sender_budget_is_per_did_and_per_window() {
        let window = std::time::Duration::from_secs(60);
        let mut b = SenderBudget::new(2, window);
        let t0 = std::time::Instant::now();
        assert_eq!(b.admit("did:peer:a#key-1", t0), Admit::Yes);
        assert_eq!(b.admit("did:peer:a#key-2", t0), Admit::Yes);
        assert_eq!(b.admit("did:peer:a", t0), Admit::FirstRefusal);
        assert_eq!(b.admit("did:peer:a", t0), Admit::No);
        assert_eq!(b.admit("did:peer:b", t0), Admit::Yes);
        assert_eq!(b.admit("did:peer:a", t0 + window), Admit::Yes);
        assert_eq!(
            b.counts.len(),
            1,
            "the map is cleared when the window rolls"
        );
    }

    /// A Trust-Task document, as a caller would send one.
    fn document() -> serde_json::Value {
        json!({
            "id": "urn:uuid:11111111-1111-1111-1111-111111111111",
            "type": "https://trusttasks.org/spec/rooms/records/list/0.5",
            "issuedAt": "2026-09-09T00:00:00Z",
            "payload": { "roomId": "did:key:zRoom" },
        })
    }

    /// Every answer [`crate::dispatch`] gives is signed as the host's DID once it has an
    /// identity — a refusal as much as a result (SPEC §7.3 item 7, VTI-KEY-106). A member's
    /// VTA believes only an answer the host it addressed signed, so a host that answered
    /// unsigned had every success refused at the VTA as "bytes, not evidence".
    #[tokio::test]
    async fn every_answer_is_signed_as_the_host_once_it_has_an_identity() {
        let (did, secrets) = DID::generate_did_peer_with_services(
            vec![
                (PeerKeyRole::Verification, KeyType::Ed25519),
                (PeerKeyRole::Encryption, KeyType::X25519),
            ],
            Some(services("did:webvh:QmScid:webvh.example:mediator")),
        )
        .expect("mint a host identity");
        let identity = HostIdentity::from_vta(did.clone(), secrets);
        let dir = tempfile::tempdir().unwrap();
        let state = crate::open_state(dir.path()).expect("a host");
        state.set_room_creation(crate::creation::RoomCreation::any_creator());
        let body = serde_json::to_vec(&document()).unwrap();

        let unsigned = crate::dispatch(&state, &body).await.document;
        assert!(
            unsigned.get("proof").is_none(),
            "a host with no identity has nothing to sign with: {unsigned}"
        );

        state.set_answer_signer(Arc::new(
            AnswerSigner::from_identity(&identity).expect("the identity holds an Ed25519 key"),
        ));
        let answer = crate::dispatch(&state, &body).await.document;
        assert!(answer.get("proof").is_some(), "signed: {answer}");
        let resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
            affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
        )
        .await
        .unwrap();
        let signer = vti_common::auth::verify_trust_task_issuer(
            &answer,
            &vti_common::auth::TrustTaskVmResolver::from_optional(Some(resolver)),
        )
        .await
        .expect("the proof verifies against the host's own DID document");
        assert_eq!(signer, did, "signed by the host, as itself");
    }

    /// **The regression.** Over TSP the thread must be the document's own `id`.
    ///
    /// It was the frame's — the transport's handle for one delivery, which means nothing on
    /// the other side. The reply was sent, the mediator accepted it, and no waiter matched it;
    /// the caller waited out its whole timeout while the answer sat unclaimed, and neither end
    /// logged anything wrong. Only running it against a real mediator showed it, which is why
    /// it is pinned here where a unit test can hold it.
    #[test]
    fn a_tsp_request_threads_on_the_documents_own_id() {
        let payload = serde_json::to_vec(&document()).unwrap();
        let request = unwrap_request(Protocol::TSP, &payload).expect("a TSP payload is a request");

        assert_eq!(
            request.thread, "urn:uuid:11111111-1111-1111-1111-111111111111",
            "the caller correlates on the id it put on the document, and saw no other"
        );
        assert_eq!(
            request.envelope, payload,
            "and the document reaches dispatch byte-identical to the HTTP body — no wrapper"
        );
    }

    /// DIDComm carries an id on the envelope, and a caller correlates on **that**.
    #[test]
    fn a_didcomm_envelope_threads_on_the_message_id() {
        let payload = serde_json::to_vec(&json!({
            "id": "urn:uuid:22222222-2222-2222-2222-222222222222",
            "type": ENVELOPE_TYPE,
            "body": document(),
        }))
        .unwrap();

        let request = unwrap_request(Protocol::DIDComm, &payload).expect("an envelope");
        assert_eq!(
            request.thread,
            "urn:uuid:22222222-2222-2222-2222-222222222222"
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&request.envelope).unwrap(),
            document(),
            "the body is the document, unwrapped"
        );
    }

    /// Everything that is not a request is ignored rather than answered.
    ///
    /// Answering a problem report feeds the mediator's own policy back into the loop and
    /// spins; answering a forward that arrived un-unwrapped replies to a message nobody sent.
    #[test]
    fn a_didcomm_message_that_is_not_an_envelope_is_not_a_request() {
        for typ in [
            "https://didcomm.org/report-problem/2.0/problem-report",
            "https://didcomm.org/routing/2.0/forward",
            "https://didcomm.org/trust-ping/2.0/ping",
            // The near-miss: a caller sending the *task* type instead of the binding's
            // envelope type. This is the mistake the shared `ENVELOPE_TYPE` constant exists
            // to prevent, and a conformant peer drops it silently — so it must drop here too.
            "https://trusttasks.org/spec/rooms/records/list/0.5",
        ] {
            let payload =
                serde_json::to_vec(&json!({ "id": "urn:uuid:x", "type": typ, "body": {} }))
                    .unwrap();
            assert_eq!(
                unwrap_request(Protocol::DIDComm, &payload),
                None,
                "`{typ}` is not a Trust-Task envelope"
            );
        }
    }

    /// Neither carrier answers something that is not JSON, or that carries no id to thread on.
    #[test]
    fn a_request_with_nothing_to_correlate_it_by_is_refused() {
        for protocol in [Protocol::TSP, Protocol::DIDComm] {
            assert_eq!(unwrap_request(protocol, b"not json at all"), None);
        }
        // A TSP payload with no `id` cannot be answered: the reply would carry a thread the
        // caller never sent, which is the same failure as threading on the wrong one.
        let no_id = serde_json::to_vec(&json!({ "type": "x", "payload": {} })).unwrap();
        assert_eq!(unwrap_request(Protocol::TSP, &no_id), None);
    }

    /// The VTA identity is what the host serves as, and nothing about it is re-derived
    /// here — the DID comes from the VTA and the keys with it.
    ///
    /// Worth a test because the constructor's whole job is to *not* do what
    /// `load_or_mint` does: no minting, no mediator check, no identity file. A future
    /// refactor that "helpfully" made them share a path would silently start serving a
    /// different DID than the one the VTA published.
    #[test]
    fn a_vta_identity_is_served_verbatim() {
        let did = "did:webvh:QmScid:rooms.example:host".to_string();
        let identity = HostIdentity::from_vta(did.clone(), Vec::new());
        assert_eq!(identity.did, did, "the VTA's DID, unchanged");
    }

    /// The redacting Debug still holds for an identity that came from a VTA — it is the
    /// same struct, and this is the half that carries private keys.
    #[test]
    fn a_vta_identity_still_redacts_its_secrets() {
        let identity =
            HostIdentity::from_vta("did:webvh:QmScid:rooms.example:host".into(), Vec::new());
        let rendered = format!("{identity:?}");
        assert!(rendered.contains("redacted"), "got: {rendered}");
    }

    const HOST: &str = "did:webvh:QmScid:rooms.example:host";
    const MEMBER: &str = "did:webvh:QmScid:people.example:alice";
    const CARRIER: &str = "did:key:z6MkCarrier";

    /// A document from `issuer` to this host, as the body a carrier delivers.
    fn addressed(issuer: Option<&str>, recipient: Option<&str>) -> Vec<u8> {
        let mut doc = document();
        if let Some(issuer) = issuer {
            doc["issuer"] = json!(issuer);
        }
        if let Some(recipient) = recipient {
            doc["recipient"] = json!(recipient);
        }
        serde_json::to_vec(&doc).unwrap()
    }

    fn refusal_code(refusal: &serde_json::Value) -> &str {
        refusal["payload"]["code"].as_str().unwrap_or_default()
    }

    /// Binding DIDComm 0.2 §3 / TSP 0.1 §3: a document signed by one party and delivered
    /// by another is `identityMismatch`, on both carriers. Before, this host answered the
    /// deliverer with whatever the document's proof authorized.
    #[test]
    fn a_document_carried_by_someone_other_than_its_issuer_is_refused() {
        for protocol in [Protocol::DIDComm, Protocol::TSP] {
            let refusal = identity_refusal(
                protocol,
                HOST,
                CARRIER,
                &addressed(Some(MEMBER), Some(HOST)),
            )
            .unwrap_or_else(|| panic!("{protocol:?}: a mismatched issuer must be refused"));
            assert_eq!(
                refusal_code(&refusal),
                "identityMismatch",
                "{protocol:?}: {refusal}"
            );
        }
    }

    /// SPEC §8.1: the refusal goes to the authenticated sender — never the contested
    /// issuer — and does not echo an id the sender did not necessarily write.
    #[test]
    fn the_refusal_is_addressed_to_the_carrier_and_echoes_no_id() {
        let refusal = identity_refusal(
            Protocol::DIDComm,
            HOST,
            CARRIER,
            &addressed(Some(MEMBER), Some(HOST)),
        )
        .expect("refused");
        assert_eq!(refusal["recipient"], CARRIER, "{refusal}");
        assert!(
            refusal["payload"]["inResponseTo"].get("id").is_none(),
            "an identityMismatch names no document id: {refusal}"
        );
    }

    /// A document whose issuer is its sender goes on to `dispatch` — the check refuses
    /// mismatches, not the carrier. DIDComm compares the bare DID, so a sender named by
    /// its key (`did#key`) still matches; TSP compares the VID exactly.
    #[test]
    fn a_document_from_its_own_sender_passes() {
        let body = addressed(Some(MEMBER), Some(HOST));
        assert!(identity_refusal(Protocol::TSP, HOST, MEMBER, &body).is_none());
        assert!(identity_refusal(Protocol::DIDComm, HOST, MEMBER, &body).is_none());
        let kid = format!("{MEMBER}#key-1");
        assert!(
            identity_refusal(Protocol::DIDComm, HOST, &kid, &body).is_none(),
            "a sender_kid's fragment is not part of the DID"
        );
    }

    /// The bindings let a document leave its parties to the carrier. Absent members are
    /// not a mismatch; `dispatch` still applies the task's own proof requirement.
    #[test]
    fn absent_parties_take_the_carriers() {
        let body = addressed(None, None);
        for protocol in [Protocol::DIDComm, Protocol::TSP] {
            assert!(
                identity_refusal(protocol, HOST, CARRIER, &body).is_none(),
                "{protocol:?}"
            );
        }
    }

    /// The other half of the same rule: a document sealed to this host but addressed
    /// in-band to another party is refused here, too.
    #[test]
    fn a_document_addressed_to_another_host_is_refused() {
        let body = addressed(Some(MEMBER), Some("did:webvh:QmScid:other.example:host"));
        let refusal =
            identity_refusal(Protocol::TSP, HOST, MEMBER, &body).expect("recipient mismatch");
        assert_eq!(refusal_code(&refusal), "identityMismatch", "{refusal}");
    }

    /// A body that is not a Trust-Task document is `dispatch`'s to answer, as over HTTP.
    #[test]
    fn a_body_that_is_not_a_document_is_left_to_dispatch() {
        assert!(identity_refusal(Protocol::TSP, HOST, MEMBER, b"not json").is_none());
    }
}
