use std::sync::Arc;
use std::time::Duration;

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_messaging_core::{Inbound, InboundKind, MessageTransport, Protocol};
use affinidi_messaging_delivery::{Delivery, MessagingService, OutboxStore};
use affinidi_messaging_didcomm::Message;
use affinidi_tdk::common::TDKSharedState;
use affinidi_tdk::common::config::TDKConfig;
use affinidi_tdk::messaging::config::ATMConfig;
use affinidi_tdk::messaging::profiles::ATMProfile;
use affinidi_tdk::messaging::protocols::message_pickup::UnprocessableMessage;
use affinidi_tdk::messaging::{ATM, DidCommTransport};
use affinidi_tdk::secrets_resolver::secrets::Secret;
use affinidi_tdk::secrets_resolver::{SecretsResolver, ThreadedSecretsResolver};
use futures_util::StreamExt;
use tokio::sync::{broadcast, watch};
use tracing::{debug, error, info, warn};

use serde_json::json;
use vti_common::inbound_places::InboundPlaces;
use vti_common::outbox_store::VtiOutboxStore;
use vti_common::placed_inbox::{Known, PlacedInbox};
use vti_common::sender_order::{FrameOrder, SenderOrder};

use vta_sdk::did_scid::identity;
use vta_sdk::protocols::{PROBLEM_REPORT_TYPE, problem_report_codes as codes};

use crate::config::AppConfig;
use crate::join::JoinTransport;
use crate::members::Disposition;
use crate::server::AppState;
use crate::store::KeyspaceHandle;
use crate::trust_tasks::{JoinAuthCtx, TrustTaskOutcome, dispatch_trust_task_core};

/// DIDComm message types handled locally by the dispatcher rather than routed
/// to a protocol handler. These used to come from the
/// `affinidi-messaging-didcomm-service` framework; with that framework removed
/// (the delivery-layer cut-over, D2 P1a) we re-declare the two we act on.
const TRUST_PING_TYPE: &str = "https://didcomm.org/trust-ping/2.0/ping";
const TRUST_PONG_TYPE: &str = "https://didcomm.org/trust-ping/2.0/ping-response";
/// The message-pickup status. Dispatched as a no-op (was the framework's
/// `ignore_handler`) and never logged; the mediator's resync signal is handed
/// to the inbox watch on the way (see `dispatch`).
const MESSAGE_PICKUP_STATUS_TYPE: &str = vti_common::inbox::PICKUP_STATUS_TYPE;

// ─── inbox collection (VTI-50) ───────────────────────────────────────────
//
// The VTC receives only by live delivery on its one mediator socket. The
// mediator both pushes and stores every message, and redelivers the stored
// inbox when a socket turns live delivery on — which the SDK does on every
// (re)connect. Nothing redelivers it in between: a live push that does not
// reach the VTC (a frame dropped under the mediator's send budget, one lost to
// a socket flap) sits in the inbox until the next reconnect.
//
// So the VTC asks, through `vti_common::inbox::run_inbox_watch` (shared with
// the VTA): every 30 s a status request on the same socket, and a redelivery
// when something has waited longer than a live push takes. The watch is
// bounded — a backlog that redelivery does not clear (a frame this VTC cannot
// unpack) is asked for less and less often instead of every 30 s forever —
// and when the mediator stops answering while the socket says it is
// connected, which is the VTC receiving nothing, it reconnects the socket
// (bounded by a `ReconnectGovernor`). Frames the VTC cannot unpack are deleted
// by the messaging SDK (`with_delete_unprocessable`), which keeps one sent to
// a key the VTC has not loaded for an hour; the VTC only counts them.

/// Capacity of the SDK's unprocessable-frame channel. Reports only — the SDK
/// decides each frame's fate whether or not anyone reads this, and a lagging
/// reader still counts what it missed.
const UNPROCESSABLE_CHANNEL_CAPACITY: usize = 64;

/// The VTC's live messaging handle, published into
/// [`AppState::didcomm`](crate::server::AppState) once the listener starts.
///
/// Holds the delivery-layer [`MessagingService`] (the one inbound/outbound
/// chokepoint over the VTC's single mediator websocket), the [`ATM`] used to
/// authcrypt-pack outbound replies, and the VTC's own DID (the pack sender).
/// Every outbound `AppState::send_to_member` reads this so it reuses the one
/// connection — the mediator permits only one websocket per DID.
pub struct VtcMessaging {
    pub service: Arc<MessagingService>,
    pub atm: Arc<ATM>,
    pub vtc_did: String,
    /// The ATM profile the mediator socket is bound to.
    ///
    /// Kept because a TSP reply is sealed and routed through the profile
    /// (`atm.tsp().send_routed(&profile, …)`), where a DIDComm reply goes through
    /// the delivery layer's `send`. Same socket either way — the mediator permits
    /// one per DID.
    pub profile: Arc<ATMProfile>,
    /// The mediator this socket is bound to.
    ///
    /// A TSP send is `send_routed(&profile, &[mediator, recipient], …)`, so an
    /// outbound TSP caller that is not answering an inbound frame (which
    /// carries the mediator with it) needs the first hop from somewhere. Kept
    /// here rather than re-read from config so the routed hop is always the
    /// mediator the socket is actually on.
    pub mediator_did: String,
    /// Whether the VTC is collecting its mediator inbox, for health surfaces.
    pub inbox: vti_common::inbox::InboxWatch,
    /// Recipients the mediator refused `limits.queue.peer` for: reported once
    /// each rather than once per reply, and spared optional sends.
    pub uncollected: Arc<vti_common::inbox::UncollectedPeers>,
}

impl VtcMessaging {
    /// Decrypt no more with the key `id`.
    pub(crate) async fn forget_key(&self, id: &str) {
        self.atm
            .get_tdk()
            .secrets_resolver()
            .remove_secret(id)
            .await;
    }
}

/// The VTC's signing + key-agreement verification-method ids, read from its
/// **own DID document** rather than assumed.
///
/// The VTC mints itself a `did:webvh` whose keys land at `#key-0` (signing)
/// and `#key-1` (key agreement) — `status.rs` assigns exactly those ids. But
/// that numbering is a property of *that minting path*, not of DIDs in
/// general: a `did:peer`, for instance, numbers from `#key-1` (Ed25519) and
/// `#key-2` (X25519). Hardcoding `#key-0`/`#key-1` meant a VTC on any other
/// method failed the secret lookup in [`run_didcomm_service`] and silently
/// ran with **messaging disabled** — an easy trap, since the only symptom is
/// a single warn line and outbound `send_to_member` failing forever after.
///
/// Resolution order: by role (`vta_sdk::node_keys`) — a key-role document's
/// `operational` and `messaging` keys and nothing else, a level-1 document's
/// first `authentication` and first `keyAgreement` entries. The historical
/// `#key-0`/`#key-1` convention is the fallback only where nothing says the
/// VTC is a key-role identity: no local key-role ids, and no resolver, a DID
/// that cannot be resolved, or a resolved level-1 document that lists no key
/// at all. A resolved key-role document never falls back (its missing role is
/// an error), and a key-role VTC's own bundle gives its ids locally (below).
/// The production level-1 `did:webvh` path is unchanged either way — its
/// document lists those exact ids, so resolution returns them anyway.
///
/// A `did:webs` VTC — level 1 or a key-role identity — passes `key_roles`, the
/// ids its own key bundle gives its keys — the ids the VTA minted them under and published
/// — and they are used without resolving: local state, not an answer the host
/// serving the document could shape, and no fallback to `#key-0` / `#key-1`,
/// which such a document does not have.
///
/// The receive key is read apart from the sending key: a key-role VTC without
/// a `messaging` key still signs, and [`VtcKeyIds::key_agreement`] names the
/// missing role to every receive path, which never takes `#key-1` or another
/// key in its place.
///
/// # Errors
/// The VTC's resolved document separates its keys by role but gives no usable
/// `operational` key, or its `keyRoles` / `keyAssurance` cannot be read
/// ([`vta_sdk::node_keys::NodeKeyError`]). Nothing positional —
/// `#key-0` included — is used in its place (VTI-KEY-081, VTI-VTA-009,
/// VTI-KEY-234).
pub(crate) async fn vtc_key_ids(
    did_resolver: Option<&DIDCacheClient>,
    vtc_did: &str,
    key_roles: Option<&vta_sdk::node_keys::NodeKeyIds>,
) -> Result<VtcKeyIds, vta_sdk::node_keys::NodeKeyError> {
    use vta_sdk::node_keys::{NodeKeyError, NodeKeyIds};
    if let Some(ids) = key_roles {
        // Local key-role ids (the bundle's): a key-role identity's receive key
        // is its `messaging` key, never absent in silence.
        let key_agreement = match &ids.key_agreement {
            Some(ka) => Ok(Some(ka.clone())),
            None if ids.attestation.is_empty() => Ok(None),
            None => Err(NodeKeyError::NoMessagingKey(vtc_did.to_string())),
        };
        return Ok(VtcKeyIds {
            authentication: ids.authentication.clone(),
            key_agreement,
        });
    }
    let conventional = || {
        let ids = NodeKeyIds::conventional(vtc_did);
        VtcKeyIds {
            authentication: ids.authentication,
            key_agreement: Ok(ids.key_agreement),
        }
    };

    let Some(resolver) = did_resolver else {
        return Ok(conventional());
    };
    let resolved = match resolver.resolve(vtc_did).await {
        Ok(r) => r,
        Err(e) => {
            warn!(
                %vtc_did,
                error = %e,
                "could not resolve the VTC DID for its key ids — falling back to #key-0/#key-1",
            );
            return Ok(conventional());
        }
    };
    // By relationship and role (`vta_sdk::node_keys`): DIDComm signs with the
    // authentication key and decrypts with the key agreement key.
    let Ok(doc) = serde_json::to_value(&resolved.doc) else {
        return Ok(conventional());
    };
    match NodeKeyIds::operational_from_document(vtc_did, &doc) {
        Ok(authentication) => Ok(VtcKeyIds {
            authentication,
            key_agreement: NodeKeyIds::messaging_from_document(vtc_did, &doc),
        }),
        // A document with no usable verification method at all — keep the old
        // behaviour so the failure surfaces as the existing "signing secret
        // not found" warn rather than some new path.
        Err(NodeKeyError::NoSigningKey(_)) => Ok(conventional()),
        // A key-role identity without its operational key: never a position
        // instead.
        Err(e) => Err(e),
    }
}

/// The VTC's own key ids, as [`vtc_key_ids`] reads them.
#[derive(Debug)]
pub(crate) struct VtcKeyIds {
    /// The key DIDComm and the mediator session authenticate with.
    pub authentication: String,
    /// The key the VTC receives with: `Ok(None)` only for a level-1 document
    /// that lists none (the `#key-1` convention then applies), and
    /// [`vta_sdk::node_keys::NodeKeyError::NoMessagingKey`] for a key-role
    /// identity that binds no `messaging` key, which only a receive path
    /// refuses on.
    pub key_agreement: Result<Option<String>, vta_sdk::node_keys::NodeKeyError>,
}

/// Build the delivery-layer [`MessagingService`] over a `DidCommTransport`
/// bound to the VTC's single mediator websocket.
///
/// Mirrors `vta-sdk::didcomm_session::connect_with_secrets`: a fresh TDK with
/// the VTC's secrets, an ATM, a profile against the mediator, then a
/// **bounded** `profile_enable_websocket` (the connect can hang) before the
/// transport is bound (`DidCommTransport::new` requires the websocket first).
/// The `outbox` keyspace backs `Guaranteed` sends durably (unused by P1a's
/// `BestEffort`-only sends, but `MessagingService::new` requires a store).
async fn build_messaging(
    secrets: Vec<Secret>,
    vtc_did: &str,
    mediator_did: &str,
    outbox_ks: KeyspaceHandle,
    tsp_relationships_ks: KeyspaceHandle,
    did_resolver: Option<DIDCacheClient>,
    did_cache: &vti_common::config::DidCacheConfig,
    receipt_policy: Arc<dyn affinidi_messaging_delivery::ReceiptPolicy>,
    placed: Arc<PlacedInbox>,
) -> Result<
    (
        Arc<MessagingService>,
        Arc<ATM>,
        Arc<ATMProfile>,
        Option<broadcast::Receiver<UnprocessableMessage>>,
    ),
    String,
> {
    // One DID-document cache for the whole node. This TDK used to build its
    // own on the SDK defaults, so every DIDComm and TSP message on the mediator
    // socket was checked against a second cache — one the REST and Trust Task
    // paths could not see, refresh or evict, and whose TTL no setting reached.
    // A rotation the app cache had already followed could still be refused
    // here, and a revoked key accepted here after the app cache had dropped it.
    let tdk_config = match did_resolver {
        Some(resolver) => TDKConfig::builder().with_did_resolver(resolver),
        None => TDKConfig::builder().with_did_resolver_config(
            vta_sdk::resolver::build_verifier_did_cache_config(
                None,
                did_cache.ttl_secs,
                did_cache.capacity,
            ),
        ),
    }
    .build()
    .map_err(|e| format!("build TDK config: {e}"))?;
    let tdk = TDKSharedState::new(tdk_config)
        .await
        .map_err(|e| format!("create TDK shared state: {e}"))?;
    for secret in secrets {
        tdk.secrets_resolver().insert(secret).await;
    }

    // Persist TSP relationship state in the `tsp_relationships` keyspace so it
    // survives a restart. Without it a restarted VTC forgets every peer and — by
    // Rev 3 §7.2.2 — silently drops their traffic (and its own replies) until
    // each re-handshakes. Only the `tsp` build has a relationship store to
    // configure; the shared adapter lives in `vti_common::relationship_store`.
    // Frames the SDK cannot unpack are deleted by the SDK itself — the one
    // owner of that decision (see `vti_common::inbox`): at once when the bytes
    // are bad, and after an hour of repeats when the failure looked transient or
    // the frame was sent to a key the VTC has not loaded. Stated here rather
    // than left to the default because the VTC relies on it. The channel only
    // feeds the count `/diagnostics` reports.
    let atm_config_builder = ATMConfig::builder()
        .with_delete_unprocessable(true)
        .with_unprocessable_message_channel(UNPROCESSABLE_CHANNEL_CAPACITY);
    #[cfg(feature = "tsp")]
    let atm_config_builder = atm_config_builder.with_relationship_store(
        vti_common::relationship_store::build_relationship_store(tsp_relationships_ks.clone()),
    );
    #[cfg(not(feature = "tsp"))]
    let _ = &tsp_relationships_ks; // consumed only by the `tsp` build above

    let atm = ATM::new(
        atm_config_builder
            .build()
            .map_err(|e| format!("build ATM config: {e}"))?,
        Arc::new(tdk),
    )
    .await
    .map_err(|e| format!("create ATM: {e}"))?;
    // Subscribed before the websocket can deliver anything: the SDK reports a
    // frame it could not unpack on a broadcast channel, which reaches only the
    // receivers that exist when it is sent. Subscribed after the connect, every
    // frame reported in between went uncounted (`unprocessable_seen`).
    let unprocessable = atm.get_unprocessable_message_channel();

    let profile = ATMProfile::new(
        &atm,
        None,
        vtc_did.to_string(),
        Some(mediator_did.to_string()),
    )
    .await
    .map_err(|e| format!("create ATM profile: {e}"))?;

    // Register with the ATM (`live_stream: false` — the websocket is enabled
    // explicitly, bounded, just below). Mirrors `vta-service`'s
    // `build_messaging`: the listener lives for the whole process, so this is
    // not about reclaiming anything today, but `ATM::graceful_shutdown` stops
    // websockets by iterating the profile map — an unregistered profile's
    // transport survives every shutdown path there is (vta-sdk #830).
    let profile = atm
        .profile_add(&profile, false)
        .await
        .map_err(|e| format!("register ATM profile: {e}"))?;

    // ── Past this point the ATM owns a registered profile and a live (or
    // half-open) mediator websocket, so every error path MUST tear it down. ──
    //
    // `ATM` has no `Drop` impl: dropping it abandons the websocket task, which
    // keeps auto-reconnecting on its own timer while holding the mediator's
    // one-socket-per-DID slot, so the next attempt is evicted as
    // `duplicate-channel` and the two reconnect loops duel. `run_didcomm_service`
    // retries a failed connect, so without the teardown every retry would leak
    // one more socket. Same invariant as `vta-service`'s `build_messaging`.
    let atm = Arc::new(atm);
    let transport = match connect_transport(&atm, &profile).await {
        Ok(transport) => transport,
        Err(e) => {
            atm.graceful_shutdown().await;
            return Err(e);
        }
    };
    let outbox: Arc<dyn OutboxStore> = Arc::new(VtiOutboxStore::new(outbox_ks));
    // Receipts go, as the VTC's own DID, only to a sender with standing that
    // asks for one, charged to its bound (VTI-TRN-061,
    // `notifications::inbox::VtcReceiptPolicy`); consumed ones settle the
    // VTC's sends, only from the party each was addressed to (VTI-TRN-062).
    // Clone transport + outbox before the constructor consumes them: the
    // background loops need their own handles.
    let service = Arc::new(
        MessagingService::with_receipts(
            transport.clone(),
            outbox.clone(),
            Arc::new(affinidi_tdk::messaging::delivery::AtmReceiptPacker::new(
                (*atm).clone(),
                profile.clone(),
            )),
        )
        .with_receipt_policy(receipt_policy)
        .with_inbox(placed),
    );
    // Durable outbox: drain sends due entries + retries; outbox-drain confirms
    // Delivered on recipient pickup; confirmation sweep settles expired entries.
    tokio::spawn(affinidi_messaging_delivery::drain_loop(
        outbox.clone(),
        transport.clone(),
        std::time::Duration::from_secs(2),
    ));
    tokio::spawn(affinidi_messaging_delivery::outbox_drain_loop(
        transport.clone(),
        outbox.clone(),
        std::time::Duration::from_secs(10),
    ));
    // With the service's receipt reach: a relayed entry to a recipient not
    // known to send receipts settles unconfirmable, not lost (VTI-TRN-064).
    tokio::spawn(vti_common::outbox_store::confirmation_loop(
        outbox.clone(),
        std::time::Duration::from_secs(30),
        service.receipt_reach(),
    ));
    // Settled entries are removed a week after their delivery window closed
    // (`VtiOutboxStore::terminal_before`), so the outbox holds what is in
    // flight and a recent history, not every send ever made (#2550). Hourly:
    // nothing waits on it. The first pass clears a backlog from before reaping
    // existed.
    tokio::spawn(affinidi_messaging_delivery::reap::reap_loop(
        outbox.clone(),
        std::time::Duration::from_secs(60 * 60),
        affinidi_messaging_delivery::reap::TERMINAL_RETENTION,
    ));
    Ok((service, atm, profile, unprocessable))
}

/// Enable the mediator websocket (bounded) and bind the [`DidCommTransport`]
/// over it — the two fallible steps that leave a live socket behind, split out
/// so [`build_messaging`] tears down from one place.
async fn connect_transport(
    atm: &Arc<ATM>,
    profile: &Arc<ATMProfile>,
) -> Result<Arc<dyn MessageTransport>, String> {
    // Bounded — a `did:webvh` mediator websocket connect can hang. When the
    // timeout fires the SDK's own `cleanup_failed_websocket` never runs (its
    // future is dropped); the caller's `graceful_shutdown` compensates.
    match tokio::time::timeout(
        Duration::from_secs(30),
        atm.profile_enable_websocket(profile),
    )
    .await
    {
        Ok(res) => res.map_err(|e| format!("enable websocket: {e}"))?,
        Err(_) => {
            return Err(
                "timeout enabling websocket to mediator after 30s — mediator may be unreachable"
                    .to_string(),
            );
        }
    }
    Ok(Arc::new(
        DidCommTransport::new((**atm).clone(), profile.clone())
            .await
            .map_err(|e| format!("bind DidComm transport: {e}"))?,
    ))
}

/// First wait between failed connects to the mediator.
const CONNECT_RETRY_BASE: Duration = Duration::from_secs(2);
/// Longest wait between failed connects. A mediator that is down stays down
/// for minutes; retrying faster buys nothing and loads it as it comes back.
const CONNECT_RETRY_CAP: Duration = Duration::from_secs(60);

/// The ceiling on the wait before retry `attempt` (0-based):
/// `min(cap, base · 2^attempt)`, saturating.
fn connect_backoff_ceiling(attempt: u32) -> Duration {
    let factor = 1u32.checked_shl(attempt).unwrap_or(u32::MAX);
    CONNECT_RETRY_BASE
        .saturating_mul(factor)
        .min(CONNECT_RETRY_CAP)
}

/// Full jitter over [`connect_backoff_ceiling`], so VTCs that lost the same
/// mediator do not come back in lock-step.
fn connect_backoff(attempt: u32) -> Duration {
    use rand::RngExt as _;
    let max_ms = connect_backoff_ceiling(attempt).as_millis() as u64;
    Duration::from_millis(rand::rng().random_range(0..=max_ms))
}

/// The ids of the messaging keys a refresh replaced that are still usable.
async fn retiring_ids(state: &AppState) -> Vec<String> {
    crate::setup::retiring::ids(&state.community_ks)
        .await
        .unwrap_or_else(|e| {
            error!(error = %e, "the replaced messaging key cannot be read");
            Vec::new()
        })
}

/// Start the VTC messaging listener and block until shutdown.
///
/// Owns the VTC's single mediator websocket via the delivery-layer
/// [`MessagingService`] and drives inbound dispatch off
/// [`MessagingService::subscribe`]. Replies are packed authcrypt (the VTC's
/// keys) and sent `BestEffort` back to the request's sender.
///
/// `state` carries the keyspaces + audit writer the handlers write into (the
/// same shared `AppState` the REST surface holds) and the `didcomm` slot every
/// outbound `AppState::send_to_member` reads once this publishes it.
pub async fn run_didcomm_service(
    config: &AppConfig,
    secrets_resolver: &Arc<ThreadedSecretsResolver>,
    vtc_did: &str,
    state: AppState,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let (mediator_did, setup_acl) = match &config.messaging {
        Some(m) => (m.mediator_did.clone(), m.setup_acl),
        None => {
            warn!("messaging not configured — inbound message handling disabled");
            let _ = shutdown_rx.changed().await;
            return;
        }
    };

    // Does the document we publish match what this binary serves? Checked
    // against the DID as *resolved*, not against the local mirror: a service
    // entry can be published long after the VTC last wrote its own copy (the
    // reference deployment's `#tsp` arrived at log version 3), so the resolved
    // document is the only view that reflects what clients actually read.
    //
    // Reported here rather than left to the per-frame arm below because by the
    // time a frame arrives it is already too late to say anything useful — a
    // TSP frame in a non-`tsp` build never reaches this loop at all. It dies in
    // the messaging SDK's websocket transport, which classifies TSP only under
    // its own `tsp` feature and otherwise hands the CESR bytes to the DIDComm
    // unpacker, where they surface as `Cannot parse message as JSON` (CESR
    // starts with `-`, which serde_json reads as a number). That is the whole
    // reason this check exists at startup: it is the last layer that still
    // knows what the failure means.
    match crate::transport_capability::resolved_capabilities(state.did_resolver.as_ref(), vtc_did)
        .await
    {
        Some(caps) => {
            use crate::transport_capability::{MessagingVerdict, Severity};

            // Every observation, at its own severity, from the one function
            // `vtc status` also renders — so an operator who runs `vtc status`
            // to explain a boot message is told the same story, not a second
            // one.
            //
            // `code` rides along as a structured field so a log pipeline can
            // alert on the finding rather than on a substring of prose that
            // exists to be reworded.
            for finding in crate::transport_capability::findings_for_build(&caps) {
                let code = format!("{:?}", finding.code);
                match finding.severity {
                    Severity::Error => error!(finding = %code, "{}", finding.message),
                    Severity::Warn => warn!(finding = %code, "{}", finding.message),
                    Severity::Info => info!(finding = %code, "{}", finding.message),
                }
            }

            match crate::transport_capability::classify_for_messaging(&caps) {
                MessagingVerdict::Ok => {}
                MessagingVerdict::Degraded(_) => {
                    warn!(
                        "starting messaging anyway — at least one advertised transport is \
                         servable, but clients preferring the transports above will be silently \
                         dropped"
                    );
                }
                MessagingVerdict::Unreachable(_) => {
                    // Not starting is the honest outcome: every transport this VTC
                    // advertises is one it cannot answer on, so connecting to the
                    // mediator would buy nothing but a socket that drops frames.
                    error!(
                        "no advertised messaging transport is servable by this build — messaging \
                         disabled. The VTC will keep serving REST; fix the build or the DID \
                         document above to restore messaging."
                    );
                    let _ = shutdown_rx.changed().await;
                    return;
                }
            }
        }
        None => {
            // No resolver, or resolution failed. Unknown is not bad — don't
            // turn a resolver blip into a messaging outage.
            debug!(
                %vtc_did,
                "could not resolve the VTC DID to check advertised transports against this \
                 build — continuing"
            );
        }
    }

    // Collect secrets for the profile, keyed by the verification-method ids
    // the VTC's own DID document actually declares (see `vtc_key_ids`).
    let key_roles = state
        .credential_signer
        .as_ref()
        .and_then(|s| s.key_role_ids().cloned());
    // Messaging receives, so it needs the receive key as well as the
    // authentication key.
    let (signing_id, ka_id) =
        match vtc_key_ids(state.did_resolver.as_ref(), vtc_did, key_roles.as_ref()).await {
            Ok(VtcKeyIds {
                authentication,
                key_agreement: Ok(ka),
            }) => (authentication, ka),
            Ok(VtcKeyIds {
                key_agreement: Err(e),
                ..
            })
            | Err(e) => {
                error!(%vtc_did, error = %e, "VTC key ids unreadable — messaging disabled");
                let _ = shutdown_rx.changed().await;
                return;
            }
        };
    let mut secrets = Vec::new();
    if let Some(s) = secrets_resolver.get_secret(&signing_id).await {
        secrets.push(s);
    } else {
        warn!(%signing_id, "VTC signing secret not found — messaging disabled");
        let _ = shutdown_rx.changed().await;
        return;
    }
    if let Some(ka_id) = ka_id.as_deref()
        && let Some(s) = secrets_resolver.get_secret(ka_id).await
    {
        secrets.push(s);
    }

    info!(
        vtc_did = %vtc_did,
        mediator = %mediator_did,
        "starting VTC messaging listener"
    );

    // Connect, retrying until it succeeds or the VTC shuts down (VTI-51). A
    // mediator that is down when the VTC starts used to leave messaging off
    // until the next restart. Only the first connect is retried here: once a
    // session exists its websocket reconnects on its own (the SDK transport
    // retries with capped backoff, and every reconnect re-enables live
    // delivery), and `build_messaging` tears its socket down on every failure,
    // so a retry never leaves a second one duelling for the mediator's slot.
    let mut attempt: u32 = 0;
    let known: Known = {
        let state = state.clone();
        let invited = Arc::new(Invited::default());
        Arc::new(move |sender| {
            let (state, invited) = (state.clone(), invited.clone());
            Box::pin(async move { is_known(&state, &invited, &sender).await })
        })
    };
    let ((service, atm, profile, unprocessable), placed, given) = loop {
        // Afresh for each attempt, as each has its own service.
        let placed = PlacedInbox::new(InboundPlaces::default(), known.clone());
        // With the messaging key a refresh replaced, while it is still usable.
        let retiring = retiring_ids(&state).await;
        let mut held = secrets.clone();
        for id in &retiring {
            held.extend(secrets_resolver.get_secret(id).await);
        }
        match build_messaging(
            held,
            vtc_did,
            &mediator_did,
            state.outbox_ks.clone(),
            state.tsp_relationships_ks.clone(),
            state.did_resolver.clone(),
            &config.did_cache,
            crate::notifications::inbox::VtcReceiptPolicy::shared(&state),
            placed.clone(),
        )
        .await
        {
            Ok(v) => break (v, placed, retiring),
            Err(e) => {
                let wait = connect_backoff(attempt);
                warn!(
                    attempt = attempt + 1,
                    retry_in_secs = wait.as_secs_f64(),
                    "failed to start VTC messaging: {e}; retrying"
                );
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        info!("VTC messaging stopping before it connected (shutdown signalled)");
                        return;
                    }
                    _ = tokio::time::sleep(wait) => {}
                }
                attempt = attempt.saturating_add(1);
            }
        }
    };

    // Boot-enumerate the durable TSP relationships (D9) and sweep idle ones
    // (D6). Spawned once, here — not in `build_messaging` — so it does not
    // depend on the mediator socket and cannot leak a task per reconnect.
    #[cfg(feature = "tsp")]
    tokio::spawn(vti_common::relationship_store::maintenance_loop(
        vti_common::relationship_store::build_relationship_store(
            state.tsp_relationships_ks.clone(),
        ),
    ));

    // Publish the handle so any VTC component can send to a member over this
    // one connection (`AppState::send_to_member`). Set-once; it persists across
    // reconnects (the transport reconnects internally).
    let inbox = vti_common::inbox::InboxWatch::new();
    let uncollected = Arc::new(vti_common::inbox::UncollectedPeers::new());
    let messaging = Arc::new(VtcMessaging {
        service: service.clone(),
        atm: atm.clone(),
        vtc_did: vtc_did.to_string(),
        profile: profile.clone(),
        mediator_did: mediator_did.clone(),
        inbox: inbox.clone(),
        uncollected: uncollected.clone(),
    });
    #[cfg(feature = "tsp")]
    let tsp_messaging = messaging.clone();
    if state.didcomm.set(messaging).is_err() {
        warn!("VTC messaging handle was already published — outbound sends use the existing one");
    }
    // One that stopped being usable while this connected.
    if let Some(messaging) = state.didcomm.get() {
        let usable = retiring_ids(&state).await;
        for id in given.iter().filter(|id| !usable.contains(id)) {
            messaging.forget_key(id).await;
        }
    }

    // Member pushes over TSP and REST (`crate::member_push`), on the same
    // durable outbox as DIDComm. Each is a named transport with its own drain:
    // the default drain skips entries pinned to one, and the entry names a
    // push record rather than carrying bytes, so only its own transport can
    // send it. The outbox poll above already confirms TSP collection, because
    // the mediator lists TSP and DIDComm messages in one outbox.
    {
        use affinidi_messaging_delivery::OutboxStore;
        let outbox: Arc<dyn OutboxStore> = Arc::new(vti_common::outbox_store::VtiOutboxStore::new(
            state.outbox_ks.clone(),
        ));
        #[cfg(feature = "tsp")]
        if let Some(primary) = service.primary_transport() {
            let tsp: Arc<dyn MessageTransport> =
                Arc::new(crate::member_push::TspPushTransport::new(
                    atm.clone(),
                    profile.clone(),
                    mediator_did.clone(),
                    state.member_pushes_ks.clone(),
                    primary.connection_state(),
                ));
            service.add_transport(crate::member_push::TSP_TRANSPORT_ID.into(), tsp.clone());
            tokio::spawn(affinidi_messaging_delivery::drain_loop_via(
                outbox.clone(),
                crate::member_push::TSP_TRANSPORT_ID.into(),
                tsp,
                Duration::from_secs(2),
            ));
        }
        // A recipient's REST endpoint comes from its DID document: the URL guard
        // and the client's resolver both hold it to this process's endpoint
        // policy (loopback and private networks only with
        // `VTA_ALLOW_PRIVATE_ENDPOINTS`).
        let push_policy = vta_sdk::http::EndpointPolicy::process_default();
        let rest: Arc<dyn MessageTransport> = Arc::new(crate::member_push::RestPushTransport::new(
            state.member_pushes_ks.clone(),
            vta_sdk::http::foreign_fetch_client_for(push_policy),
            Arc::new(move |url: &str| {
                vta_sdk::http::guard_peer_endpoint(url, push_policy).map_err(|e| e.to_string())
            }),
        ));
        service.add_transport(crate::member_push::REST_TRANSPORT_ID.into(), rest.clone());
        tokio::spawn(affinidi_messaging_delivery::drain_loop_via(
            outbox,
            crate::member_push::REST_TRANSPORT_ID.into(),
            rest,
            Duration::from_secs(2),
        ));

        // Settle what has evidence and escalate what has none (VTI-TRN-042).
        let sweep_state = state.clone();
        tokio::spawn(async move {
            // The sweep persists transport sightings beside the push records;
            // read them back first, so stale rows are pruned after a restart.
            if let Err(e) = sweep_state
                .tsp_reach
                .restore(&sweep_state.member_pushes_ks)
                .await
            {
                warn!(error = %e, "could not restore transport sightings");
            }
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tick.tick().await;
                if let Err(e) = crate::member_push::sweep(&sweep_state).await {
                    warn!(error = %e, "member-push sweep failed; retrying next tick");
                }
            }
        });
    }

    // `[messaging] setup_acl`: open the VTC's own mediator account, over the
    // transport the mediator's document says reaches it, on this listener's
    // profile, and again after every reconnect (`vti_common::mediator_account`).
    let account = if setup_acl {
        use vti_common::mediator_account;
        let arm = mediator_account::resolve_arm(state.did_resolver.as_ref(), &mediator_did).await;
        Some(tokio::spawn(mediator_account::keep_open(
            atm.clone(),
            profile.clone(),
            vtc_did.to_string(),
            mediator_did.clone(),
            arm,
            service.primary_transport().map(|t| t.connection_state()),
            "vtc",
        )))
    } else {
        None
    };

    // Collect what live delivery missed, without waiting for a reconnect
    // (VTI-50), and recover when nothing is being delivered at all.
    //
    // The VTC cannot tear its session down: its one socket is published
    // set-once in `state.didcomm`. Until now that left a dead receive leg to
    // the SDK transport's own reconnect on token refresh, ~12 minutes away.
    // The watch now reconnects the socket itself (`reconnect_websocket`, which
    // re-registers for live delivery and redelivers the inbox) — at most once
    // per `RECONNECT_MIN_INTERVAL`, backing off while it does not help, and
    // never escalating, because there is no supervisor to rebuild a session.
    let catch_up = tokio::spawn(vti_common::inbox::run_inbox_watch(
        atm.clone(),
        profile.clone(),
        service.primary_transport().map(|t| t.connection_state()),
        inbox.clone(),
        Arc::new(vti_common::inbox::ReconnectGovernor::new(
            vti_common::inbox::Escalation::Never,
        )),
    ));
    let unprocessable = unprocessable.map(|rx| {
        tokio::spawn(vti_common::inbox::run_unprocessable_report(
            rx,
            inbox.clone(),
        ))
    });

    info!("VTC messaging connected to mediator — inbound messages will be processed");

    let vtc_did_owned = vtc_did.to_string();
    let stream = service.subscribe();

    // Handlers run concurrently, bounded by a semaphore — as the VTA's inbound
    // loop does (`vta_service::messaging::service::run_inbound_loop`).
    //
    // This loop used to `await` each frame's handler inline, so the VTC worked
    // one inbound frame at a time across both protocols (one mediator socket
    // carries DIDComm and TSP). That is a deadlock, not only a slowdown, for
    // any operation that arrives by messaging and then waits on a messaging
    // reply: `git-ns/namespace/bind` from `cnm` over TSP sends the bridge a
    // `beginBind` job and waits up to 30 s for its answer — and the answer
    // arrives on this same stream, unread until the handler gives up. The
    // bridge replied in ~20 ms; the VTC read it 30 s later and dropped it as
    // having no waiter.
    //
    // Bounded, and ordered where TSP needs it: see `run_inbound_loop`.
    let ask_for_left = tokio::spawn(vti_common::inbox::ask_for_left(
        atm.clone(),
        profile.clone(),
        placed.places(),
        inbox.clone(),
    ));
    run_inbound_loop(stream, shutdown_rx, placed, move |inbound| {
        let state = state.clone();
        let atm = atm.clone();
        let service = service.clone();
        let vtc_did = vtc_did_owned.clone();
        #[cfg(feature = "tsp")]
        let tsp_messaging = tsp_messaging.clone();
        #[cfg(feature = "tsp")]
        let mediator_did = mediator_did.clone();
        async move {
            #[cfg(feature = "tsp")]
            if inbound.message.protocol == Protocol::TSP {
                handle_tsp(inbound, &tsp_messaging, &state, &mediator_did).await;
                return;
            }
            handle_inbound_frame(inbound, &state, &atm, &service, &vtc_did).await;
        }
    })
    .await;

    catch_up.abort();
    ask_for_left.abort();
    if let Some(account) = account {
        account.abort();
    }
    if let Some(unprocessable) = unprocessable {
        unprocessable.abort();
    }
    info!("VTC messaging stopped");
}

/// Whether `sender`, a DID the transport proved, is one this community deals
/// with: it holds a live access-control entry or an invitation, is the
/// community's VTA or mediator, or owes this service a reply. A failed read is
/// a no, which costs the sender only its place among the known
/// ([`InboundPlaces`]).
///
/// An applicant nobody invited is not known, whatever it has sent.
async fn is_known(state: &AppState, invited: &Invited, sender: &str) -> bool {
    let party = identity(sender);
    if state.pending_replies.awaits(sender) || state.pending_replies.awaits(&party) {
        return true;
    }
    {
        let config = state.config.read().await;
        let mediator = config.messaging.as_ref().map(|m| m.mediator_did.as_str());
        if [config.vta_did.as_deref(), mediator]
            .into_iter()
            .flatten()
            .any(|did| identity(did) == party)
        {
            return true;
        }
    }
    let now = vti_common::auth::session::now_epoch();
    let has_entry = crate::acl::get_acl_entry(&state.acl_ks, &party)
        .await
        .ok()
        .flatten()
        .is_some_and(|entry| !entry.is_expired(now));
    has_entry || invited.names(&state.invitations_ks, &party).await
}

/// How long [`Invited`] answers from one read.
const INVITED_FOR: Duration = Duration::from_secs(30);

/// The DIDs holding an invitation that is neither revoked nor past its end,
/// read at most once per [`INVITED_FOR`].
#[derive(Default)]
struct Invited(
    tokio::sync::Mutex<Option<(tokio::time::Instant, std::collections::HashSet<String>)>>,
);

impl Invited {
    async fn names(&self, invitations: &KeyspaceHandle, did: &str) -> bool {
        let mut read = self.0.lock().await;
        if let Some((at, dids)) = read.as_ref()
            && at.elapsed() < INVITED_FOR
        {
            return dids.contains(did);
        }
        let dids: std::collections::HashSet<String> =
            match crate::credentials::invitation_registry::list_invitations(invitations).await {
                Ok(records) => records
                    .into_iter()
                    .filter(|r| !r.is_revoked() && !is_past(r.valid_until.as_deref()))
                    .map(|r| identity(&r.subject_did))
                    .collect(),
                Err(e) => {
                    warn!(error = %e, "could not read the invitations for the inbound places");
                    // What was read last stands until the next read.
                    read.take().map(|(_, dids)| dids).unwrap_or_default()
                }
            };
        let named = dids.contains(did);
        *read = Some((tokio::time::Instant::now(), dids));
        named
    }
}

/// Whether `until` (RFC 3339) has passed; one that does not parse has.
fn is_past(until: Option<&str>) -> bool {
    until.is_some_and(|until| crate::clock::parse(until).is_none_or(|t| t <= crate::clock::now()))
}

/// Read `stream` in arrival order and run `handle` for each frame on its own
/// task until the stream ends or `shutdown_rx` fires, as many at a time as
/// [`InboundPlaces`] allows, by what `placed` decides on it.
///
/// Concurrent so a handler that waits on a later frame — a reply to a job it
/// sent — is not waiting on itself. Bounded so a burst cannot grow tasks
/// without limit. Ordered where TSP needs it: each frame's [`SenderOrder`] ticket
/// is taken here, on the reader, where arrival order is known, and the task
/// waits on it before handling.
async fn run_inbound_loop<S, H, Fut>(
    mut stream: S,
    shutdown_rx: &mut watch::Receiver<bool>,
    placed: Arc<PlacedInbox>,
    handle: H,
) where
    S: futures_util::Stream<Item = Inbound> + Unpin,
    H: Fn(Inbound) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let sender_order = SenderOrder::new();
    loop {
        tokio::select! {
            maybe = stream.next() => {
                let Some(inbound) = maybe else {
                    warn!("VTC inbound stream ended — messaging dispatcher stopping");
                    break;
                };
                // Admitted before spawning, so the caps bound the tasks too.
                let Some(admission) = placed.admit(&inbound).await else {
                    continue;
                };

                let ticket = sender_order
                    .admit(inbound.message.sender.as_deref(), frame_order(&inbound));
                let work = handle(inbound);
                tokio::spawn(async move {
                    // Held to the end of the handler: dropping a barrier's
                    // ticket releases the frames queued behind it.
                    ticket.ready().await;
                    let _ticket = ticket;
                    // The place is held to the end too, or until the handler
                    // gives it back before a deliberate wait
                    // (`vti_common::inbound_slot::release`): `auth/oob/prove`
                    // holds a refusal to a time floor (T15), and a wait keeps
                    // no place from other frames.
                    let place = admission.place().await;
                    vti_common::inbound_slot::hold(place, work).await;
                });
            }
            _ = shutdown_rx.changed() => {
                info!("VTC messaging stopping (shutdown signalled)");
                break;
            }
        }
    }
}

/// How one inbound frame takes part in per-sender ordering: a TSP
/// relationship-control frame is a barrier, other TSP traffic follows it, and
/// DIDComm frames are unordered (there is no handshake a reply can overtake).
fn frame_order(inbound: &Inbound) -> FrameOrder {
    match inbound.message.protocol {
        Protocol::TSP => match inbound.kind {
            InboundKind::RelationshipControl { .. } => FrameOrder::Barrier,
            _ => FrameOrder::Follower,
        },
        _ => FrameOrder::Unordered,
    }
}

/// Handle one inbound frame that is not TSP: dispatch a DIDComm v2.1 message
/// and send any reply authcrypt to whoever reached us; drop anything else with
/// a reason.
async fn handle_inbound_frame(
    inbound: Inbound,
    state: &AppState,
    atm: &Arc<ATM>,
    service: &Arc<MessagingService>,
    vtc_did: &str,
) {
    // TSP frames arrive off the SAME mediator socket (the transport tags which
    // via `message.protocol`) and carry Trust-Task bytes rather than a DIDComm
    // plaintext, so they take their own path; the DIDComm branch below would
    // fail to parse the payload and drop the frame silently.
    match inbound.message.protocol {
        Protocol::DIDComm => {}
        #[cfg(not(feature = "tsp"))]
        Protocol::TSP => {
            warn!("received an inbound TSP frame but the `tsp` feature is disabled — dropping");
            return;
        }
        // DIDComm v1 (Aries RFC 0019) shares no wire format, algorithms or
        // identifier scheme with v2.1, so it must return rather than fall
        // through — the branch below would try to parse it as a v2.1 plaintext
        // and drop it silently.
        Protocol::DIDCommV1 => {
            warn!("received an inbound DIDComm v1 frame; this VTC speaks v2.1 only — dropping");
            return;
        }
        // `Protocol` is `#[non_exhaustive]` upstream (and TSP lands here only
        // when the caller did not route it first). Drop rather than fall
        // through, and never panic: this runs on every inbound frame, so an
        // unknown protocol must not be a remotely triggerable crash.
        other => {
            warn!(
                protocol = ?other,
                "received an inbound frame in a protocol this VTC does not implement — dropping"
            );
            return;
        }
    }

    // The reply goes to whoever reached us: the authenticated sender when
    // present, else the plaintext `from` (the manifest public read may arrive
    // anoncrypt). Captured before `inbound` moves into `dispatch`. We do NOT
    // ack — `MessagingService`'s own dispatcher acks after handing the message
    // to `subscribe`.
    let reply_to = inbound.message.sender.clone().or_else(|| {
        serde_json::from_slice::<Message>(&inbound.message.payload)
            .ok()
            .and_then(|m| m.from)
    });

    let Some(reply) = dispatch(inbound, state).await else {
        return;
    };
    let Some(to) = reply_to else {
        warn!(
            reply_type = %reply.type_,
            "computed a DIDComm reply but the inbound message had no sender/from to reply to — \
             dropping"
        );
        return;
    };
    let reply_id = uuid::Uuid::new_v4().to_string();
    let reply_msg = Message::build(reply_id, reply.type_, reply.body)
        .from(vtc_did.to_string())
        .to(to.clone())
        .thid(reply.thid)
        .finalize();
    match vti_common::didcomm_pack::pack_authcrypt(atm, &reply_msg, &to, vtc_did).await {
        Ok(packed) => {
            match service
                .send(&to, packed.into_bytes(), Delivery::BestEffort)
                .await
            {
                Ok(_) => {
                    if let Some(m) = state.didcomm.get() {
                        m.uncollected.observe_delivered(&to);
                    }
                }
                Err(e) => {
                    let not_collecting =
                        vti_common::inbox::messaging_refused_recipient_not_collecting(&e);
                    let reported = state.didcomm.get().is_some_and(|m| {
                        m.uncollected
                            .observe_send(&to, "DIDComm reply", not_collecting)
                    });
                    if !reported {
                        warn!(recipient = %to, error = %e, "failed to send DIDComm reply");
                    }
                }
            }
        }
        Err(e) => warn!(recipient = %to, error = %e, "failed to pack DIDComm reply"),
    }
}

/// Answer one inbound TSP frame: dispatch its Trust Task on the shared spine and
/// seal the response back to the proven sender over the same socket.
///
/// Mirrors `vta-service`'s `messaging::tsp_inbound::dispatch_one` +
/// `service::handle_tsp`, deliberately: TSP, DIDComm and REST all feed
/// [`dispatch_trust_task_core`], so a caller gets byte-identical round-trip
/// semantics whichever transport it reached us on.
///
/// **One socket.** There is no TSP listener here. The delivery layer's
/// `DidCommTransport` owns the single mediator websocket and surfaces both
/// protocols off it — the mediator permits one per DID and evicts a second as
/// `duplicate-channel`, so opening one would flap the VTC.
///
/// **The sender is proven.** `inbound.message.sender` on a TSP frame is the VID
/// TSP's `unpack` cryptographically authenticated, exactly as DIDComm's authcrypt
/// sender is — so it is the caller identity `dispatch_trust_task_core` authorises
/// against, with no plaintext `from` to be spoofed. A frame without one is
/// dropped rather than treated as anonymous.
///
/// Receive-side only: answering over TSP is required (the caller is waiting on the
/// TSP correlation), but VTC-*initiated* sends to members stay DIDComm until the
/// Phase B flip (`docs/05-design-notes/tsp-enablement.md` §12, §14 Q4).
/// The proven caller for a TSP frame, or `None` if there is not one.
///
/// Factored out of [`handle_tsp`] so the authorization-relevant decision is
/// unit-testable without a live mediator socket — the same reason `vta-service`
/// factors out its `inbound_gate`.
///
/// A TSP frame's `sender` is the VID TSP's `unpack` authenticated, and `verified`
/// says whether that authentication actually happened. Requiring **both** is what
/// stops an unverified frame being dispatched as though its sender were proven;
/// `dispatch_trust_task_core` authorises on this value, so a wrong answer here is
/// an authorization bug, not a logging one.
///
/// Note there is no plaintext-`from` fallback, deliberately. The DIDComm path has
/// one for its two public-read handlers, which never authorize on it. TSP has no
/// such reader, so accepting an unproven identity here would only create a way in.
#[cfg(feature = "tsp")]
fn tsp_sender(message: &affinidi_messaging_core::ReceivedMessage) -> Option<String> {
    message.sender.clone().filter(|_| message.verified)
}

/// Is this inbound TSP payload a **reply** to a task we sent, rather than a
/// request addressed to us?
///
/// Accepts both wire shapes deliberately. The published `trust-tasks-tsp`
/// binding — which the trust registry, `vta-service` and (since the SDK's
/// `tsp_binding` cutover) every client in this workspace implement — wraps a
/// document in `{"type": ".../binding/tsp/0.1/envelope", "document": …}`. The
/// bare shape is what this workspace used to send, and a peer may still be on
/// it. Being liberal here costs nothing: the two shapes are unambiguous, and
/// the alternative is a peer's replies silently falling through to the request
/// dispatcher.
///
/// Returns `Some` only for a `#response` or `trust-task-error` carrying a
/// `threadId` — a request never qualifies, so no inbound work is diverted.
#[cfg(feature = "tsp")]
fn tsp_reply_document(
    payload: &[u8],
) -> Option<(
    trust_tasks_rs::TrustTask<serde_json::Value>,
    serde_json::Value,
)> {
    let value: serde_json::Value = serde_json::from_slice(payload).ok()?;
    let inner = match value.get("document") {
        Some(document) => document.clone(),
        None => value,
    };
    let doc: trust_tasks_rs::TrustTask<serde_json::Value> =
        serde_json::from_value(inner.clone()).ok()?;
    doc.thread_id.as_ref()?;
    let is_reply = doc.type_uri.is_response() || doc.type_uri.slug() == "trust-task-error";
    // The document as received travels with its parse: the reply's proof is
    // verified over it (VTI-45).
    is_reply.then_some((doc, inner))
}

#[cfg(feature = "tsp")]
async fn handle_tsp(
    inbound: Inbound,
    messaging: &Arc<VtcMessaging>,
    state: &AppState,
    mediator_did: &str,
) {
    let Some(sender_vid) = tsp_sender(&inbound.message) else {
        warn!("inbound TSP frame has no cryptographically-verified sender VID — dropping");
        return;
    };
    // A verified TSP frame is proof the sender is listening on TSP now, which
    // its DID document cannot say for a `did:key`. Member pushes read this to
    // reach such a member over TSP first (`crate::member_push`).
    state.tsp_reach.record(&sender_vid);

    // A relationship request is not traffic: it carries no envelope, and the
    // transport has already RECORDED it (which is what admits the application
    // messages that follow, Rev 3 §7.2.2). What is left is the answer, and that
    // is this VTC's — it must not reach the Trust-Task spine, which would answer
    // a valid control message with "this is not a Trust Task".
    if let InboundKind::RelationshipControl {
        request,
        thread_digest,
        reply_expected,
        ..
    } = inbound.kind
    {
        handle_tsp_control(
            &messaging.atm,
            &messaging.profile,
            &messaging.uncollected,
            &sender_vid,
            request,
            thread_digest,
            reply_expected,
        )
        .await;
        return;
    }

    // A reply to a task *we* sent (a trust-registry record write, say) arrives
    // on this socket like any other frame. Complete its waiter instead of
    // dispatching it: the spine would answer a `#response` with an
    // unsupported-type error, and the caller — which is waiting on a
    // correlated reply, not on a send `Ok` — would time out and retry forever.
    //
    // The DIDComm arm gets this from its envelope branch in `dispatch`; TSP has
    // no message type to switch on, so the check is here. `tsp_reply_document`
    // reads through the binding envelope as well as around it, so this runs
    // before the envelope comes off.
    if let Some((doc, received)) = tsp_reply_document(&inbound.message.payload) {
        let thread_id = doc.thread_id.clone().unwrap_or_default();
        if !state
            .pending_replies
            .complete_verified(doc, &received, &state.trust_task_vm_resolver())
            .await
        {
            debug!(%thread_id, sender = %sender_vid, "TSP reply had no waiter — dropping");
        }
        return;
    }

    // Carriage off before dispatch: the spine parses a Trust-Task document and
    // an envelope is not one, so a wrapped frame reaching it is a
    // `malformedRequest` for a request that was perfectly well formed.
    //
    // Liberal, unlike `vta-service`, and for a reason that is about *this*
    // service: the VTC answers peers it does not ship with — the trust registry,
    // an operator's own client — and the two shapes are unambiguous, so refusing
    // the older one buys nothing. What the carriage decides here is the reply's
    // (see below), which is the part a peer cannot shrug off.
    let wrapped = vta_sdk::tsp_binding::open_envelope(&inbound.message.payload);
    let document = match &wrapped {
        Ok(document) => document.as_slice(),
        Err(_) => inbound.message.payload.as_slice(),
    };

    let ctx = JoinAuthCtx {
        transport: JoinTransport::Tsp,
        sender_did: Some(sender_vid.clone()),
        // A transport proves a *sender*; it never checks the document's
        // proof. The spine fills this in where the specification
        // requires one.
        verified_signer: None,
    };
    let start = std::time::Instant::now();
    let task = serde_json::from_slice::<serde_json::Value>(document)
        .ok()
        .and_then(|d| d.get("type").and_then(|t| t.as_str()).map(str::to_string));
    let outcome = dispatch_trust_task_core(state, &ctx, document).await;
    // The TSP twin of `didcomm_server::request`. Without it a request that
    // came over TSP left no line at all, so an operator reading the log could
    // not tell which of a member's requests reached the VTC, or on which
    // transport.
    info!(
        target: "tsp_server::request",
        task = task.as_deref().unwrap_or("-"),
        sender = %sender_vid,
        status = outcome.status.as_u16(),
        latency = ?start.elapsed(),
        "Request processed"
    );

    // The spine returns the self-describing framework document (its own `type` +
    // status code), so an unauthorised caller gets a Trust-Task error envelope
    // rather than silence — the VID is proven, so there is no enumeration
    // exposure, and a conformant client only understands envelopes.
    // No DIDComm envelope — TSP has a binding of its own — and the reply goes
    // back in **the carriage the request arrived in**. Always-wrap would be
    // wrong here precisely because the accept above is liberal: a peer still
    // sending bare would get an envelope it cannot open, and a reply that cannot
    // be read is indistinguishable from a request that was never answered. The
    // DIDComm path re-parses `body` only because it must lift `type` into a
    // DIDComm envelope.
    if outcome.body.is_empty() {
        return;
    }
    let reply = if wrapped.is_ok() {
        vta_sdk::tsp_binding::wrap_envelope(&outcome.body)
    } else {
        outcome.body
    };

    // Routed through the sender's mediator when it is not ours. `[ours,
    // sender]` ended at a mediator that does not host a sender on another one,
    // which refused it: the request arrived and the answer never did — a join
    // stayed Pending, and every status poll it sent went unanswered.
    match vti_common::tsp_route::send_reply(
        &messaging.atm,
        &messaging.profile,
        mediator_did,
        &sender_vid,
        &reply,
    )
    .await
    {
        Ok(()) => messaging.uncollected.observe_delivered(&sender_vid),
        Err(e) => {
            // A per-peer refusal is the sender not collecting its own inbox:
            // reported once per recipient, not once per reply (R6.4).
            if !messaging.uncollected.observe_send(
                &sender_vid,
                "TSP reply",
                vti_common::inbox::refused_recipient_not_collecting(&e),
            ) {
                warn!(recipient = %sender_vid, error = %e, "failed to send TSP reply");
            }
        }
    }
}

/// What to do about one inbound TSP relationship request.
#[cfg(feature = "tsp")]
#[derive(Debug, Clone, PartialEq, Eq)]
enum ControlDecision {
    /// Send an accept. The transport has already recorded the relationship;
    /// this completes it.
    Accept,
    /// Send a cancellation, carrying why. Named for the wire action rather than
    /// the intent, because it serves **answering** a peer's cancellation of a
    /// mutual relationship (§7.3), not refusing anything.
    ///
    /// Since affinidi-messaging-sdk 0.27.1 the transport sends that answer
    /// itself, so this fires only when its send failed and the answer is still
    /// owed — and goes out through `answer_cancellation`, because the
    /// relationship is already forgotten (Keyring VTI-38).
    Cancel(&'static str),
    /// Record only — no reply is due.
    Nothing,
}

/// Decide how to answer an inbound TSP relationship request — a pure function,
/// tested without a socket, mirroring `vta-service`'s. It performs **no ACL
/// check**: the ACL gate lives at the Trust Task layer.
#[cfg(feature = "tsp")]
fn decide_control(
    request: affinidi_messaging_core::RelationshipRequest,
    reply_expected: bool,
) -> ControlDecision {
    use affinidi_messaging_core::RelationshipRequest;
    match request {
        // §7.2.5: an invite may introduce a VID, whose signature the transport
        // verified before this was reached. Not gated here — the introduced VID
        // gains a relationship and no authority, and its own tasks meet the same
        // ACL at the Trust Task layer.
        RelationshipRequest::Invite => ControlDecision::Accept,
        // The peer accepted an invite this VTC sent. The transport recorded the
        // state change; answering an accept would start a loop.
        RelationshipRequest::Accept => ControlDecision::Nothing,
        // §7.3: a cancellation for a relationship held in both directions is
        // answered with one of our own before forgetting it. The transport
        // (affinidi-messaging-sdk 0.27.1+) sends that answer itself;
        // `reply_expected` means "the answer is still owed" — true only when
        // the transport's own send failed. So this retries a failed answer and
        // never sends a second one. The transport's reading, not re-derived here.
        RelationshipRequest::Cancel => {
            if reply_expected {
                ControlDecision::Cancel("the peer cancelled a mutual relationship (§7.3)")
            } else {
                ControlDecision::Nothing
            }
        }
        // `RelationshipRequest` is `#[non_exhaustive]`: a request type this build
        // does not know is one upstream minor release away. Record and say
        // nothing rather than guess — the transport has already recorded whatever
        // state change the message implied.
        _ => ControlDecision::Nothing,
    }
}

/// Answer one inbound TSP relationship request (§7.2), or decline to.
///
/// Nothing here can fail the listener: a reply that cannot be sent is logged and
/// dropped, because the alternative is a VTC that stops receiving because one
/// peer became unreachable mid-answer. The relationship is already recorded, so
/// traffic still flows even when the answer does not land.
#[cfg(feature = "tsp")]
async fn handle_tsp_control(
    atm: &Arc<ATM>,
    profile: &Arc<ATMProfile>,
    uncollected: &vti_common::inbox::UncollectedPeers,
    sender_vid: &str,
    request: affinidi_messaging_core::RelationshipRequest,
    thread_digest: [u8; 32],
    reply_expected: bool,
) {
    match decide_control(request, reply_expected) {
        // A peer refused `limits.queue.peer` moments ago is not collecting its
        // inbox, so an accept cannot reach it either. A client that has
        // stopped collecting re-invites after every reply timeout, and
        // answering each one only added another refused send and another
        // warning, every 30 s. The relationship is already recorded, so
        // traffic still flows; the next invite after the window is answered.
        ControlDecision::Accept if uncollected.is_marked(sender_vid, std::time::Instant::now()) => {
            debug!(
                sender = %sender_vid, ?request,
                "recorded an inbound TSP relationship request; not answering — the peer is not \
                 collecting its mediator inbox",
            );
        }
        ControlDecision::Accept => {
            match atm
                .tsp()
                .accept_relationship(profile, sender_vid, thread_digest)
                .await
            {
                Ok(state) => {
                    uncollected.observe_delivered(sender_vid);
                    info!(
                        sender = %sender_vid, ?request, ?state,
                        "accepted an inbound TSP relationship request",
                    )
                }
                Err(e) => {
                    // Same rule as the VTA: a concurrent accept to the same peer
                    // may have completed the relationship first, which answers
                    // this invite (`accept_refusal_is_benign`).
                    let after = atm.tsp().relationship_state(profile, sender_vid).await;
                    if matches!(after, Ok(s) if vti_common::relationship_store::accept_refusal_is_benign(s))
                    {
                        debug!(
                            sender = %sender_vid, ?request, error = %e,
                            "a TSP relationship accept was refused because a concurrent accept \
                             to the same peer completed the relationship first; the invite is \
                             answered",
                        );
                    } else if !uncollected.observe_send(
                        sender_vid,
                        "TSP relationship accept",
                        vti_common::inbox::refused_recipient_not_collecting(&e),
                    ) {
                        warn!(
                            sender = %sender_vid, error = %e,
                            "could not send a TSP relationship accept; the relationship stays \
                             recorded, so traffic still flows, but the peer sees no answer",
                        )
                    }
                }
            }
        }
        // Reached only when the transport's own §7.3 answer failed to send.
        // The relationship is already forgotten, so this must be
        // `answer_cancellation` (no state machine); `cancel_relationship`
        // refuses `SendCancel` out of `None`, which is how the peer went
        // unanswered before (Keyring VTI-38). For a cancellation,
        // `thread_digest` is the relationship digest the peer named.
        ControlDecision::Cancel(why) => {
            match atm
                .tsp()
                .answer_cancellation(profile, sender_vid, thread_digest)
                .await
            {
                Ok(_) => info!(
                    sender = %sender_vid, ?request, reason = %why,
                    "answered an inbound TSP relationship cancellation (§7.3) after the \
                     transport's own answer failed",
                ),
                Err(e) => warn!(
                    sender = %sender_vid, reason = %why, error = %e,
                    "could not send the §7.3 answer to a TSP relationship cancellation; \
                     the relationship is forgotten on this side, but the peer sees no answer",
                ),
            }
        }
        ControlDecision::Nothing => info!(
            sender = %sender_vid, ?request,
            "recorded an inbound TSP relationship request; no answer is due",
        ),
    }
}

#[cfg(all(test, feature = "tsp"))]
mod tsp_control_tests {
    use super::{ControlDecision, decide_control};
    use affinidi_messaging_core::RelationshipRequest;

    #[test]
    fn an_invite_is_accepted() {
        assert_eq!(
            decide_control(RelationshipRequest::Invite, false),
            ControlDecision::Accept
        );
        // `reply_expected` does not change the answer to an invite.
        assert_eq!(
            decide_control(RelationshipRequest::Invite, true),
            ControlDecision::Accept
        );
    }

    #[test]
    fn an_accept_is_recorded_only() {
        assert_eq!(
            decide_control(RelationshipRequest::Accept, true),
            ControlDecision::Nothing
        );
    }

    /// `reply_expected` means "the answer is still owed" (affinidi-messaging-sdk
    /// 0.27.1): the transport answers a mutual cancellation itself, so `false`
    /// also covers "already answered", and answering then would send twice.
    #[test]
    fn a_cancel_is_answered_only_when_the_answer_is_still_owed() {
        assert!(matches!(
            decide_control(RelationshipRequest::Cancel, true),
            ControlDecision::Cancel(_)
        ));
        assert_eq!(
            decide_control(RelationshipRequest::Cancel, false),
            ControlDecision::Nothing
        );
    }
}

/// A reply the dispatcher packs + sends back to the request's sender, threaded
/// to the request. Replaces the old framework's `DIDCommResponse`.
struct Reply {
    type_: String,
    body: serde_json::Value,
    thid: String,
}

/// Route one inbound message to its handler + emit the per-request log line.
///
/// Rehydrates the plaintext DIDComm [`Message`] from the neutral payload (the
/// full DIDComm plaintext — `typ`/`from`/`body`/`id` recoverable), computes the
/// **cryptographically-authenticated** sender, and dispatches on `msg.typ`.
///
/// The authenticated sender is `inbound.message.sender` filtered by `verified`:
/// SDK 0.18.56's `DidCommTransport` sets `sender` to the DID of the key that
/// actually authcrypted the envelope (or `None` for anonymous / spoofed
/// `from`), so the anti-spoof guarantee the old local `authenticated_sender_did`
/// enforced now lives in the transport. Handlers that need a proven caller use
/// this; the two public-read handlers (manifest, credential request/present)
/// use the plaintext `msg.from` and never authorize on it.
async fn dispatch(inbound: Inbound, state: &AppState) -> Option<Reply> {
    let msg: Message = serde_json::from_slice(&inbound.message.payload).ok()?;

    // Message-pickup status: no handler, no reply. A threaded one answers a
    // live-delivery-change, which already redelivers the inbox (the inbox
    // watch's own status requests are answered to their waiter and never
    // reach this dispatcher). An unthreaded one from our mediator is its
    // resync signal — a live push it could not queue is waiting — handed to
    // the inbox watch, which asks for redelivery now rather than at its next
    // check (`vti_common::inbox::run_inbox_watch`).
    if msg.typ == MESSAGE_PICKUP_STATUS_TYPE {
        if let Some(messaging) = state.didcomm.get() {
            let sender = inbound
                .message
                .sender
                .as_deref()
                .filter(|_| inbound.message.verified);
            messaging.inbox.note_mediator_status(
                &msg.typ,
                msg.thid.as_deref(),
                &msg.body,
                sender,
                &messaging.profile,
            );
        }
        return None;
    }

    // A Trust Task in the DIDComm **binding envelope** is one of two things,
    // and the type cannot tell them apart because both carry it: a *reply* to
    // something this service sent, or a *request* addressed to it.
    //
    // The waiter decides. `complete` returns `true` only when a registered
    // waiter took the document — i.e. it answers a request of ours — so a
    // capability write reply (git-trust/*, governance/capability/*) is
    // absorbed here and answered with nothing. Anything else falls through to
    // routing as an ordinary inbound request.
    //
    // Until now the fall-through did not exist: the arm returned `None`
    // unconditionally, so **every enveloped request over DIDComm was silently
    // dropped** — accepted by the transport, matched against no waiter, and
    // discarded without a reply. A conformant peer that speaks the binding
    // (which is what `trust-tasks-didcomm` produces) could not reach this
    // service over DIDComm at all.
    if msg.typ == vti_common::capability_client::TRUST_TASK_ENVELOPE_TYPE
        && let Some((_thid, doc)) =
            vti_common::capability_client::parse_envelope_document(&msg.body)
        && state
            .pending_replies
            .complete_verified(doc.clone(), &msg.body, &state.trust_task_vm_resolver())
            .await
    {
        return None;
    }

    // A reply by its type that no waiter took — typically one that arrived
    // after its waiter was failed by a websocket reconnect — has nothing to be
    // dispatched to. Routing it as a request answered it with an
    // `unsupportedType` error the mediator then refused to deliver (#1949).
    if msg.typ == vti_common::capability_client::TRUST_TASK_ENVELOPE_TYPE
        && vta_sdk::inbound::names_a_reply(&msg.body)
    {
        debug!(
            task = msg.body.get("type").and_then(|t| t.as_str()).unwrap_or("-"),
            thid = msg
                .body
                .get("threadId")
                .and_then(|t| t.as_str())
                .unwrap_or("-"),
            "DIDComm reply had no waiter — dropping"
        );
        return None;
    }

    let auth_sender = inbound
        .message
        .sender
        .clone()
        .filter(|_| inbound.message.verified);

    // Per-request observability (folds the old `log_request_middleware`): every
    // inbound message that is dispatched logs type / sender / outcome / latency
    // at `info!`, except the pickup-status heartbeat handled above.
    let start = std::time::Instant::now();
    let message_type = msg.typ.clone();
    let sender_log = auth_sender
        .clone()
        .or_else(|| msg.from.clone())
        .unwrap_or_else(|| "<anon>".to_string());

    // The envelope's own type says only "a Trust Task"; the task is the
    // document's. Without it, two requests from one member (a profile ask and
    // a git-ns view, say) log identically and cannot be told apart.
    let task = request_task_type(&msg);
    let request_id = msg.id.clone();

    let reply = route(&msg, auth_sender, state).await;

    info!(
        target: "didcomm_server::request",
        message_type = %message_type,
        task = task.as_deref().unwrap_or("-"),
        id = %request_id,
        sender = %sender_log,
        status = if reply.is_some() { "ok(response)" } else { "ok(empty)" },
        reply_type = reply.as_ref().map(|r| r.type_.as_str()).unwrap_or("-"),
        latency = ?start.elapsed(),
        "Request processed"
    );
    reply
}

/// The Trust Task a DIDComm message carries: the document's `type` when the
/// message is the binding envelope, `None` otherwise.
fn request_task_type(msg: &Message) -> Option<String> {
    if msg.typ != vti_common::capability_client::TRUST_TASK_ENVELOPE_TYPE {
        return None;
    }
    msg.body
        .get("type")
        .and_then(|t| t.as_str())
        .map(str::to_string)
}

/// The type-routed dispatch (was the framework `Router`). The `_` arm is the
/// old fallback: a problem-report is logged and never replied to (a reply would
/// loop); any other unsupported type gets a threaded BAD_REQUEST problem-report.
async fn route(msg: &Message, auth_sender: Option<String>, state: &AppState) -> Option<Reply> {
    match msg.typ.as_str() {
        TRUST_PING_TYPE => trust_ping_reply(msg, auth_sender.as_deref()),
        // The binding envelope: carriage, not a verb. The document inside names
        // the task, and the spine routes on that — so this one arm reaches
        // **every** dispatched URI. A verb is reachable because it is
        // dispatched, not because someone remembered to write it down twice.
        vti_common::capability_client::TRUST_TASK_ENVELOPE_TYPE => {
            envelope_task_handler(msg, auth_sender, state).await
        }
        // There are no task-typed arms. The binding (`bindings/didcomm/0.2`
        // §2–§5) makes the envelope the **only** DIDComm carriage for a Trust
        // Task and requires a consumer to refuse any other type at the DIDComm
        // layer — so a document whose DIDComm `type` is its own task URI falls
        // to `unhandled_message`, which says where it should have been carried
        // (Keyring VTI-42). Fourteen such arms lived here. The last two were
        // `credential-exchange/request` and `present`; like `members/self-remove`
        // and `members/vmc` before them they parsed bare bodies and skipped the
        // spine's freshness, recipient and proof checks entirely. They are
        // served on the spine now, from every transport.
        _ => unhandled_message(msg),
    }
}

/// Local trust-ping responder (was the framework `trust_ping_handler`). Replies
/// a `trust-ping/2.0/ping-response` on the ping's thread unless the ping didn't
/// request a response or has no (authenticated) sender to reply to.
fn trust_ping_reply(msg: &Message, auth_sender: Option<&str>) -> Option<Reply> {
    #[derive(serde::Deserialize)]
    struct PingBody {
        #[serde(default = "default_true")]
        response_requested: bool,
    }
    fn default_true() -> bool {
        true
    }

    let body: PingBody = serde_json::from_value(msg.body.clone()).unwrap_or(PingBody {
        response_requested: true,
    });
    if !body.response_requested {
        return None;
    }
    // Only pong an authenticated ping (no reply to a spoofed/anonymous sender).
    auth_sender?;
    Some(Reply {
        type_: TRUST_PONG_TYPE.to_string(),
        body: serde_json::Value::Null,
        thid: msg.id.clone(),
    })
}

/// Build a threaded problem-report reply so a sender gets a typed code +
/// comment instead of a silent internal error (which often yields no reply).
fn problem_report(thid: String, code: &str, comment: impl Into<String>) -> Reply {
    Reply {
        type_: PROBLEM_REPORT_TYPE.to_string(),
        body: problem_report_body(code, comment),
        thid,
    }
}

/// The problem-report body shape — `{code, comment}`, matching
/// [`vta_sdk::protocols::extract_problem_report`] on the receiving side.
fn problem_report_body(code: &str, comment: impl Into<String>) -> serde_json::Value {
    json!({ "code": code, "comment": comment.into() })
}

/// Pull the human-facing detail out of an inbound DIDComm v2 problem-report
/// body — `code`, `comment` (which may carry `{1}`/`{2}` placeholders), and the
/// `args` that fill them — as display strings for logging the *cause* a peer
/// reported. Missing fields read as `<none>` so the log is explicit about what
/// the peer omitted rather than silently blank.
fn problem_report_details(body: &serde_json::Value) -> (String, String, String) {
    let field = |k: &str| {
        body.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("<none>")
            .to_string()
    };
    let args = match body.get("args").and_then(|v| v.as_array()) {
        Some(a) if !a.is_empty() => a
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| v.to_string())
            })
            .collect::<Vec<_>>()
            .join(", "),
        _ => "<none>".to_string(),
    };
    (field("code"), field("comment"), args)
}

/// Fallback for an inbound DIDComm message whose `type` matches no handler.
///
/// An unexpected/unsupported message type — e.g. a protocol-version drift
/// between the client and this VTC — is logged at `warn!` (visible at the
/// default level) with the type + sender, and (for a genuine unsupported
/// request) returns a threaded problem-report so the sender isn't left hanging.
///
/// **Never reply to a problem-report.** Replying to one with our own
/// (unsupported-type) problem-report makes the peer reply to *that*, and so on —
/// an unbounded problem-report ping-pong (observed against the mediator). A
/// problem-report is a terminal notification: log it and stop. Mirrors the VTA's
/// `handle_unknown` (`vta-service` `messaging::handlers`).
fn unhandled_message(message: &Message) -> Option<Reply> {
    if message.typ.contains("problem-report") {
        let (code, comment, args) = problem_report_details(&message.body);
        warn!(
            from = message.from.as_deref().unwrap_or("<anon>"),
            thid = message.thid.as_deref().unwrap_or("<none>"),
            code = %code,
            comment = %comment,
            args = %args,
            // The full body too: we don't always know which fields a peer's
            // problem-report carries, so log the raw JSON so the *cause* is never
            // lost to a field-name mismatch.
            body = %message.body,
            id = %message.id,
            "received unhandled problem-report — not replying (a reply would loop)"
        );
        return None;
    }
    // A Trust Task typed as itself rather than carried in the binding
    // envelope. The binding (`bindings/didcomm/0.2` §2, §4) says this is
    // refused at the DIDComm layer and never enters the framework pipeline —
    // so no `trust-task-error` — but "unsupported message type" alone reads as
    // "this service does not implement the task", which is false: it is served,
    // just not in this carriage (Keyring VTI-42). Name the carriage it needs.
    if let Some(comment) = trust_task_needs_envelope(&message.typ) {
        warn!(
            message_type = %message.typ,
            from = message.from.as_deref().unwrap_or("<anon>"),
            id = %message.id,
            "Trust Task arrived typed as its task URI, not in the DIDComm binding envelope — refused"
        );
        return Some(problem_report(
            message.id.clone(),
            codes::BAD_REQUEST,
            comment,
        ));
    }
    warn!(
        message_type = %message.typ,
        from = message.from.as_deref().unwrap_or("<anon>"),
        id = %message.id,
        "inbound DIDComm message has no matching handler — dropping (unsupported message type)"
    );
    Some(problem_report(
        message.id.clone(),
        codes::BAD_REQUEST,
        format!("unsupported message type: {}", message.typ),
    ))
}

/// The problem-report comment for a DIDComm message whose `type` is a Trust
/// Task URI, or `None` when it is not one.
///
/// Keyed on the published-spec prefix, not on the dispatcher's list: the
/// refusal is about the *carriage*, which is wrong for every Trust Task URI
/// whether or not this service serves it — enveloped, an unserved task gets
/// the spine's own `trust-task-error`, which is the better answer.
pub(crate) fn trust_task_needs_envelope(typ: &str) -> Option<String> {
    typ.starts_with(TRUST_TASK_SPEC_PREFIX).then(|| {
        format!(
            "unsupported message type: {typ} — Trust Tasks must be carried in the DIDComm \
             binding envelope `{}` with the task document as the body",
            vti_common::capability_client::TRUST_TASK_ENVELOPE_TYPE
        )
    })
}

/// Every published Trust Task type URI starts with this.
const TRUST_TASK_SPEC_PREFIX: &str = "https://trusttasks.org/spec/";

/// Render a [`TrustTaskOutcome`] as a DIDComm reply: the response document
/// (self-describing — carries its own `type`, either a `#response` or a
/// `trust-task-error`) threaded to the request id.
///
/// # The reply's DIDComm `type` is still the document's
///
/// Binding §5 (`responded`/`errored`) carries a reply in the envelope type
/// too, and the VTA already does. This does not, yet, and deliberately: the
/// OpenVTC client's inbound dispatch keys VTC replies on the DIDComm `type`
/// being the response document's own (`…/submit/0.1#response`, the vetting
/// responses — `vetting::wire::open` requires `document.type == message.typ`),
/// so switching here would silently drop its join verdicts. Changing this
/// wants that consumer to read the envelope first; tracked with Keyring
/// VTI-42. `vta-sdk` (and so `vtc-client` over a session) accepts either
/// carriage (`DIDCommSession::send_and_wait_trust_task`).
fn tt_didcomm_reply(outcome: TrustTaskOutcome, thid: String) -> Option<Reply> {
    let doc: serde_json::Value = match serde_json::from_slice(&outcome.body) {
        Ok(d) => d,
        Err(e) => {
            return Some(problem_report(
                thid,
                codes::INTERNAL,
                format!("reply document parse: {e}"),
            ));
        }
    };
    // A reply document with no `type` at all is malformed; label it as the
    // framework error document it will be treated as. Through the shared helper
    // rather than a literal — this crate must name exactly one version of that
    // URI, and the census test enforces it (`trust_task_manifest`'s
    // `UNPUBLISHED_CANONICAL_OK` pins the family at one URI, so a second
    // spelling here fails the build even though nothing on the wire changed).
    let typ = doc
        .get("type")
        .and_then(|t| t.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| crate::trust_tasks::framework_error_type_uri().to_string());
    Some(Reply {
        type_: typ,
        body: doc,
        thid,
    })
}

/// Serialise an inbound DIDComm message body (the Trust Task document) to the
/// bytes the dispatcher parses.
fn inbound_doc_bytes(message: &Message) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&message.body).map_err(|e| format!("serialise inbound document: {e}"))
}

/// Pull the framework reject `code` + human-readable `message` out of a
/// serialised `trust-task-error` document, for logging. The *reason* a Trust
/// Task was refused lives in the error document's `payload` (not the HTTP
/// status), so surfacing it at the dispatch boundary is what makes a refusal
/// diagnosable. #539 made join refusals loud; #541 moved the reason into the
/// document body without teaching the log to read it back out — this restores
/// that visibility, now for every task the envelope carries. Returns `("<unparseable>", None)` if the bytes aren't a
/// recognisable error document.
fn error_doc_summary(body: &[u8]) -> (String, Option<String>) {
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(body) else {
        return ("<unparseable error document>".to_string(), None);
    };
    let code = doc
        .pointer("/payload/code")
        .and_then(|c| c.as_str())
        .unwrap_or("<unknown>")
        .to_string();
    let message = doc
        .pointer("/payload/message")
        .and_then(|m| m.as_str())
        .map(str::to_string);
    (code, message)
}

/// Any Trust Task carried in the DIDComm binding envelope.
///
/// The transport-neutral path: open carriage, name the proven sender, hand the
/// bytes to the spine, re-wrap the reply. It is the DIDComm twin of
/// [`handle_tsp`], and between them they are the whole of what a binding
/// adapter should be. It is also the **only** DIDComm path to the spine: the
/// per-verb, task-typed arms that predated it are retired (Keyring VTI-42).
///
/// # Only the *authenticated* sender
///
/// `auth_sender` is the authcrypt-proven DID; the plaintext `msg.from` is not
/// consulted. The retired manifest arm did consult it, for a public read — but
/// a *generic* arm cannot make that judgement per task, and defaulting to the
/// unproven value would hand every authenticated verb a spoofable caller. So
/// the context carries `None` when nothing was proven, and authorization fails
/// closed inside the handler that cares. A public read is unaffected: it never
/// looks.
async fn envelope_task_handler(
    msg: &Message,
    auth_sender: Option<String>,
    state: &AppState,
) -> Option<Reply> {
    let thid = msg.id.clone();
    let body = match inbound_doc_bytes(msg) {
        Ok(b) => b,
        Err(e) => return Some(problem_report(thid, codes::INTERNAL, e)),
    };
    let ctx = JoinAuthCtx {
        transport: JoinTransport::DIDComm,
        sender_did: auth_sender,
        // A transport proves a *sender*; it never checks the document's
        // proof. The spine fills this in where the specification
        // requires one.
        verified_signer: None,
    };
    let outcome = dispatch_trust_task_core(state, &ctx, &body).await;
    // A refusal answers with a `trust-task-error` and changes nothing, so
    // without this line it looks like the request "went nowhere" (#539). The
    // reason is in the error document's payload, not the status (#541).
    if !outcome.status.is_success() {
        let (code, reason) = error_doc_summary(&outcome.body);
        warn!(
            task = msg.body.get("type").and_then(|t| t.as_str()).unwrap_or("<none>"),
            thid = %thid,
            status = outcome.status.as_u16(),
            code = %code,
            reason = reason.as_deref().unwrap_or("<none>"),
            "enveloped Trust Task refused — trust-task-error returned"
        );
    }
    tt_didcomm_reply(outcome, thid)
}

pub(crate) fn parse_disposition(s: &str) -> Result<Disposition, String> {
    match s.to_ascii_lowercase().as_str() {
        "purge" => Ok(Disposition::Purge),
        "tombstone" => Ok(Disposition::Tombstone),
        "historical" => Ok(Disposition::Historical),
        "policydefault" => Ok(Disposition::PolicyDefault),
        other => Err(format!(
            "unknown disposition '{other}' (expected purge|tombstone|historical|policydefault)"
        )),
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::clock;
    use serde_json::json;
    use std::time::SystemTime;

    // ── vtc_key_ids ─────────────────────────────────────────────────

    /// The VTC holds one key to sign with and reads here what it is called: a
    /// document that marks it as revoked and lists another gives it no other
    /// name, under which peers would only see a wrong signature.
    #[tokio::test]
    async fn a_revoked_key_is_never_named_as_the_one_listed_next() {
        let did = "did:webvh:QmScid:vtc.example";
        let method = |fragment: &str, seed: u8| {
            let public = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key();
            json!({
                "id": format!("{did}#{fragment}"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": vta_sdk::did_key::ed25519_multibase_pubkey(public.as_bytes()),
            })
        };
        let mut held = method("key-0", 1);
        held["revoked"] = json!("2026-01-01T00:00:00Z");
        let document = json!({
            "id": did,
            "verificationMethod": [held, method("key-2", 2)],
            "authentication": [format!("{did}#key-0"), format!("{did}#key-2")],
        });
        let mut resolver = DIDCacheClient::new(
            affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
        )
        .await
        .unwrap();
        resolver
            .add_did_document(did, serde_json::from_value(document).unwrap())
            .await;
        let ids = vtc_key_ids(Some(&resolver), did, None).await.unwrap();
        assert_eq!(ids.authentication, format!("{did}#key-0"));
    }

    // ── run_inbound_loop ────────────────────────────────────────────

    fn placed(known: impl Fn(&str) -> bool + Send + Sync + 'static) -> Arc<PlacedInbox> {
        let known: Known = Arc::new(move |did| Box::pin(std::future::ready(known(&did))));
        PlacedInbox::new(InboundPlaces::default(), known)
    }

    fn frame(id: &str, sender: &str, protocol: Protocol) -> Inbound {
        Inbound::new(
            affinidi_messaging_core::ReceivedMessage {
                id: id.into(),
                sender: Some(sender.into()),
                recipient: "did:example:vtc".into(),
                payload: Vec::new(),
                protocol,
                verified: true,
                encrypted: true,
            },
            None,
            affinidi_messaging_core::InboundAck(id.into()),
        )
    }

    /// A burst of held refusals — handlers that, as a refused `auth/oob/prove`
    /// does, give their permit back (`inbound_slot::release`) and then hold
    /// their answer — does not stall the frames after them. DIDComm, so no
    /// per-sender ordering is involved.
    #[tokio::test]
    async fn held_refusals_do_not_block_other_inbound_frames() {
        let burst = vti_common::inbound_places::KNOWN.places + 8;
        let mut frames: Vec<Inbound> = (0..burst)
            .map(|i| {
                frame(
                    &format!("held-{i}"),
                    &format!("did:key:z{i}"),
                    Protocol::DIDComm,
                )
            })
            .collect();
        frames.push(frame("ordinary", "did:key:zOther", Protocol::DIDComm));
        let stream = futures_util::stream::iter(frames).chain(futures_util::stream::pending());
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (release_held, held) = watch::channel(false);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let done_tx = Arc::new(std::sync::Mutex::new(Some(done_tx)));

        let loop_task = tokio::spawn(async move {
            run_inbound_loop(
                Box::pin(stream),
                &mut shutdown_rx,
                placed(|_| true),
                move |inbound| {
                    let mut held = held.clone();
                    let done_tx = done_tx.clone();
                    async move {
                        if inbound.message.id == "ordinary" {
                            let _ = done_tx.lock().unwrap().take().unwrap().send(());
                        } else {
                            vti_common::inbound_slot::release();
                            let _ = held.changed().await;
                        }
                    }
                },
            )
            .await;
        });

        tokio::time::timeout(Duration::from_secs(5), done_rx)
            .await
            .expect("the frame after a burst of held refusals was handled at once")
            .unwrap();
        let _ = release_held.send(true);
        loop_task.abort();
    }

    /// A host whose answers are pending; `did(i)` names a different document on
    /// it each time. Counts the connections it took.
    struct PendingHost {
        port: u16,
        taken: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl PendingHost {
        async fn start() -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let taken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let count = taken.clone();
            tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((socket, _)) = listener.accept().await {
                    count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    held.push(socket);
                }
            });
            Self { port, taken }
        }

        fn did(&self, i: usize) -> String {
            format!("did:web:localhost%3A{}:d{i}", self.port)
        }

        fn taken(&self) -> usize {
            self.taken.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    /// A community whose resolver may reach [`PendingHost`].
    async fn community_reaching_localhost() -> crate::test_support::TestVtc {
        use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
        use affinidi_did_resolver_cache_sdk::network_resolvers::HostPolicy;
        let mut vtc = crate::test_support::TestVtc::builder()
            .vtc_did("did:example:vtc")
            .build()
            .await;
        vtc.state.did_resolver = Some(
            DIDCacheClient::new(
                DIDCacheConfigBuilder::default()
                    .with_host_policy(HostPolicy::AllowPrivate)
                    .build(),
            )
            .await
            .unwrap(),
        );
        vtc
    }

    /// `body` as the DIDComm message `typ` from `sender`.
    fn didcomm_frame(sender: &str, typ: &str, body: serde_json::Value) -> Inbound {
        let id = uuid::Uuid::new_v4().to_string();
        let mut frame = frame(&id, sender, Protocol::DIDComm);
        frame.message.payload = serde_json::to_vec(
            &Message::build(id, typ.to_string(), body)
                .from(sender.to_string())
                .to("did:example:vtc".to_string())
                .finalize(),
        )
        .unwrap();
        frame
    }

    /// A document whose proof names a key of `signer`.
    fn document_signed_by(signer: &str) -> serde_json::Value {
        let now = clock::secs(SystemTime::now());
        json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": "https://trusttasks.org/spec/vtc/auth/recognise/0.3",
            "issuer": signer,
            "recipient": "did:example:vtc",
            "issuedAt": now,
            "payload": { "presentation": {} },
            "proof": {
                "type": "DataIntegrityProof",
                "cryptosuite": "eddsa-jcs-2022",
                "created": now,
                "verificationMethod": format!("{signer}#key-0"),
                "proofPurpose": "assertionMethod",
                "proofValue": format!("z{}", "1".repeat(64)),
            },
        })
    }

    /// A member's message is handled while documents of senders the community
    /// does not know are being verified.
    #[tokio::test]
    async fn inbound_documents_being_verified_leave_room_for_a_member() {
        const DOCUMENTS: usize = vti_common::inbound_places::KNOWN.places;
        let vtc = community_reaching_localhost().await;
        let member = "did:key:zMember";
        crate::test_support::seed_acl(&vtc.state.acl_ks, member, crate::acl::VtcRole::Member).await;
        let host = PendingHost::start().await;

        let (frames_tx, mut frames) = tokio::sync::mpsc::unbounded_channel::<Inbound>();
        for i in 0..DOCUMENTS {
            let document = didcomm_frame(
                &format!("did:key:zUnknown{i}"),
                vti_common::capability_client::TRUST_TASK_ENVELOPE_TYPE,
                document_signed_by(&host.did(i)),
            );
            frames_tx.send(document).unwrap();
        }

        let state = vtc.state.clone();
        let (answered_tx, mut answered) = tokio::sync::mpsc::unbounded_channel();
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let stream = futures_util::stream::poll_fn(move |cx| frames.poll_recv(cx));
        let loop_task = tokio::spawn(async move {
            let asked = state.clone();
            let known: Known = Arc::new(move |sender| {
                let state = asked.clone();
                Box::pin(async move { is_known(&state, &Invited::default(), &sender).await })
            });
            let placed = PlacedInbox::new(InboundPlaces::default(), known);
            run_inbound_loop(Box::pin(stream), &mut shutdown_rx, placed, move |inbound| {
                let state = state.clone();
                let answered_tx = answered_tx.clone();
                async move {
                    let member_frame = inbound.message.sender.as_deref() == Some(member);
                    let _ = dispatch(inbound, &state).await;
                    if member_frame {
                        let _ = answered_tx.send(());
                    }
                }
            })
            .await;
        });

        // The member writes once a document is being looked up. Sent together
        // with the documents, its message can be answered before that.
        tokio::time::timeout(Duration::from_secs(60), async {
            while host.taken() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the documents reached a look-up");
        let started = std::time::Instant::now();
        frames_tx
            .send(didcomm_frame(member, TRUST_PING_TYPE, json!({})))
            .unwrap();

        // Longer than any of this takes, far shorter than one look-up's 20 s.
        let answer = tokio::time::timeout(Duration::from_secs(60), answered.recv()).await;
        println!(
            "member answered after {:?}; the host took {} connections",
            started.elapsed(),
            host.taken()
        );
        let in_time = started.elapsed() < Duration::from_secs(8);
        loop_task.abort();
        assert!(answer.is_ok() && in_time, "the member waited");
    }

    /// Who takes a place among the known: a member, someone invited, a peer
    /// that owes a reply and the community's VTA — and nobody by applying.
    #[tokio::test]
    async fn members_and_the_invited_are_known() {
        use crate::credentials::invitation_registry::{InvitationRecord, store_invitation};
        let vtc = crate::test_support::TestVtc::builder().build().await;
        let state = &vtc.state;
        crate::test_support::seed_acl(
            &state.acl_ks,
            "did:key:zMember",
            crate::acl::VtcRole::Member,
        )
        .await;
        let scid = format!("did:scid:vh:1:{}", "Q".repeat(46));
        crate::test_support::seed_acl(&state.acl_ks, &scid, crate::acl::VtcRole::Member).await;
        state.config.write().await.vta_did = Some("did:key:zVta".into());
        let _reply = state.pending_replies.register("r-1", "did:key:zRegistry");
        for (slot, who, until, revoked) in [
            (1, "did:key:zInvited", "2999-01-01T00:00:00Z", false),
            (2, "did:key:zRevoked", "2999-01-01T00:00:00Z", true),
            (3, "did:key:zLate", "2001-01-01T00:00:00Z", false),
        ] {
            let record = InvitationRecord {
                id: format!("urn:uuid:{slot}"),
                subject_did: who.into(),
                slot,
                role: None,
                issued_by: "did:key:zMember".into(),
                issued_at: SystemTime::now(),
                valid_until: Some(until.into()),
                revoked_at: revoked.then(SystemTime::now),
                credential: None,
                offer_code: None,
            };
            store_invitation(&state.invitations_ks, &record)
                .await
                .unwrap();
        }

        let invited = Invited::default();
        for (who, expected) in [
            ("did:key:zMember", true),
            ("did:key:zMember#zMember", true),
            (&format!("{scid}?src=example.com"), true),
            ("did:key:zVta", true),
            ("did:key:zRegistry", true),
            ("did:key:zInvited", true),
            ("did:key:zRevoked", false),
            ("did:key:zLate", false),
            ("did:key:zUnknown", false),
        ] {
            assert_eq!(is_known(state, &invited, who).await, expected, "{who}");
        }
    }

    /// The deadlock this loop had: a handler that waits on a frame arriving
    /// *after* its own — `git-ns/namespace/bind` from `cnm` waiting on the
    /// bridge's answer to the job it sent. Read and handled one at a time, the
    /// answer is never read until the handler gives up (30 s in production).
    /// Here the request waits for the answer without a timeout, so a serial
    /// loop hangs the test and a concurrent one completes it at once.
    #[tokio::test]
    async fn a_handler_waiting_on_a_later_frame_is_not_waiting_on_itself() {
        let (answered_tx, answered_rx) = tokio::sync::oneshot::channel::<()>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let answered_tx = Arc::new(std::sync::Mutex::new(Some(answered_tx)));
        let answered_rx = Arc::new(std::sync::Mutex::new(Some(answered_rx)));
        let done_tx = Arc::new(std::sync::Mutex::new(Some(done_tx)));

        // The member's request over TSP, then the bridge's reply over TSP.
        let stream = futures_util::stream::iter(vec![
            frame("request", "did:key:zMember", Protocol::TSP),
            frame("reply", "did:webvh:bridge", Protocol::TSP),
        ])
        .chain(futures_util::stream::pending());
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let loop_task = tokio::spawn(async move {
            run_inbound_loop(
                Box::pin(stream),
                &mut shutdown_rx,
                placed(|_| true),
                move |inbound| {
                    let answered_tx = answered_tx.clone();
                    let answered_rx = answered_rx.clone();
                    let done_tx = done_tx.clone();
                    async move {
                        if inbound.message.id == "request" {
                            let rx = answered_rx.lock().unwrap().take().unwrap();
                            rx.await.unwrap();
                            let _ = done_tx.lock().unwrap().take().unwrap().send(());
                        } else {
                            let _ = answered_tx.lock().unwrap().take().unwrap().send(());
                        }
                    }
                },
            )
            .await;
        });

        tokio::time::timeout(Duration::from_secs(5), done_rx)
            .await
            .expect("the request completed once its later reply was read")
            .unwrap();
        loop_task.abort();
    }

    /// A TSP relationship-control frame is a barrier for its sender's later
    /// traffic (Keyring VTI-43), and that survives handling concurrently: the
    /// application frame from the same sender is not handled until the invite's
    /// handler has finished.
    #[tokio::test]
    async fn a_relationship_frame_is_handled_before_its_senders_later_traffic() {
        let invite = frame("invite", "did:key:zPeer", Protocol::TSP).with_kind(
            InboundKind::RelationshipControl {
                request: affinidi_messaging_core::RelationshipRequest::Invite,
                thread_digest: [0; 32],
                reply_expected: false,
                introduces: None,
            },
        );
        let stream =
            futures_util::stream::iter(vec![invite, frame("task", "did:key:zPeer", Protocol::TSP)])
                .chain(futures_util::stream::pending());
        let order = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let (done_tx, done_rx) = tokio::sync::mpsc::channel::<()>(2);
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let seen = order.clone();
        let loop_task = tokio::spawn(async move {
            run_inbound_loop(
                Box::pin(stream),
                &mut shutdown_rx,
                placed(|_| true),
                move |inbound| {
                    let seen = seen.clone();
                    let done_tx = done_tx.clone();
                    async move {
                        if inbound.message.id == "invite" {
                            // The accept resolves and POSTs before it is done.
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        seen.lock().unwrap().push(inbound.message.id.clone());
                        let _ = done_tx.send(()).await;
                    }
                },
            )
            .await;
        });

        let mut done_rx = done_rx;
        for _ in 0..2 {
            tokio::time::timeout(Duration::from_secs(5), done_rx.recv())
                .await
                .expect("both frames handled");
        }
        loop_task.abort();
        assert_eq!(*order.lock().unwrap(), vec!["invite", "task"]);
    }

    fn inbox(
        message_count: u32,
        longest_waited_seconds: Option<u64>,
    ) -> vti_common::inbox::InboxStatus {
        vti_common::inbox::InboxStatus::from(
            &affinidi_tdk::messaging::protocols::message_pickup::MessagePickupStatusReply {
                message_count,
                longest_waited_seconds,
                live_delivery: true,
                ..Default::default()
            },
        )
    }

    /// VTI-50: a message that has sat in the inbox longer than a live push
    /// takes was missed, and the VTC asks for redelivery; an empty inbox, or
    /// one whose messages are still in flight on the live stream, is left alone.
    #[test]
    fn vti_50_only_a_message_live_delivery_missed_triggers_catch_up() {
        use vti_common::inbox::STALE_AFTER_SECS;
        assert!(!inbox(0, None).needs_catch_up(), "empty inbox");
        assert!(
            !inbox(1, Some(STALE_AFTER_SECS - 1)).needs_catch_up(),
            "a message just pushed is still being acked"
        );
        assert!(inbox(1, Some(STALE_AFTER_SECS)).needs_catch_up());
        assert!(inbox(3, Some(600)).needs_catch_up());
        assert!(
            inbox(1, None).needs_catch_up(),
            "a mediator that reports no ages still gets a redelivery"
        );
    }

    /// VTI-51: failed connects back off exponentially to a cap, and never
    /// overflow however long the mediator stays down.
    #[test]
    fn vti_51_connect_backoff_grows_to_its_cap() {
        assert_eq!(connect_backoff_ceiling(0), CONNECT_RETRY_BASE);
        assert_eq!(connect_backoff_ceiling(1), CONNECT_RETRY_BASE * 2);
        assert_eq!(connect_backoff_ceiling(10), CONNECT_RETRY_CAP);
        assert_eq!(connect_backoff_ceiling(u32::MAX), CONNECT_RETRY_CAP);
        for attempt in [0, 3, 40] {
            assert!(connect_backoff(attempt) <= connect_backoff_ceiling(attempt));
        }
    }

    /// The check runs often enough that a missed message with a 300 s expiry
    /// (the shortest seen in the field) is collected with time to spare.
    #[test]
    fn vti_50_catch_up_runs_well_inside_a_short_message_expiry() {
        let worst_case =
            vti_common::inbox::CHECK_INTERVAL.as_secs() + vti_common::inbox::STALE_AFTER_SECS;
        assert!(worst_case * 3 <= 300, "worst-case catch-up {worst_case}s");
    }

    /// A `#response` must be recognised as a reply in **both** TSP wire
    /// shapes: bare (what this workspace sends) and wrapped in the
    /// `trust-tasks-tsp` binding envelope (what the trust registry sends).
    /// Miss either and the reply falls through to the request dispatcher,
    /// which answers it with an unsupported-type error while the caller waits
    /// out its whole timeout.
    #[cfg(feature = "tsp")]
    #[test]
    fn a_tsp_reply_is_recognised_bare_and_enveloped() {
        let doc = json!({
            "id": "urn:uuid:reply",
            "type": "https://trusttasks.org/spec/registry/record/put/0.3#response",
            "issuedAt": clock::secs(SystemTime::now()),
            "threadId": "urn:uuid:request",
            "payload": { "ok": true, "created": true },
        });
        let bare = serde_json::to_vec(&doc).unwrap();
        assert_eq!(
            tsp_reply_document(&bare).and_then(|(d, _)| d.thread_id),
            Some("urn:uuid:request".to_string()),
        );

        let enveloped = serde_json::to_vec(&json!({
            "type": "https://trusttasks.org/binding/tsp/0.1/envelope",
            "document": doc,
        }))
        .unwrap();
        assert_eq!(
            tsp_reply_document(&enveloped).and_then(|(d, _)| d.thread_id),
            Some("urn:uuid:request".to_string()),
        );
    }

    /// The demux must divert replies and nothing else. A request — no
    /// `threadId`, not a `#response` — has to reach the dispatcher, or every
    /// inbound TSP Trust Task is silently dropped.
    #[cfg(feature = "tsp")]
    #[test]
    fn an_inbound_request_is_not_mistaken_for_a_reply() {
        // A published request URI, deliberately: binding a `trusttasks.org/spec/`
        // literal asserts the registry serves that task, and the canonical-task
        // census checks every one of them — including the ones in tests.
        let request = serde_json::to_vec(&json!({
            "id": "urn:uuid:req",
            "type": "https://trusttasks.org/spec/registry/record/query/0.3",
            "issuedAt": clock::secs(SystemTime::now()),
            "payload": {},
        }))
        .unwrap();
        assert!(tsp_reply_document(&request).is_none());

        // A `#response` without a thread to correlate on is not actionable
        // either — completing a waiter needs the thread id.
        let unthreaded = serde_json::to_vec(&json!({
            "id": "urn:uuid:resp",
            "type": "https://trusttasks.org/spec/registry/record/put/0.3#response",
            "issuedAt": clock::secs(SystemTime::now()),
            "payload": { "ok": true },
        }))
        .unwrap();
        assert!(tsp_reply_document(&unthreaded).is_none());
    }

    /// A `trust-task-error` is how the registry says "permission denied", and
    /// it is a reply like any other: the waiter must be completed so the caller
    /// classifies it, rather than left to time out as though nothing answered.
    #[cfg(feature = "tsp")]
    #[test]
    fn an_error_document_counts_as_a_reply() {
        // Version taken from the emitter, not named here — see `error_doc` in
        // `registry::messaging`. `tests/registry_didcomm.rs` covers acceptance
        // of an older error document on purpose.
        let error = serde_json::to_vec(&json!({
            "id": "urn:uuid:err",
            "type": crate::trust_tasks::helpers::framework_error_type_uri().to_string(),
            "issuedAt": clock::secs(SystemTime::now()),
            "threadId": "urn:uuid:request",
            "payload": { "code": "permissionDenied" },
        }))
        .unwrap();
        assert!(tsp_reply_document(&error).is_some());
    }

    #[test]
    fn problem_report_details_extracts_code_comment_and_args() {
        let (code, comment, args) = problem_report_details(&json!({
            "code": "e.p.xfer.cant-use-endpoint",
            "comment": "Unable to use the {1} endpoint for {2}.",
            "args": ["https://x.example/finance", "did:example:1234"],
        }));
        assert_eq!(code, "e.p.xfer.cant-use-endpoint");
        assert_eq!(comment, "Unable to use the {1} endpoint for {2}.");
        assert_eq!(args, "https://x.example/finance, did:example:1234");
    }

    #[test]
    fn problem_report_details_marks_missing_fields() {
        let (code, comment, args) = problem_report_details(&json!({}));
        assert_eq!(code, "<none>");
        assert_eq!(comment, "<none>");
        assert_eq!(args, "<none>");
    }

    /// #1949: a `#response` whose waiter is gone — failed by the messaging
    /// SDK's websocket reconnect — is dropped, not dispatched. Dispatched, it
    /// was answered with an `unsupportedType` error every 12 minutes, which
    /// the mediator then refused to deliver.
    #[tokio::test]
    async fn an_enveloped_reply_with_no_waiter_is_dropped_not_answered() {
        let vtc = crate::test_support::build_test_vtc().await;
        let msg = Message::build(
            "urn:uuid:stray".to_string(),
            vti_common::capability_client::TRUST_TASK_ENVELOPE_TYPE.to_string(),
            json!({
                "id": "urn:uuid:stray-doc",
                "type": "https://trusttasks.org/spec/messaging/message/status/0.2#response",
                "threadId": "urn:uuid:long-gone",
                "payload": {}
            }),
        )
        .finalize();
        let mut inbound = frame("stray", "did:webvh:mediator", Protocol::DIDComm);
        inbound.message.payload = serde_json::to_vec(&msg).unwrap();
        assert!(dispatch(inbound, &vtc.state).await.is_none());
    }

    /// The request log names the task an envelope carries, so a member's
    /// profile ask and its git-ns view can be told apart in the log.
    #[test]
    fn the_request_log_names_the_enveloped_task() {
        const VIEW: &str = "https://trusttasks.org/spec/git-ns/view/0.7";
        let enveloped = Message::build(
            "m1".to_string(),
            vti_common::capability_client::TRUST_TASK_ENVELOPE_TYPE.to_string(),
            serde_json::json!({ "type": VIEW, "id": "urn:uuid:q" }),
        )
        .finalize();
        assert_eq!(request_task_type(&enveloped).as_deref(), Some(VIEW));

        let ping = Message::build(
            "m2".to_string(),
            "https://didcomm.org/trust-ping/2.0/ping".to_string(),
            serde_json::json!({ "type": VIEW }),
        )
        .finalize();
        assert_eq!(
            request_task_type(&ping),
            None,
            "only an envelope carries a task"
        );
    }

    #[test]
    fn problem_report_body_is_code_and_comment() {
        // The body shape must match `vta_sdk::protocols::extract_problem_report`.
        let body = problem_report_body(codes::BAD_REQUEST, "malformed body");
        let (code, comment) = vta_sdk::protocols::extract_problem_report(&body);
        assert_eq!(code, codes::BAD_REQUEST);
        assert_eq!(comment, "malformed body");
    }
}

/// The TSP receive-side authorization gate.
///
/// `dispatch_trust_task_core` authorises on whatever [`tsp_sender`] returns, so a
/// wrong answer here is an authorization bug. These pin both directions without a
/// mediator socket.
#[cfg(all(test, feature = "tsp"))]
mod tsp_sender_tests {
    use super::tsp_sender;
    use affinidi_messaging_core::{Protocol, ReceivedMessage};

    const SENDER: &str = "did:key:z6MkTspSenderUnderTest";

    fn frame(sender: Option<&str>, verified: bool) -> ReceivedMessage {
        ReceivedMessage {
            id: "urn:uuid:test".to_string(),
            sender: sender.map(str::to_string),
            recipient: "did:key:z6MkVtcUnderTest".to_string(),
            payload: b"{}".to_vec(),
            protocol: Protocol::TSP,
            verified,
            encrypted: true,
        }
    }

    #[test]
    fn a_verified_sender_is_the_proven_caller() {
        assert_eq!(
            tsp_sender(&frame(Some(SENDER), true)).as_deref(),
            Some(SENDER)
        );
    }

    /// The one that matters: a sender the TSP stack did **not** authenticate must
    /// not reach the spine as a proven caller. Accepting it would authorize a
    /// forged identity.
    #[test]
    fn an_unverified_sender_is_refused() {
        assert_eq!(tsp_sender(&frame(Some(SENDER), false)), None);
    }

    /// No sender at all — an anonymous frame. TSP has no public-read handler, so
    /// there is nothing this could legitimately be.
    #[test]
    fn an_anonymous_frame_is_refused() {
        assert_eq!(tsp_sender(&frame(None, true)), None);
        assert_eq!(tsp_sender(&frame(None, false)), None);
    }
}
