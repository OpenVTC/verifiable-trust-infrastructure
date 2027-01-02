//! The one place this service packs a Trust Task for the wire.
//!
//! # Why a seam, when the code it replaces was short
//!
//! It was short *twice*. `registry::messaging::send_didcomm` and
//! `hooks::writer::send_envelope` were byte-identical apart from the error type
//! they mapped into — same envelope, same `pack_encrypted` arguments, same
//! `Delivery::BestEffort`, same four failure strings. A third caller would have
//! been a third copy, and the copies are not merely wasteful: each one is a
//! place where the envelope `type` could be got wrong, and getting it wrong
//! fails *silently* (a conformant peer cannot distinguish "not an envelope" from
//! "not addressed to me", so it drops the message and answers nothing).
//!
//! `vta-service` reached this conclusion first, and its `operations::outbound`
//! module header says what this one is repeating: "`room_host` hand-rolled REST,
//! `webvh_didcomm` hand-rolled DIDComm, and the TSP path hand-rolled its own
//! carriage — three carriages for one wire contract, and a fourth service would
//! have been a fourth."
//!
//! # What this is not, yet
//!
//! Not transport *selection*. `vta-service`'s seam picks a protocol by
//! intersecting `Protocol::PREFERENCE_ORDER` with what the peer advertises; here
//! the two callers still choose (the registry client selects, the hook writer is
//! DIDComm by construction). Selection is the next step and belongs on top of
//! this, not mixed into it — this change is about there being one packer, which
//! is the precondition.

use affinidi_messaging_delivery::Delivery;
use affinidi_messaging_didcomm::Message;
use serde_json::Value;
use trust_tasks_rs::TrustTask;
use uuid::Uuid;
use vti_common::capability_client::TRUST_TASK_ENVELOPE_TYPE;

use crate::messaging::VtcMessaging;

/// What can go wrong putting a document on the wire.
///
/// Deliberately three variants and not this service's richer error types: a
/// caller knows whether its own failure is transient, and mapping one of these
/// into that is a line. Returning `RegistryError` from here would have made the
/// hook writer depend on the registry's vocabulary for no reason.
#[derive(Debug)]
pub(crate) enum OutboundError {
    /// The document would not serialise. Not retriable: it will not serialise
    /// next time either.
    Serialise(String),
    /// The envelope would not encrypt to the recipient — an unresolvable DID,
    /// or no key agreement in its document.
    Pack(String),
    /// The delivery layer would not accept it.
    Send(String),
}

impl std::fmt::Display for OutboundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Serialise(e) => write!(f, "serialise envelope body: {e}"),
            Self::Pack(e) => write!(f, "pack failed: {e}"),
            Self::Send(e) => write!(f, "send failed: {e}"),
        }
    }
}

/// Pack `doc` in the DIDComm **binding envelope** and hand it to the delivery
/// layer, addressed to `recipient_did`.
///
/// `Delivery::BestEffort`: every current caller owns its own durability (the
/// hook queue retries, the registry client correlates a reply and gives up on a
/// timeout). A caller needing `Guaranteed` should say so through an argument
/// rather than by writing a second copy of this.
///
/// # The envelope type is not a parameter
///
/// It is `TRUST_TASK_ENVELOPE_TYPE` and nothing else. A caller cannot pass a
/// message type, so the mistake that motivates this module — typing a message
/// with the *task* URI instead of the binding's — is unrepresentable here rather
/// than merely avoided. `thid` is the document's own id, which is what a reply
/// threads on.
pub(crate) async fn send_trust_task_didcomm(
    messaging: &VtcMessaging,
    recipient_did: &str,
    doc: &TrustTask<Value>,
) -> Result<(), OutboundError> {
    let body = serde_json::to_value(doc).map_err(|e| OutboundError::Serialise(e.to_string()))?;
    let envelope = Message::build(
        format!("urn:uuid:{}", Uuid::new_v4()),
        TRUST_TASK_ENVELOPE_TYPE.to_string(),
        body,
    )
    .from(messaging.vtc_did.clone())
    .to(recipient_did.to_string())
    .thid(doc.id.clone())
    .finalize();

    let packed = vti_common::didcomm_pack::pack_authcrypt(
        &messaging.atm,
        &envelope,
        recipient_did,
        &messaging.vtc_did,
    )
    .await
    .map_err(|e| OutboundError::Pack(e.to_string()))?;

    messaging
        .service
        .send(recipient_did, packed.into_bytes(), Delivery::BestEffort)
        .await
        .map_err(|e| OutboundError::Send(e.to_string()))?;
    Ok(())
}

/// A peer reached by DID over messaging, one signed Trust Task at a time: the
/// transport chosen from its DID document, the document signed by this VTC, and
/// its correlated reply awaited.
///
/// This is the selection the module header names as the next step, for the
/// callers that address a peer only by DID and need nothing else of it: the git
/// bridge and the community's VTA. The trust-registry client keeps its own,
/// which also records what each selection saw for its diagnostics page and has
/// a REST arm.
///
/// A reply is released to the waiter only when the peer's own proof on it
/// verifies (`PendingReplies::complete_verified`), so what comes back here was
/// signed by the DID it was sent to. A send returning `Ok` means accepted
/// locally (R1.1); the call is complete when that reply arrives. No reply in the
/// window is [`PeerError::Transient`]: the caller owns any retry.
#[derive(Clone)]
pub(crate) struct PeerTasks {
    pub(crate) didcomm: std::sync::Arc<tokio::sync::OnceCell<std::sync::Arc<VtcMessaging>>>,
    pub(crate) signer: Option<std::sync::Arc<crate::credentials::LocalSigner>>,
    pub(crate) replies: crate::hooks::PendingReplies,
    pub(crate) resolver: Option<affinidi_did_resolver_cache_sdk::DIDCacheClient>,
}

/// Why a [`PeerTasks::exchange`] produced no reply.
#[derive(Debug, Clone)]
pub enum PeerError {
    /// Worth another attempt: messaging not up, no reply in the window, a send
    /// that failed below the Trust Task layer.
    Transient(String),
    /// No transport in common with the peer. Not retried: it changes only when
    /// one side advertises another.
    NoMatchingProtocol(String),
}

impl std::fmt::Display for PeerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transient(m) | Self::NoMatchingProtocol(m) => f.write_str(m),
        }
    }
}

impl PeerTasks {
    /// Which transport reaches `peer_did`: the highest-preference one both of us
    /// advertise, matched on service type. Over messaging only; a peer that
    /// speaks only REST has nothing in common with this client, which is said
    /// rather than guessed around.
    pub(crate) async fn select(
        &self,
        peer_did: &str,
    ) -> Result<vta_sdk::protocol::matching::ProtocolMatch, PeerError> {
        use vta_sdk::protocol::matching::{ServiceCapabilities, select_protocol};
        let resolver = self.resolver.as_ref().ok_or_else(|| {
            PeerError::Transient(
                "no DID resolver configured — cannot read the peer's advertised transports".into(),
            )
        })?;
        let resolved = resolver
            .resolve(peer_did)
            .await
            .map_err(|e| PeerError::Transient(format!("could not resolve {peer_did}: {e}")))?;
        let doc = serde_json::to_value(&resolved.doc)
            .map_err(|e| PeerError::Transient(format!("unreadable DID document: {e}")))?;
        let theirs = ServiceCapabilities::from_did_document(&doc);
        let up = self.didcomm.get().is_some();
        let ours = ServiceCapabilities {
            tsp: (up && cfg!(feature = "tsp")).then(|| peer_did.to_string()),
            didcomm: up.then(|| peer_did.to_string()),
            rest: None,
        };
        if ours.advertised().is_empty() {
            return Err(PeerError::Transient(
                "VTC messaging is not running yet".into(),
            ));
        }
        select_protocol(&ours, &theirs, peer_did)
            .map_err(|e| PeerError::NoMatchingProtocol(e.to_string()))
    }

    /// Sign one **one-way** document of `type_uri` to `peer_did` and hand it to the
    /// delivery layer over the transport [`Self::select`] chooses. No reply is awaited and
    /// none is expected; `Ok` means accepted locally (R1.1), and a caller that needs more
    /// owns that. Used for signals that have no `#response` (`rooms/changed/0.1`).
    pub(crate) async fn send_one_way(
        &self,
        peer_did: &str,
        type_uri: &str,
        payload: &Value,
    ) -> Result<(), PeerError> {
        let messaging = self
            .didcomm
            .get()
            .ok_or_else(|| PeerError::Transient("VTC messaging is not running yet".into()))?;
        let signer = self
            .signer
            .as_ref()
            .ok_or_else(|| PeerError::Transient("this VTC has no signing key yet".into()))?;
        let matched = self.select(peer_did).await?;
        let doc = self
            .signed_document(messaging, signer, peer_did, type_uri, payload)
            .await?;
        Self::put_on_wire(messaging, &matched, peer_did, &doc).await
    }

    /// A document of `type_uri` from this VTC to `peer_did`, signed under the operational
    /// key for `authentication`.
    async fn signed_document(
        &self,
        messaging: &VtcMessaging,
        signer: &crate::credentials::LocalSigner,
        peer_did: &str,
        type_uri: &str,
        payload: &Value,
    ) -> Result<TrustTask<Value>, PeerError> {
        let doc = vti_common::capability_client::build_document(
            &messaging.vtc_did,
            peer_did,
            type_uri,
            payload.clone(),
        );
        let mut value = serde_json::to_value(&doc)
            .map_err(|e| PeerError::Transient(format!("serialise document: {e}")))?;
        signer
            .sign_operational_doc(&mut value)
            .await
            .map_err(|e| PeerError::Transient(format!("sign document: {e}")))?;
        serde_json::from_value(value)
            .map_err(|e| PeerError::Transient(format!("reparse signed document: {e}")))
    }

    /// A signed document of `type_uri` to `peer_did`, not sent: for a caller that keeps a
    /// request before it is first sent, to send the very same one again
    /// ([`Self::exchange_signed`]).
    pub(crate) async fn sign(
        &self,
        peer_did: &str,
        type_uri: &str,
        payload: &Value,
    ) -> Result<TrustTask<Value>, PeerError> {
        let (messaging, signer) = self.ready()?;
        self.signed_document(messaging, signer, peer_did, type_uri, payload)
            .await
    }

    /// This VTC's messaging and signing key, once it has both.
    fn ready(
        &self,
    ) -> Result<
        (
            &std::sync::Arc<VtcMessaging>,
            &std::sync::Arc<crate::credentials::LocalSigner>,
        ),
        PeerError,
    > {
        let messaging = self
            .didcomm
            .get()
            .ok_or_else(|| PeerError::Transient("VTC messaging is not running yet".into()))?;
        let signer = self
            .signer
            .as_ref()
            .ok_or_else(|| PeerError::Transient("this VTC has no signing key yet".into()))?;
        Ok((messaging, signer))
    }

    /// Hand `doc` to the delivery layer over `matched`.
    async fn put_on_wire(
        messaging: &VtcMessaging,
        matched: &vta_sdk::protocol::matching::ProtocolMatch,
        peer_did: &str,
        doc: &TrustTask<Value>,
    ) -> Result<(), PeerError> {
        use vta_sdk::protocol::matching::Protocol;
        match matched.protocol {
            #[cfg(feature = "tsp")]
            Protocol::Tsp => {
                let body =
                    seal_trust_task_tsp(doc).map_err(|e| PeerError::Transient(e.to_string()))?;
                // `peer_endpoint` is the peer's TSP mediator; a peer on another
                // mediator is reached through it (VTI-56).
                vti_common::tsp_route::send_reestablishing(
                    &messaging.atm,
                    &messaging.profile,
                    &messaging.mediator_did,
                    peer_did,
                    Some(matched.peer_endpoint.as_str()),
                    &body,
                )
                .await
                .map(|_| ())
                .map_err(|e| PeerError::Transient(format!("TSP send failed: {e}")))
            }
            Protocol::Didcomm => send_trust_task_didcomm(messaging, peer_did, doc)
                .await
                .map_err(|e| PeerError::Transient(e.to_string())),
            _ => Err(PeerError::NoMatchingProtocol(format!(
                "{peer_did} can be reached by no transport this VTC speaks"
            ))),
        }
    }

    /// Sign one document of `type_uri` to `peer_did`, send it, and await the
    /// peer's signed reply: all of it within `timeout` (VTI-TRN-050). See
    /// [`Self::exchange_by`].
    pub(crate) async fn exchange(
        &self,
        peer_did: &str,
        type_uri: &str,
        payload: &Value,
        timeout: std::time::Duration,
    ) -> Result<TrustTask<Value>, PeerError> {
        self.exchange_by(
            peer_did,
            type_uri,
            payload,
            tokio::time::Instant::now() + timeout,
        )
        .await
    }

    /// Sign one document of `type_uri` to `peer_did`, send it, and await the
    /// peer's signed reply, finishing by `deadline` (VTI-TRN-050).
    ///
    /// Every stage is held to the deadline. Choosing the transport and signing
    /// first: a deadline spent there sends nothing ("not sent"). Then the
    /// send. A DIDComm send is bounded by the SDK's own 30 s
    /// `SEND_CONFIRM_TIMEOUT`, longer than most deadlines, and is built to be
    /// cut off; what has no bound of its own is the TSP leg's `authenticate`
    /// and `post_tsp_inbound` retries, and the peer resolution
    /// `pack_encrypted` does — so a half-dead mediator or a slow resolver
    /// would otherwise hold the caller far past the deadline. A send cut off
    /// at the deadline may have been handed over, so it is
    /// [`PeerError::Transient`] like a lost reply, and it returns at once:
    /// the reply wait and its D4 relationship reset do not run. That is
    /// harmless: the reset answers a frame the peer silently dropped, and a
    /// send that never finished says nothing about the peer's half — the
    /// stall was ours or the mediator's. If the peer did lose it, the next
    /// exchange whose frame goes out and meets silence makes the reset. Once
    /// the frame is out, the reply wait gets whatever is left, so its timeout
    /// path always runs: the waiter is abandoned and, over TSP, the
    /// relationship is reset. That reset is local bookkeeping and may finish
    /// a moment past the deadline. Every timeout after signing is
    /// [`PeerError::Transient`], which callers read as "the peer may have acted"
    /// (`AttestFailure::may_have_signed`); the "not sent" case is too, which
    /// over-reports and never under-reports.
    ///
    /// The waiter is also abandoned if this future is dropped mid-wait
    /// ([`crate::hooks::PendingReplies::register_guarded`]).
    pub(crate) async fn exchange_by(
        &self,
        peer_did: &str,
        type_uri: &str,
        payload: &Value,
        deadline: tokio::time::Instant,
    ) -> Result<TrustTask<Value>, PeerError> {
        let (messaging, signer) = self.ready()?;
        self.exchange_prepared(messaging, peer_did, deadline, async {
            self.signed_document(messaging, signer, peer_did, type_uri, payload)
                .await
        })
        .await
    }

    /// Send `doc`, which [`Self::sign`] made to `peer_did`, exactly as it is, and await the
    /// peer's signed reply, all within `timeout`. As [`Self::exchange_by`] otherwise.
    pub(crate) async fn exchange_signed(
        &self,
        peer_did: &str,
        doc: &TrustTask<Value>,
        timeout: std::time::Duration,
    ) -> Result<TrustTask<Value>, PeerError> {
        let (messaging, _) = self.ready()?;
        let deadline = tokio::time::Instant::now() + timeout;
        self.exchange_prepared(messaging, peer_did, deadline, async { Ok(doc.clone()) })
            .await
    }

    /// [`Self::exchange_by`] over the document `prepare` gives, once a transport is chosen.
    async fn exchange_prepared(
        &self,
        messaging: &std::sync::Arc<VtcMessaging>,
        peer_did: &str,
        deadline: tokio::time::Instant,
        prepare: impl Future<Output = Result<TrustTask<Value>, PeerError>>,
    ) -> Result<TrustTask<Value>, PeerError> {
        #[cfg(feature = "tsp")]
        use vta_sdk::protocol::matching::Protocol;
        let started = tokio::time::Instant::now();
        let budget = deadline.saturating_duration_since(started);
        let not_sent = || {
            PeerError::Transient(format!(
                "not sent to {peer_did}: the {}s deadline was spent before sending",
                budget.as_secs()
            ))
        };
        let unanswered = || {
            PeerError::Transient(format!(
                "no reply from {peer_did} within {}s",
                budget.as_secs()
            ))
        };
        let (matched, doc) = tokio::time::timeout_at(deadline, async {
            let matched = self.select(peer_did).await?;
            Ok::<_, PeerError>((matched, prepare.await?))
        })
        .await
        .map_err(|_| not_sent())??;
        // Selection and signing may finish without yielding, so a timer alone
        // would not notice a deadline already spent: nothing goes out then.
        if tokio::time::Instant::now() >= deadline {
            return Err(not_sent());
        }

        // Registered before sending: a reply can land while the send returns.
        // The guard abandons the waiter on every way out of this function,
        // cancellation included.
        let (receiver, _waiter) = self.replies.register_guarded(&doc.id, peer_did);
        tokio::time::timeout_at(
            deadline,
            Self::put_on_wire(messaging, &matched, peer_did, &doc),
        )
        .await
        .map_err(|_| {
            PeerError::Transient(format!(
                "the send to {peer_did} did not finish within {}s",
                budget.as_secs()
            ))
        })??;
        match tokio::time::timeout_at(deadline, receiver).await {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(_)) => Err(PeerError::Transient("reply channel closed".into())),
            Err(_) => {
                // D4 (`tsp-relationship-recovery.md`): a peer that holds no
                // relationship with us — a fresh or reset store after a
                // restart — drops our frame silently (TSP §7.2.2), which looks
                // exactly like a lost round-trip. Our durable "related" half
                // would then never re-invite and every exchange would time out
                // for good (a ballot box restarted under a live VTC did exactly
                // this). Reset our half so the caller's next attempt goes
                // through `send_reestablishing` and re-forms the relationship
                // first. Safe on a false positive: if the peer kept its half,
                // the fresh invite reconciles. Repair only — never resend here;
                // the caller's backoff stays the one retry owner.
                #[cfg(feature = "tsp")]
                if matched.protocol == Protocol::Tsp
                    && let Err(e) = messaging
                        .atm
                        .tsp()
                        .reset_relationship(&messaging.profile, peer_did)
                        .await
                {
                    tracing::warn!(
                        peer = %peer_did,
                        error = %e,
                        "could not reset the TSP relationship after a reply timeout",
                    );
                }
                Err(unanswered())
            }
        }
    }
}

/// Seal `doc` in the **TSP** binding envelope, ready to route.
///
/// Returns the bytes rather than sending them: a TSP send needs the hop list,
/// which is the caller's (it knows the peer's advertised mediator). The part
/// worth sharing is the carriage, and that is all this does.
///
/// # Why this is not a local `json!`
///
/// It was. `registry::messaging` mirrored `trust_tasks_tsp::ENVELOPE_TYPE` as a
/// local `const` and built the wrapper by hand, with a test pinning the string —
/// but the test compared a literal to a literal, so it could not detect the
/// upstream drift it was written to catch. `vta_sdk::tsp_binding` is the
/// workspace's one implementation, its constant comes from the binding crate,
/// and it serialises the document bytes without reparsing them (which is the
/// only step in the path that could change what was signed).
#[cfg(feature = "tsp")]
pub(crate) fn seal_trust_task_tsp(doc: &TrustTask<Value>) -> Result<Vec<u8>, OutboundError> {
    let document = serde_json::to_vec(doc).map_err(|e| OutboundError::Serialise(e.to_string()))?;
    Ok(vta_sdk::tsp_binding::wrap_envelope(&document))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A transport that is never asked to carry anything: [`PeerTasks::select`]
    /// reads only that messaging is up.
    struct Idle(tokio::sync::watch::Sender<affinidi_messaging_core::transport::ConnState>);

    #[async_trait::async_trait]
    impl affinidi_messaging_core::transport::MessageTransport for Idle {
        fn kind(&self) -> affinidi_messaging_core::transport::TransportKind {
            affinidi_messaging_core::transport::TransportKind::Didcomm
        }
        async fn send(
            &self,
            _dest: &str,
            _packed: Vec<u8>,
        ) -> Result<
            affinidi_messaging_core::transport::SendReceipt,
            affinidi_messaging_core::MessagingError,
        > {
            unreachable!("select sends nothing")
        }
        fn connection_state(
            &self,
        ) -> tokio::sync::watch::Receiver<affinidi_messaging_core::transport::ConnState> {
            self.0.subscribe()
        }
        fn inbound(
            &self,
        ) -> futures_util::stream::BoxStream<'static, affinidi_messaging_core::transport::Inbound>
        {
            Box::pin(futures_util::stream::empty())
        }
        async fn ack(
            &self,
            _ack: affinidi_messaging_core::transport::InboundAck,
        ) -> Result<(), affinidi_messaging_core::MessagingError> {
            Ok(())
        }
    }

    /// VTI-KEY-003 / VTI-KEY-001, and VTI-KEY-008 withdrawn: every node
    /// resolves did:webs, so a did:webs VTC selects a transport toward a peer
    /// whose document declares nothing (no `resolvedMethods`), exactly as a
    /// did:webvh VTC does.
    #[tokio::test]
    async fn vti_key_003_a_did_webs_vtc_selects_toward_a_peer_that_declares_nothing() {
        use affinidi_tdk::dids::{
            DID, OneOrMany, PeerKeyRole, PeerService, PeerServiceEndpoint, PeerServiceEndpointLong,
        };
        use vta_sdk::protocol::matching::Protocol;

        let (peer, _) = DID::generate_did_peer_with_services(
            vec![(
                PeerKeyRole::Verification,
                affinidi_tdk::dids::KeyType::Ed25519,
            )],
            Some(vec![PeerService {
                type_: "dm".into(),
                endpoint: PeerServiceEndpoint::Long(OneOrMany::One(PeerServiceEndpointLong {
                    uri: "did:web:mediator.example".into(),
                    accept: vec![],
                    routing_keys: vec![],
                })),
                id: None,
            }]),
        )
        .expect("mint the peer");
        let resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
            affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
        )
        .await
        .expect("resolver");
        let peer_doc = serde_json::to_value(resolver.resolve(&peer).await.unwrap().doc).unwrap();
        assert!(peer_doc.get("resolvedMethods").is_none(), "{peer_doc}");

        const WEBS_VTC: &str = "did:webs:vtc.example:nodes:EAbc";
        let atm = crate::test_support::build_offline_atm().await;
        let profile = affinidi_tdk::messaging::profiles::ATMProfile::new(
            &atm,
            None,
            WEBS_VTC.to_string(),
            None,
        )
        .await
        .expect("profile");
        let (state, _) =
            tokio::sync::watch::channel(affinidi_messaging_core::transport::ConnState::Connected);
        let messaging = std::sync::Arc::new(VtcMessaging {
            service: std::sync::Arc::new(affinidi_messaging_delivery::MessagingService::new(
                std::sync::Arc::new(Idle(state)),
                std::sync::Arc::new(affinidi_messaging_delivery::InMemoryOutboxStore::default()),
            )),
            atm: std::sync::Arc::new(atm),
            vtc_did: WEBS_VTC.into(),
            profile: std::sync::Arc::new(profile),
            mediator_did: "did:web:mediator.example".into(),
            inbox: vti_common::inbox::InboxWatch::new(),
            uncollected: std::sync::Arc::new(vti_common::inbox::UncollectedPeers::new()),
        });
        let cell = std::sync::Arc::new(tokio::sync::OnceCell::new());
        assert!(cell.set(messaging).is_ok());
        let peers = PeerTasks {
            didcomm: cell,
            signer: None,
            replies: crate::hooks::PendingReplies::new(),
            resolver: Some(resolver),
        };
        let matched = peers
            .select(&peer)
            .await
            .expect("a did:webs VTC reaches a peer that declares nothing");
        assert_eq!(matched.protocol, Protocol::Didcomm);
    }

    /// A transport that accepts every frame and delivers none: a peer that
    /// never answers.
    struct Sink {
        state: tokio::sync::watch::Sender<affinidi_messaging_core::transport::ConnState>,
        sent: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        /// Never finish a send: a half-dead mediator connection.
        hang: bool,
    }

    #[async_trait::async_trait]
    impl affinidi_messaging_core::transport::MessageTransport for Sink {
        fn kind(&self) -> affinidi_messaging_core::transport::TransportKind {
            affinidi_messaging_core::transport::TransportKind::Didcomm
        }
        async fn send(
            &self,
            _dest: &str,
            _packed: Vec<u8>,
        ) -> Result<
            affinidi_messaging_core::transport::SendReceipt,
            affinidi_messaging_core::MessagingError,
        > {
            self.sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.hang {
                std::future::pending::<()>().await;
            }
            Ok(affinidi_messaging_core::transport::SendReceipt {
                via: affinidi_messaging_core::transport::TransportKind::Didcomm,
                hop_id: None,
            })
        }
        fn connection_state(
            &self,
        ) -> tokio::sync::watch::Receiver<affinidi_messaging_core::transport::ConnState> {
            self.state.subscribe()
        }
        fn inbound(
            &self,
        ) -> futures_util::stream::BoxStream<'static, affinidi_messaging_core::transport::Inbound>
        {
            Box::pin(futures_util::stream::empty())
        }
        async fn ack(
            &self,
            _ack: affinidi_messaging_core::transport::InboundAck,
        ) -> Result<(), affinidi_messaging_core::MessagingError> {
            Ok(())
        }
    }

    /// A real [`PeerTasks`] — selection, signing, authcrypt packing, the
    /// delivery layer — towards a `did:peer` advertising DIDComm, over a
    /// transport that accepts the frame and delivers nothing back. Returns the
    /// link, the peer's DID and the count of frames handed to the transport.
    async fn silent_peer() -> (
        PeerTasks,
        String,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        peer_over(false).await
    }

    /// [`silent_peer`], over a transport whose sends never finish when `hang`.
    async fn peer_over(
        hang: bool,
    ) -> (
        PeerTasks,
        String,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use affinidi_tdk::dids::{
            DID, KeyType, OneOrMany, PeerKeyRole, PeerService, PeerServiceEndpoint,
            PeerServiceEndpointLong,
        };
        let roles = || {
            vec![
                (PeerKeyRole::Verification, KeyType::Ed25519),
                (PeerKeyRole::Encryption, KeyType::X25519),
            ]
        };
        let service = || {
            Some(vec![PeerService {
                type_: "DIDCommMessaging".into(),
                endpoint: PeerServiceEndpoint::Long(OneOrMany::One(PeerServiceEndpointLong {
                    uri: "did:web:mediator.example".into(),
                    accept: vec![],
                    routing_keys: vec![],
                })),
                id: None,
            }])
        };
        let (peer, _) = DID::generate_did_peer_with_services(roles(), service()).expect("peer");
        let (vtc, vtc_secrets) =
            DID::generate_did_peer_with_services(roles(), service()).expect("vtc");

        let tdk = affinidi_tdk::common::TDKSharedState::new(
            affinidi_tdk::common::config::TDKConfig::builder()
                .build()
                .expect("TDK config"),
        )
        .await
        .expect("TDK");
        use affinidi_tdk::secrets_resolver::SecretsResolver;
        for secret in &vtc_secrets {
            tdk.secrets_resolver().insert(secret.clone()).await;
        }
        let atm = affinidi_tdk::messaging::ATM::new(
            affinidi_tdk::messaging::config::ATMConfig::builder()
                .build()
                .expect("ATM config"),
            std::sync::Arc::new(tdk),
        )
        .await
        .expect("ATM");
        let profile =
            affinidi_tdk::messaging::profiles::ATMProfile::new(&atm, None, vtc.clone(), None)
                .await
                .expect("profile");
        let (state, _) =
            tokio::sync::watch::channel(affinidi_messaging_core::transport::ConnState::Connected);
        let sent = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let messaging = std::sync::Arc::new(VtcMessaging {
            service: std::sync::Arc::new(affinidi_messaging_delivery::MessagingService::new(
                std::sync::Arc::new(Sink {
                    state,
                    sent: sent.clone(),
                    hang,
                }),
                std::sync::Arc::new(affinidi_messaging_delivery::InMemoryOutboxStore::default()),
            )),
            atm: std::sync::Arc::new(atm),
            vtc_did: vtc.clone(),
            profile: std::sync::Arc::new(profile),
            mediator_did: "did:web:mediator.example".into(),
            inbox: vti_common::inbox::InboxWatch::new(),
            uncollected: std::sync::Arc::new(vti_common::inbox::UncollectedPeers::new()),
        });
        let cell = std::sync::Arc::new(tokio::sync::OnceCell::new());
        assert!(cell.set(messaging).is_ok());
        let resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
            affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
        )
        .await
        .expect("resolver");
        let peers = PeerTasks {
            didcomm: cell,
            signer: Some(std::sync::Arc::new(
                crate::credentials::LocalSigner::from_ed25519_seed(vtc, &[0x42; 32]),
            )),
            replies: crate::hooks::PendingReplies::new(),
            resolver: Some(resolver),
        };
        (peers, peer, sent)
    }

    const PROBE: &str = "https://trusttasks.org/spec/trust-task-discovery/0.3";

    /// MUST 1 of the #3450 review, VTI-TRN-050: an exchange with a peer that
    /// never answers ends at its own deadline through its own timeout path —
    /// the frame was sent, the waiter is abandoned (the D4 relationship
    /// repair sits on the same path, for TSP), and the error is the transient
    /// "no reply" callers read as "may have acted".
    #[tokio::test]
    async fn an_unanswered_exchange_ends_through_its_own_timeout_path() {
        let (peers, peer, sent) = silent_peer().await;
        let started = std::time::Instant::now();
        let outcome = peers
            .exchange(
                &peer,
                PROBE,
                &serde_json::json!({}),
                std::time::Duration::from_millis(1500),
            )
            .await;
        let err = outcome.expect_err("nobody answers");
        assert!(
            matches!(&err, PeerError::Transient(m) if m.starts_with("no reply from")),
            "{err}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(
            sent.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "it was sent"
        );
        assert_eq!(peers.replies.outstanding(), 0, "the waiter is abandoned");
    }

    /// An exchange whose caller stops waiting (a `select!`, an outer timeout,
    /// a dropped task) leaves no waiter behind.
    #[tokio::test]
    async fn a_cancelled_exchange_leaves_no_waiter() {
        let (peers, peer, sent) = silent_peer().await;
        let cut = tokio::time::timeout(
            std::time::Duration::from_millis(1500),
            peers.exchange(
                &peer,
                PROBE,
                &serde_json::json!({}),
                std::time::Duration::from_secs(60),
            ),
        )
        .await;
        assert!(cut.is_err(), "the caller gave up first");
        assert_eq!(
            sent.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "it was sent"
        );
        assert_eq!(peers.replies.outstanding(), 0, "the waiter went with it");
    }

    /// SHOULD 1 of the #3450 re-review, VTI-TRN-050: a send that never
    /// finishes (a half-dead mediator connection) is held to the deadline
    /// too, and leaves no waiter.
    #[tokio::test]
    async fn a_hung_send_returns_at_the_deadline() {
        let (peers, peer, sent) = peer_over(true).await;
        let started = std::time::Instant::now();
        // The outer bound makes a missing deadline fail the test rather than
        // hang it.
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            peers.exchange(
                &peer,
                PROBE,
                &serde_json::json!({}),
                std::time::Duration::from_millis(1500),
            ),
        )
        .await
        .expect("the exchange is held to its deadline, not the send's")
        .expect_err("the send never finishes");
        assert!(
            matches!(&err, PeerError::Transient(m) if m.contains("did not finish")),
            "{err}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(peers.replies.outstanding(), 0, "the waiter is abandoned");
    }

    /// A deadline spent before anything is sent says so, rather than "no
    /// reply within 0s".
    #[tokio::test]
    async fn a_deadline_spent_before_sending_says_not_sent() {
        let (peers, peer, sent) = silent_peer().await;
        let err = peers
            .exchange_by(
                &peer,
                PROBE,
                &serde_json::json!({}),
                tokio::time::Instant::now(),
            )
            .await
            .expect_err("no time to send");
        assert!(
            matches!(&err, PeerError::Transient(m) if m.starts_with("not sent")),
            "{err}"
        );
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(peers.replies.outstanding(), 0);
    }

    /// Through the community's [`crate::vta_link::VtaLink`]: an unanswered
    /// exchange ends through `PeerTasks`' own timeout path (its "no reply"),
    /// which an outer timer of the same length around it would pre-empt —
    /// the MUST of the #3450 review — and the link's health reads
    /// unreachable.
    #[tokio::test]
    async fn the_vta_link_ends_an_unanswered_exchange_through_the_inner_path() {
        let (peers, peer, sent) = silent_peer().await;
        let health = std::sync::Arc::new(crate::vta_link::health::VtaLinkHealth::new(Some(
            peer.clone(),
        )));
        let link = crate::vta_link::VtaLink::new(
            peer.clone(),
            peers.didcomm.clone(),
            peers.signer.clone().expect("signer"),
            peers.replies.clone(),
            peers.resolver.clone().expect("resolver"),
        )
        .with_health(health.clone());
        let err = link
            .exchange(
                PROBE,
                &serde_json::json!({}),
                std::time::Duration::from_millis(1500),
            )
            .await
            .expect_err("nobody answers");
        assert!(
            matches!(&err, PeerError::Transient(m) if m.starts_with("no reply from")),
            "the inner timeout path ran: {err}"
        );
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(peers.replies.outstanding(), 0);
        assert_eq!(
            health.report().state,
            crate::vta_link::health::LinkState::Unreachable
        );
    }

    /// The seal is the published binding, read from the crate that defines it.
    ///
    /// Replaces a test that compared one local literal to another local literal
    /// — which passes whatever upstream does, and so could never have caught the
    /// drift it named.
    #[cfg(feature = "tsp")]
    #[test]
    fn the_tsp_seal_is_the_published_envelope() {
        let doc: TrustTask<Value> = TrustTask::new(
            "urn:uuid:1".to_string(),
            "https://trusttasks.org/spec/registry/record/put/0.3"
                .parse()
                .expect("valid type URI"),
            serde_json::json!({}),
        );

        let sealed = seal_trust_task_tsp(&doc).expect("seals");
        let parsed: Value = serde_json::from_slice(&sealed).expect("is JSON");

        assert_eq!(
            parsed["type"],
            vta_sdk::tsp_binding::ENVELOPE_TYPE,
            "the wrapper must carry the binding's own type"
        );
        assert_eq!(
            parsed["document"]["id"], "urn:uuid:1",
            "and the document must survive the wrapping unchanged"
        );
    }
}
