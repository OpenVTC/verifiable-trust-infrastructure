//! How the client reaches the VTA: one mediator session from `vta-sdk`, the
//! documents on the leg the VTA's DID document chooses (TSP > DIDComm, never
//! REST — hcp.md §4.2).
//!
//! Nothing here reconnects, resends or retries. The session is the SDK's
//! `DIDCommSession`, which owns the socket and its reconnection; TSP rides that
//! one socket (the mediator permits one websocket per DID), so no second
//! `TspSession` is ever opened for the client's DID.

use std::time::Duration;

use serde_json::Value;
use vta_sdk::error::VtaError;

/// The DIDComm binding envelope every Trust Task rides in.
const ENVELOPE: &str = "https://trusttasks.org/binding/didcomm/0.1/envelope";
/// How long one request waits for the VTA's answer.
pub(crate) const REPLY_TIMEOUT_SECS: u64 = 30;

/// One document out and its reply back; a one-way send for a notice's
/// acknowledgement; and what the VTA pushes unasked.
///
/// The client's own connection implements it. A host never supplies one to a
/// real client — transport choice is the SDK's — except, with the
/// `test-support` feature, a scripted one for tests.
#[async_trait::async_trait]
pub trait HcpWire: Send + Sync {
    /// Send `document` and answer the VTA's reply document.
    async fn exchange(&self, document: Value) -> Result<Value, VtaError>;
    /// Send `document` with no reply expected.
    async fn send(&self, document: Value) -> Result<(), VtaError>;
    /// The next document the VTA pushed unasked, or `None` after `timeout_secs`.
    async fn next_inbound(&self, timeout_secs: u64) -> Result<Option<Value>, VtaError>;
    /// Close the connection.
    async fn shutdown(&self) {}
    /// The transport the documents go over (`tsp`, `didcomm`).
    fn transport(&self) -> &'static str {
        "test"
    }
    /// Name the VTA this connection sends to, and the leg to send on, for a
    /// connection opened before the VTA was known (an open one-scan offer,
    /// [`crate::open_scan`]). The default does nothing: a connection to a known
    /// VTA already has both.
    fn bind_peer(&self, _vta_did: &str, _leg: Leg) {}
}

/// Which leg of the client's one mediator session carries its documents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Leg {
    /// TSP, multiplexed on the DIDComm session's socket (the mediator permits
    /// one websocket per DID, so TSP never gets a socket of its own).
    Tsp,
    /// DIDComm authcrypt, in the Trust Task binding envelope.
    Didcomm,
}

impl Leg {
    /// `tsp` or `didcomm`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tsp => "tsp",
            Self::Didcomm => "didcomm",
        }
    }
}

/// What the HCP client can send over: TSP and DIDComm. Never REST, where
/// `hcp/*` is refused (hcp.md §4.2).
fn our_transports() -> vta_sdk::protocol::matching::ServiceCapabilities {
    vta_sdk::protocol::matching::ServiceCapabilities {
        tsp: Some("self".into()),
        didcomm: Some("self".into()),
        rest: None,
    }
}

/// The leg and the VTA's mediator for it: the highest-preference transport
/// both sides speak, TSP > DIDComm, read from the VTA's DID document by
/// service `type` (`vta_sdk::protocol::matching::select_protocol`). No match is
/// [`VtaError::NoMatchingProtocol`], never a downgrade past what the VTA
/// advertises.
pub fn choose_leg(vta_did: &str, vta_document: &Value) -> Result<(Leg, String), VtaError> {
    use vta_sdk::protocol::matching::{Protocol, ServiceCapabilities, select_protocol};
    let theirs = ServiceCapabilities::from_did_document(vta_document);
    // A TSP or DIDComm endpoint names the VTA's mediator; anything that is not
    // a DID cannot be routed through, so it does not count as advertised.
    let theirs = ServiceCapabilities {
        tsp: theirs.tsp.filter(|m| m.starts_with("did:")),
        didcomm: theirs.didcomm.filter(|m| m.starts_with("did:")),
        rest: theirs.rest,
    };
    let chosen = select_protocol(&our_transports(), &theirs, vta_did)?;
    let leg = match chosen.protocol {
        Protocol::Tsp => Leg::Tsp,
        Protocol::Didcomm => Leg::Didcomm,
        // `our_transports` has no REST, so `select_protocol` cannot pick it.
        Protocol::Rest => {
            return Err(VtaError::NoMatchingProtocol {
                counterparty_did: vta_did.to_string(),
                ours: our_transports().advertised(),
                theirs: theirs.advertised(),
            });
        }
    };
    Ok((leg, chosen.peer_endpoint))
}

/// The client's session with its mediator: one socket, the documents on the
/// leg chosen from what the VTA advertises.
pub(crate) struct SessionWire {
    session: vta_sdk::didcomm_session::DIDCommSession,
    /// The VTA sent to and the leg sent on. Empty until [`HcpWire::bind_peer`]
    /// when the session was opened before the VTA was known.
    peer: std::sync::RwLock<(String, Leg)>,
}

impl SessionWire {
    pub(crate) fn new(
        session: vta_sdk::didcomm_session::DIDCommSession,
        vta_did: String,
        leg: Leg,
    ) -> Self {
        Self {
            session,
            peer: std::sync::RwLock::new((vta_did, leg)),
        }
    }

    /// A session that only receives until a VTA is bound.
    pub(crate) fn unbound(session: vta_sdk::didcomm_session::DIDCommSession) -> Self {
        Self::new(session, String::new(), Leg::Tsp)
    }

    fn peer(&self) -> Result<(String, Leg), VtaError> {
        let peer = self
            .peer
            .read()
            .map_err(|_| VtaError::Protocol("the wire's peer lock is poisoned".into()))?
            .clone();
        if peer.0.is_empty() {
            return Err(VtaError::Protocol(
                "no VTA is bound to this connection yet; nothing is sent".into(),
            ));
        }
        Ok(peer)
    }

    /// A reply or push read off either leg: the Trust Task document.
    fn document_of(raw: &str, leg: Leg) -> Result<Option<Value>, VtaError> {
        let value: Value = serde_json::from_str(raw).map_err(|e| {
            VtaError::Protocol(format!(
                "an inbound {} frame is not JSON: {e}",
                leg.as_str()
            ))
        })?;
        Ok(match leg {
            // TSP hands back the unpacked Trust Task document itself.
            Leg::Tsp => Some(value).filter(|d| d.get("type").is_some()),
            // DIDComm hands back the unpacked message; the document is its body.
            Leg::Didcomm => value
                .get("body")
                .filter(|b| b.get("type").is_some())
                .cloned(),
        })
    }
}

#[async_trait::async_trait]
impl HcpWire for SessionWire {
    async fn exchange(&self, document: Value) -> Result<Value, VtaError> {
        let (vta_did, leg) = self.peer()?;
        match leg {
            Leg::Tsp => {
                // TSP §7.2.2: no application message before the relationship.
                self.session.relate_tsp(&vta_did).await?;
                let body = serde_json::to_vec(&document)
                    .map_err(|e| VtaError::Protocol(format!("serialising the document: {e}")))?;
                let raw = self
                    .session
                    .request_tsp(&vta_did, &body, Duration::from_secs(REPLY_TIMEOUT_SECS))
                    .await?;
                Self::document_of(&raw, Leg::Tsp)?.ok_or_else(|| {
                    VtaError::Protocol("the VTA's TSP reply is not a Trust Task document".into())
                })
            }
            Leg::Didcomm => {
                self.session
                    .send_and_wait_trust_task(ENVELOPE, document, REPLY_TIMEOUT_SECS)
                    .await
            }
        }
    }

    async fn send(&self, document: Value) -> Result<(), VtaError> {
        let (vta_did, leg) = self.peer()?;
        match leg {
            Leg::Tsp => {
                self.session.relate_tsp(&vta_did).await?;
                let body = serde_json::to_vec(&document)
                    .map_err(|e| VtaError::Protocol(format!("serialising the document: {e}")))?;
                self.session.send_tsp_document(&vta_did, &body).await
            }
            Leg::Didcomm => {
                self.session
                    .send_one_way(&vta_did, ENVELOPE, document)
                    .await
            }
        }
    }

    /// A push arrives on whichever leg the VTA chose to send it on (its own
    /// choice, from what it knows of this client), so both are read.
    async fn next_inbound(&self, timeout_secs: u64) -> Result<Option<Value>, VtaError> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs.max(1));
        loop {
            if let Some(raw) = self.session.receive_next_tsp(1).await?
                && let Some(doc) = Self::document_of(&raw, Leg::Tsp)?
            {
                return Ok(Some(doc));
            }
            if let Some(raw) = self.session.receive_next(1).await?
                && let Some(doc) = Self::document_of(&raw, Leg::Didcomm)?
            {
                return Ok(Some(doc));
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(None);
            }
        }
    }

    async fn shutdown(&self) {
        self.session.shutdown().await;
    }

    fn transport(&self) -> &'static str {
        self.peer.read().map_or("unbound", |p| {
            if p.0.is_empty() {
                "unbound"
            } else {
                p.1.as_str()
            }
        })
    }

    fn bind_peer(&self, vta_did: &str, leg: Leg) {
        if let Ok(mut peer) = self.peer.write() {
            *peer = (vta_did.to_string(), leg);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn vta_document(services: Value) -> Value {
        json!({ "id": "did:webvh:abc:vta.example", "service": services })
    }

    /// TSP > DIDComm, from the VTA's document, matched on service `type` — not
    /// on the `#id` fragment.
    #[test]
    fn the_vta_document_chooses_tsp_over_didcomm() {
        let both = vta_document(json!([
            { "id": "#vta-didcomm", "type": "DIDCommMessaging",
              "serviceEndpoint": [{ "uri": "did:web:didcomm.example" }] },
            { "id": "#whatever", "type": "TSPTransport", "serviceEndpoint": "did:web:tsp.example" },
        ]));
        let (leg, mediator) = choose_leg("did:webvh:abc:vta.example", &both).unwrap();
        assert_eq!(leg, Leg::Tsp);
        assert_eq!(mediator, "did:web:tsp.example");

        let didcomm = vta_document(json!([
            { "id": "#tsp", "type": "DIDCommMessaging",
              "serviceEndpoint": [{ "uri": "did:web:didcomm.example" }] },
        ]));
        let (leg, mediator) = choose_leg("did:webvh:abc:vta.example", &didcomm).unwrap();
        assert_eq!(leg, Leg::Didcomm);
        assert_eq!(mediator, "did:web:didcomm.example");
    }

    /// A VTA that advertises only REST — or nothing — is a typed
    /// `NoMatchingProtocol`, never a downgrade to REST, where `hcp/*` is refused.
    #[test]
    fn no_tsp_or_didcomm_is_no_matching_protocol() {
        for services in [
            json!([{ "id": "#vta-rest", "type": "VTARest", "serviceEndpoint": "https://vta.example" }]),
            json!([]),
            // A TSP entry that names no mediator DID cannot be routed through.
            json!([{ "id": "#tsp", "type": "TSPTransport", "serviceEndpoint": "https://tsp.example" }]),
        ] {
            match choose_leg("did:webvh:abc:vta.example", &vta_document(services.clone())) {
                Err(VtaError::NoMatchingProtocol { ours, .. }) => {
                    assert!(!ours.contains(&vta_sdk::protocol::matching::Protocol::Rest));
                }
                other => panic!(
                    "{services}: expected NoMatchingProtocol, got {:?}",
                    other.map(|(l, _)| l)
                ),
            }
        }
    }
}
