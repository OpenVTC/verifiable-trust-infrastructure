//! Sending as an identifier (VTI-TRN-023, VTI-TRN-024).
//!
//! A VTA acts for its principal under identifiers other than its own: it invites as, and
//! answers as, the host of an event the principal holds (VTI-PEV-011, VTI-PEV-022). A
//! recipient binds what a message's transport authenticates to the document's `issuer`, so a
//! document signed as a persona must also *travel* as that persona. [`super::outbound`] cannot
//! do that over a messaging transport — its TSP and DIDComm senders authenticate this VTA's own
//! DID — and so carries a persona's document over HTTPS alone. This module is the other half:
//!
//! - **The transport** is the highest-preference one both the identifier's document and the
//!   recipient's advertise, matched on service `type`: TSP from the identifier, else DIDComm
//!   authenticated encryption with the identifier's own key-agreement key, else HTTPS where the
//!   recipient advertises it (VTI-TRN-023). Nothing else, and never as this VTA's own DID: with
//!   no common transport the answer is the typed
//!   [`vti_common::error::NoMatchingProtocol`].
//! - **No connection is opened** (VTI-TRN-024). The identifier's keys are loaded into an ATM
//!   of their own, routed through the mediator the identifier's document names, with no
//!   websocket: a TSP message is posted to the mediator, a DIDComm message is wrapped in a
//!   `routing/2.0/forward` and posted the same way. Whoever collects for the identifier — this
//!   VTA's collector or a claimant — keeps the mediator's one socket for it.
//! - **The keys** come only through the collection path's internal authority
//!   ([`super::collection::collection_secrets`]), which loads only keys held in the
//!   identifier's own trust context; nothing here names a derivation path.
//!
//! # What `Ok` means
//!
//! [`SentAs`] says the first hop accepted the frame — the mediator took the post, or the
//! recipient's HTTPS endpoint answered. It is **not** delivery (R1.1): a caller whose message
//! must arrive records it before sending and sends it again until it has evidence, as the
//! invitation outbox does.

use serde_json::Value;
use vta_sdk::protocol::matching::{Protocol, ServiceCapabilities};
use vti_common::error::{AppError, bad_gateway_error};

use crate::auth::AuthClaims;
use crate::server::AppState;

/// Which transport carried a document sent as an identifier, as far as its first hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SentAs {
    pub via: Protocol,
}

/// The protocols this build can send **as an identifier** whose document advertises
/// `own`: a messaging transport only where the identifier's document advertises it (its
/// replies must reach it, VTI-TRN-024) and the build carries it; HTTPS always, since there the
/// document's proof is the whole of the authentication.
#[must_use]
pub fn initiable_as(own: Option<&ServiceCapabilities>) -> Vec<Protocol> {
    let advertises = |p: Protocol| {
        own.and_then(|c| c.endpoint(p))
            .is_some_and(|e| e.starts_with("did:"))
    };
    let mut out = Vec::new();
    #[cfg(feature = "tsp")]
    if advertises(Protocol::Tsp) {
        out.push(Protocol::Tsp);
    }
    #[cfg(feature = "didcomm")]
    if advertises(Protocol::Didcomm) {
        out.push(Protocol::Didcomm);
    }
    let _ = advertises;
    out.push(Protocol::Rest);
    out
}

/// Send `document` — already signed as `identifier` — to `recipient`, as `identifier`.
///
/// `identifier` must be one this VTA holds for its principal in `context_id`; its document's
/// `issuer` must be that identifier, or the recipient would rightly refuse the mismatch.
/// `auth` is whose request it is, asked about again once the recipient is looked up
/// ([`crate::auth::standing::recheck`]).
pub async fn send_as(
    state: &AppState,
    auth: &AuthClaims,
    context_id: &str,
    identifier: &str,
    recipient: &str,
    document: &Value,
) -> Result<SentAs, AppError> {
    send_inner(
        state, auth, context_id, identifier, recipient, document, None,
    )
    .await
    .map(|(sent, _)| sent)
}

/// How long [`send_as_and_wait`] waits for a reply over a messaging transport — the window the
/// VTA's own outbound requests get.
pub const REPLY_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// [`send_as`], and wait for the recipient's reply, verified as signed by it.
///
/// Over HTTPS the reply comes back on the request. Over TSP or DIDComm it comes back to the
/// identifier, so this VTA can receive it only where it collects for the identifier
/// (VTI-NTF-080): there the collected reply is handed to the waiter registered here
/// ([`crate::trust_tasks::pending_replies`]) before it could be dispatched as a request. Where
/// a client claims the identifier, the reply would reach that client — so nothing is sent and
/// the caller is told why.
pub async fn send_as_and_wait(
    state: &AppState,
    auth: &AuthClaims,
    context_id: &str,
    identifier: &str,
    recipient: &str,
    document: &Value,
) -> Result<Value, AppError> {
    let (_, reply) = send_inner(
        state,
        auth,
        context_id,
        identifier,
        recipient,
        document,
        Some(REPLY_WAIT),
    )
    .await?;
    let reply = reply.ok_or_else(|| bad_gateway_error(format!("`{recipient}` gave no reply")))?;
    let resolver = state
        .did_resolver
        .as_ref()
        .ok_or_else(|| AppError::Internal("no DID resolver is configured".into()))?;
    super::outbound::verify_reply(
        resolver,
        &reply,
        recipient,
        super::outbound::ReplyTrust::SignedByRecipient,
    )
    .await?;
    Ok(reply)
}

async fn send_inner(
    state: &AppState,
    auth: &AuthClaims,
    context_id: &str,
    identifier: &str,
    recipient: &str,
    document: &Value,
    #[cfg_attr(not(any(feature = "didcomm", feature = "tsp")), allow(unused))] wait: Option<
        std::time::Duration,
    >,
) -> Result<(SentAs, Option<Value>), AppError> {
    let issuer = document.get("issuer").and_then(Value::as_str);
    if issuer.map(vta_sdk::notifications::identity)
        != Some(vta_sdk::notifications::identity(identifier))
    {
        return Err(AppError::Internal(format!(
            "a document sent as `{identifier}` must be issued by it, not {issuer:?}"
        )));
    }
    let resolver = state
        .did_resolver
        .as_ref()
        .ok_or_else(|| AppError::Internal("no DID resolver is configured".into()))?;
    let resolved = resolver.resolve(recipient).await.map_err(|e| {
        AppError::Validation(format!(
            "`{recipient}` does not resolve, so there is nothing to send to: {e}"
        ))
    })?;
    crate::auth::standing::recheck(auth).await?;
    let peer_doc = serde_json::to_value(&resolved.doc)
        .map_err(|e| AppError::Internal(format!("serialise the peer's DID document: {e}")))?;
    let theirs = ServiceCapabilities::from_did_document(&peer_doc);

    let candidate = super::collection::find_candidate(state, context_id, identifier).await?;
    let ours = candidate
        .as_ref()
        .map(|c| ServiceCapabilities::from_did_document(&c.document));
    let initiable = initiable_as(ours.as_ref());
    let (protocol, endpoint) = super::outbound::pick_transport(&theirs, &initiable, recipient)
        .map_err(|e| match e {
            AppError::NoMatchingProtocol(mut refusal) => {
                refusal.note = Some(format!(
                    "Sent as `{identifier}`, which can be reached over {:?}; this VTA never sends \
                     its document as its own DID (VTI-TRN-023)",
                    initiable
                ));
                AppError::NoMatchingProtocol(refusal)
            }
            other => other,
        })?;

    let reply = match protocol {
        Protocol::Rest => Some(
            super::outbound::send_rest_to(recipient, &endpoint, document, state.endpoint_policy)
                .await?,
        ),
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        Protocol::Didcomm | Protocol::Tsp => {
            let cand = candidate.ok_or_else(|| {
                AppError::Internal("a messaging transport was chosen with no identifier".into())
            })?;
            match wait {
                None => {
                    send_messaging(state, &cand, protocol, recipient, &endpoint, document).await?;
                    None
                }
                Some(wait) => {
                    if !state.collection.is_collecting(&cand.log_did) {
                        return Err(bad_gateway_error(format!(
                            "a reply to `{identifier}` over {protocol:?} would reach whoever \
                             collects for it, and this VTA does not; nothing was sent"
                        )));
                    }
                    let thread = crate::trust_tasks::pending_replies::reply_thread_of(document)
                        .ok_or_else(|| {
                            AppError::Internal("a request with no `id` cannot be answered".into())
                        })?
                        .to_string();
                    // Registered before the send, so a fast reply finds its waiter.
                    let rx = state.pending_replies.register(&thread, recipient);
                    if let Err(e) =
                        send_messaging(state, &cand, protocol, recipient, &endpoint, document).await
                    {
                        state.pending_replies.abandon(&thread);
                        return Err(e);
                    }
                    match tokio::time::timeout(wait, rx).await {
                        Ok(Ok(v)) => Some(v),
                        _ => {
                            state.pending_replies.abandon(&thread);
                            return Err(bad_gateway_error(format!(
                                "`{recipient}` did not answer `{identifier}` in time"
                            )));
                        }
                    }
                }
            }
        }
        #[cfg(not(any(feature = "didcomm", feature = "tsp")))]
        other => {
            return Err(AppError::Internal(format!(
                "{other:?} was selected in a build that cannot carry it"
            )));
        }
    };
    Ok((SentAs { via: protocol }, reply))
}

#[cfg(any(feature = "didcomm", feature = "tsp"))]
async fn send_messaging(
    state: &AppState,
    cand: &super::collection::Candidate,
    protocol: Protocol,
    recipient: &str,
    peer_mediator: &str,
    document: &Value,
) -> Result<(), AppError> {
    let (secrets, _) = super::collection::collection_secrets(state, cand).await?;
    if secrets.is_empty() {
        return Err(AppError::Internal(format!(
            "this VTA holds none of `{}`'s keys, so it cannot send as it",
            cand.identifier
        )));
    }
    let (atm, profile) = crate::messaging::collector::identifier_atm(state, cand, secrets)
        .await
        .map_err(|e| bad_gateway_error(format!("prepare to send as `{}`: {e}", cand.identifier)))?;
    let result = match protocol {
        #[cfg(feature = "tsp")]
        Protocol::Tsp => {
            let body = serde_json::to_vec(document)
                .map_err(|e| AppError::Internal(format!("serialise the document: {e}")))?;
            match crate::messaging::tsp_transport::TspTransport::new((*atm).clone(), profile) {
                Some(tsp) => tsp
                    .send_metadata_private(
                        recipient,
                        Some(peer_mediator),
                        &vta_sdk::tsp_binding::wrap_envelope(&body),
                    )
                    .await
                    .map_err(|e| e.to_string()),
                None => Err("the identifier's profile has no mediator to route through".into()),
            }
        }
        #[cfg(feature = "didcomm")]
        Protocol::Didcomm => {
            let _ = peer_mediator;
            send_didcomm(
                &atm,
                &profile,
                &cand.identifier,
                &cand.mediator_did,
                recipient,
                document,
            )
            .await
        }
        other => Err(format!("{other:?} is not a messaging transport")),
    };
    // Nothing outlives the send: the ATM held only this identifier's keys, and no socket.
    atm.graceful_shutdown().await;
    result.map_err(|e| {
        bad_gateway_error(format!(
            "`{recipient}` could not be reached as `{}` over {protocol:?}: {e}",
            cand.identifier
        ))
    })
}

/// Authcrypt `document` from `identifier` to `recipient` in the Trust Task envelope, and post
/// it to the identifier's mediator wrapped in a forward to the recipient — the transport's own
/// send path, needing no connection (VTI-TRN-024).
#[cfg(feature = "didcomm")]
async fn send_didcomm(
    atm: &affinidi_tdk::messaging::ATM,
    profile: &std::sync::Arc<affinidi_tdk::messaging::profiles::ATMProfile>,
    identifier: &str,
    mediator: &str,
    recipient: &str,
    document: &Value,
) -> Result<(), String> {
    use affinidi_messaging_didcomm::Message;
    let id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let msg = Message::build(
        id.clone(),
        trust_tasks_didcomm::ENVELOPE_TYPE.to_string(),
        document.clone(),
    )
    .from(identifier.to_string())
    .to(recipient.to_string())
    .finalize();
    let packed = vti_common::didcomm_pack::pack_authcrypt(atm, &msg, recipient, identifier)
        .await
        .map_err(|e| format!("pack: {e}"))?;
    atm.forward_and_send_message(
        profile,
        false,
        &packed,
        Some(&id),
        mediator,
        recipient,
        None,
        None,
        false,
    )
    .await
    .map(|_| ())
    .map_err(|e| format!("forward: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(services: Value) -> ServiceCapabilities {
        ServiceCapabilities::from_did_document(&serde_json::json!({ "service": services }))
    }

    fn persona_with(types: &[&str]) -> ServiceCapabilities {
        caps(Value::Array(
            types
                .iter()
                .map(|t| {
                    serde_json::json!({ "id": "#s", "type": t, "serviceEndpoint": "did:web:mediator.example" })
                })
                .collect(),
        ))
    }

    /// VTI-TRN-023: a messaging transport only where the identifier's own document advertises
    /// it; HTTPS always.
    #[test]
    fn vti_trn_023_an_identifier_sends_only_on_what_it_advertises() {
        assert_eq!(initiable_as(None), vec![Protocol::Rest]);
        let both = initiable_as(Some(&persona_with(&["TSPTransport", "DIDCommMessaging"])));
        assert_eq!(both.last(), Some(&Protocol::Rest));
        #[cfg(feature = "tsp")]
        assert!(both.contains(&Protocol::Tsp));
        #[cfg(feature = "didcomm")]
        assert!(both.contains(&Protocol::Didcomm));
        let didcomm_only = initiable_as(Some(&persona_with(&["DIDCommMessaging"])));
        assert!(!didcomm_only.contains(&Protocol::Tsp));
    }

    /// VTI-TRN-023: TSP before DIDComm before HTTPS, from what both advertise.
    #[test]
    fn vti_trn_023_the_preference_is_tsp_then_didcomm_then_https() {
        let ours = initiable_as(Some(&persona_with(&["TSPTransport", "DIDCommMessaging"])));
        let peer = caps(serde_json::json!([
            { "id": "#d", "type": "DIDCommMessaging", "serviceEndpoint": "did:web:m2.example" },
            { "id": "#t", "type": "TSPTransport", "serviceEndpoint": "did:web:m2.example" },
            { "id": "#r", "type": "VTARest", "serviceEndpoint": "https://peer.example" },
        ]));
        let (p, _) = super::super::outbound::pick_transport(&peer, &ours, "did:web:peer").unwrap();
        #[cfg(feature = "tsp")]
        assert_eq!(p, Protocol::Tsp);
        #[cfg(all(feature = "didcomm", not(feature = "tsp")))]
        assert_eq!(p, Protocol::Didcomm);
        let _ = p;
    }

    /// VTI-TRN-023: a peer reachable only on a messaging transport the identifier does not
    /// advertise is refused, typed — never sent as this VTA's own DID.
    #[test]
    fn vti_trn_023_no_common_transport_is_refused_typed() {
        let ours = initiable_as(None);
        let peer = caps(serde_json::json!([
            { "id": "#d", "type": "DIDCommMessaging", "serviceEndpoint": "did:web:m2.example" },
        ]));
        let err = super::super::outbound::pick_transport(&peer, &ours, "did:web:peer").unwrap_err();
        assert!(matches!(err, AppError::NoMatchingProtocol(_)), "{err:?}");
    }

    /// VTI-TRN-023: a document is sent as its own issuer, never as another identifier the VTA
    /// holds — a mismatch is a caller bug, refused before anything resolves or travels.
    #[tokio::test]
    async fn vti_trn_023_a_document_travels_only_as_its_issuer() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let doc = serde_json::json!({ "issuer": "did:key:z6MkSomeoneElse", "payload": {} });
        let auth = crate::operations::internal_authority::claims_everywhere("internal:test");
        let err = send_as(
            &state,
            &auth,
            "friends",
            "did:key:z6MkTheHost",
            "did:key:z6MkPeer",
            &doc,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::Internal(_)), "{err:?}");
    }
}
