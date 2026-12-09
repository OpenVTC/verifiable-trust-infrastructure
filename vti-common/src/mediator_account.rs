//! `[messaging] setup_acl`: a service opens its own mediator account.
//!
//! A mediator whose `global_acl_default` is explicit-allow leaves a new account
//! closed, and refuses every message forwarded to it — which is every message a
//! client or member sends the service. With `setup_acl = true` the VTA and the
//! VTC each send the mediator `messaging/account/update` for their own DID,
//! through this module.
//!
//! - **One update covers both transports.** The mediator keys the account on
//!   `sha256(did)`, not on a protocol. What differs is how the request reaches
//!   the mediator: [`Arm`] reads that from the mediator's own DID document,
//!   matched on service `type` — DIDComm where it advertises
//!   `DIDCommMessaging` (the arm every deployed mediator answers), TSP
//!   ([`vta_sdk::acl_setup::set_client_acl_over_tsp`]) only where TSP is all it
//!   advertises.
//! - **On the listener's own profile**, never a second one: the mediator allows
//!   one websocket per DID.
//! - **Again after every reconnect.** A mediator that restarts without
//!   persistent storage, or an operator reset, closes the account again; the
//!   SDK reconnects the socket by itself, so the listener's connection state is
//!   the only signal that one happened ([`keep_open`]).
//! - **Failures are warnings.** Inbound depends on the account, so an update
//!   that failed or went unanswered is reported where an operator looks. It is
//!   not proof the account is closed (the mediator applies the change before it
//!   answers), and the TSP arm cannot report at all (R1.1).

use std::sync::Arc;

use affinidi_messaging_core::ConnState;
use affinidi_tdk::messaging::ATM;
use affinidi_tdk::messaging::profiles::ATMProfile;
use tokio::sync::watch;
use tracing::{info, warn};

/// The service's name in this module's log lines and the SDK's (`vta`, `vtc`).
pub type ClientName = &'static str;
use vta_sdk::protocol::matching::ServiceCapabilities;

/// How the account update reaches the mediator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arm {
    Didcomm,
    #[cfg(feature = "tsp")]
    Tsp,
    /// The mediator advertises only TSP and this build cannot send it.
    #[cfg(not(feature = "tsp"))]
    Unreachable,
}

/// The arm for a mediator advertising `caps` (`None`: its document did not
/// resolve).
///
/// DIDComm whenever the mediator advertises it: the TSP management route is
/// newer (affinidi-tdk-rs#783), so on a dual-transport mediator DIDComm is the
/// arm certain to be acted on — the same choice `vta_sdk::session` makes. An
/// unresolved or service-less document also takes DIDComm: the listener has
/// just connected over the mediator's websocket, and that is what it was
/// before the document was read at all.
pub fn arm_for(caps: Option<&ServiceCapabilities>) -> Arm {
    let Some(caps) = caps else {
        return Arm::Didcomm;
    };
    if caps.didcomm.is_some() || caps.tsp.is_none() {
        return Arm::Didcomm;
    }
    #[cfg(feature = "tsp")]
    {
        Arm::Tsp
    }
    #[cfg(not(feature = "tsp"))]
    {
        Arm::Unreachable
    }
}

/// Read the mediator's DID document and choose the arm.
pub async fn resolve_arm(
    did_resolver: Option<&affinidi_did_resolver_cache_sdk::DIDCacheClient>,
    mediator_did: &str,
) -> Arm {
    let caps = match did_resolver {
        Some(r) => match r.resolve(mediator_did).await {
            Ok(resolved) => serde_json::to_value(&resolved.doc)
                .ok()
                .map(|doc| ServiceCapabilities::from_did_document(&doc)),
            Err(e) => {
                warn!(
                    mediator = %mediator_did,
                    error = %e,
                    "could not resolve the mediator's DID document; opening the service's own \
                     mediator account over DIDComm"
                );
                None
            }
        },
        None => None,
    };
    arm_for(caps.as_ref())
}

/// Send the account update once, over `arm`, on the listener's `profile`.
pub async fn open(
    atm: &ATM,
    profile: &Arc<ATMProfile>,
    own_did: &str,
    mediator_did: &str,
    arm: Arm,
    client: ClientName,
) {
    match arm {
        Arm::Didcomm => {
            match vta_sdk::acl_setup::try_set_client_acl_with_profile(atm, profile, own_did).await {
                Ok(()) => info!(
                    client,
                    mediator = %mediator_did,
                    "the service's own mediator account opened (setup_acl)"
                ),
                Err(e) => warn!(
                    client,
                    mediator = %mediator_did,
                    error = %e,
                    "could not confirm the service's own mediator account is open (setup_acl). If the \
                     mediator is explicit-allow, messages forwarded to this service are refused \
                     until it is; check the account's ACL on the mediator"
                ),
            }
        }
        #[cfg(feature = "tsp")]
        Arm::Tsp => {
            vta_sdk::acl_setup::set_client_acl_over_tsp(
                atm,
                profile,
                own_did,
                mediator_did,
                "own-account",
                client,
            )
            .await;
            // Sent, not confirmed: a TSP Direct message gets no answer to read,
            // and a mediator predating affinidi-tdk-rs#783 files it as mail.
            info!(
                client,
                mediator = %mediator_did,
                "sent the service's own mediator account update over TSP (setup_acl; the mediator \
                 does not confirm it)"
            );
        }
        #[cfg(not(feature = "tsp"))]
        Arm::Unreachable => warn!(
            client,
            mediator = %mediator_did,
            "setup_acl = true, but the mediator advertises only TSP and this build has no `tsp` \
             feature: the service's own mediator account is left as the mediator set it"
        ),
    }
}

/// Open the account now, then again each time the listener's connection comes
/// back after dropping. Runs until `conn` closes (the transport is gone);
/// without a connection state it opens once. The caller aborts it when the
/// session it belongs to ends.
pub async fn keep_open(
    atm: Arc<ATM>,
    profile: Arc<ATMProfile>,
    own_did: String,
    mediator_did: String,
    arm: Arm,
    conn: Option<watch::Receiver<ConnState>>,
    client: ClientName,
) {
    open(&atm, &profile, &own_did, &mediator_did, arm, client).await;
    let Some(mut conn) = conn else {
        return;
    };
    let mut connected = *conn.borrow_and_update() == ConnState::Connected;
    while conn.changed().await.is_ok() {
        let now = *conn.borrow_and_update() == ConnState::Connected;
        if now && !connected {
            info!(client, mediator = %mediator_did, "mediator connection restored; reopening the service's own account");
            open(&atm, &profile, &own_did, &mediator_did, arm, client).await;
        }
        connected = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(tsp: bool, didcomm: bool) -> ServiceCapabilities {
        ServiceCapabilities {
            tsp: tsp.then(|| "did:example:m".to_string()),
            didcomm: didcomm.then(|| "did:example:m".to_string()),
            rest: None,
        }
    }

    #[test]
    fn didcomm_whenever_the_mediator_advertises_it() {
        assert_eq!(arm_for(Some(&caps(false, true))), Arm::Didcomm);
        assert_eq!(arm_for(Some(&caps(true, true))), Arm::Didcomm);
    }

    #[test]
    fn unresolved_or_serviceless_mediators_take_didcomm() {
        assert_eq!(arm_for(None), Arm::Didcomm);
        assert_eq!(arm_for(Some(&caps(false, false))), Arm::Didcomm);
    }

    /// A TSP-only mediator answers no DIDComm-issued task, so the update goes
    /// over TSP — or, in a build that cannot send TSP, is reported, not sent.
    #[test]
    fn a_tsp_only_mediator_is_reached_over_tsp() {
        #[cfg(feature = "tsp")]
        assert_eq!(arm_for(Some(&caps(true, false))), Arm::Tsp);
        #[cfg(not(feature = "tsp"))]
        assert_eq!(arm_for(Some(&caps(true, false))), Arm::Unreachable);
    }
}
