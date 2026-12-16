//! Mediator ACL setup for DIDComm/TSP clients.
//!
//! After a client successfully connects to a mediator, it configures its own per-DID
//! ACL to accept its own (authenticated, forwarded) traffic despite potentially
//! restrictive global ACL defaults. Anonymous receive and invite creation stay at
//! the mediator's default (VTI-B051).
//! This allows the client to receive messages while maintaining the flexibility to set
//! more restrictive ACLs on specific contexts or integrations if needed.
//!
//! Used by both VTA (server startup) and PNM (on DIDComm connect).
//! Gated on the `acl-setup` feature which requires `session` + `trust-tasks-rs`.
//!
//! ## Why this covers both DIDComm *and* TSP
//!
//! The mediator ACL is keyed on the **hashed DID** (`sha256(did)`), not on the
//! transport — it gates the account, not a protocol. On the VTA, DIDComm and TSP
//! are multiplexed over the DID's **single** mediator websocket (one socket per
//! DID; a second is evicted as `duplicate-channel`), so provisioning the DID's
//! ACL once — from the DIDComm-listener start path, which is also the
//! TSP-receive path on a `tsp`-compiled VTA — authorises the account for *both*
//! transports. There is no separate TSP ACL to set.
//!
//! On the client (PNM/CNM) the general request transport (`VtaClient` /
//! `TransportChoice` in `session.rs`) is DIDComm-or-REST: every *persistent*,
//! ACL-needing client connect goes through [`crate::didcomm_session`], which
//! calls this. The SDK's one dedicated *client-side* TSP session,
//! [`crate::session::TspPingSession`], is a transient `pnm health` liveness
//! probe on an ephemeral DID — it opens its own short-lived TSP socket and tears
//! it down, so it deliberately does **not** persist a mediator ACL (that would
//! litter the mediator with allow-all entries for throwaway probe DIDs). A probe
//! against an `ExplicitAllow` mediator is expected to require its DID be
//! pre-authorised.
//!
//! ## Both transports, and why the TSP arm looks different
//!
//! [`set_client_acl_with_profile`] issues `account/update` through the ATM,
//! i.e. over DIDComm. [`set_client_acl_over_tsp`] issues the same task as a TSP
//! **Direct** message addressed to the mediator itself. Either one authorises
//! the account for *both* transports — the mediator keys its ACL on
//! `sha256(did)`, not on a protocol — so a client needs whichever it can reach
//! the mediator on, not both.
//!
//! The TSP arm exists because for a while there was no way to do this at all on
//! a TSP-only mediator. The mediator's management dispatch
//! (`MessageType::process` → `trust_tasks::process`) was `#[cfg(feature =
//! "didcomm")]` and took a DIDComm `Message`, so a TSP message addressed to it
//! was filed for pickup rather than answered — no packet a TSP-only client
//! could send would set its own ACL. affinidi-tdk-rs#783 added the TSP wrapper;
//! this is its client half.
//!
//! **A mediator predating that fix files the request as mail instead of acting
//! on it, and says nothing.** That is why the TSP arm does not report success:
//! `send` returning `Ok` means the frame was accepted for delivery, never that
//! the ACL was applied (R1.1). It logs what it sent, not what happened. The
//! cost of being wrong is bounded — an account left on the mediator's
//! `global_acl_default`, exactly where it would have been anyway.
//!
//! Why a fire-and-forget send rather than a request/response: the mediator
//! applies the ACL *before* responding, so a lost or late reply does not mean
//! the update failed — the same reasoning that makes the DIDComm arm log its
//! errors instead of propagating them. Awaiting a reply here would buy nothing
//! and would stall for the full timeout against a mediator that is never going
//! to answer.
//!
//! TSP delivery is *not* exempt from ACLs, which is why this matters rather
//! than being theoretical: `deliver_opaque` applies "existence,
//! RECEIVE_MESSAGES and the access-list verdict" via `delivery_decision`, and a
//! recipient that is not a local account is refused outright. Only
//! `receive_forwarded` is DIDComm-specific — that gate lives in the DIDComm
//! forward protocol (`messages/protocols/routing.rs`), which TSP never
//! traverses.

use std::sync::Arc;

use affinidi_tdk::messaging::ATM;
use affinidi_tdk::messaging::profiles::ATMProfile;
use sha2::{Digest, Sha256};
use tracing::{debug, info, warn};
// The SDK generates its own messaging/* types (affinidi-messaging-sdk 0.42+);
// its `account_update` takes those, not `vti_specs`.
use affinidi_tdk::messaging::tasks::messaging::account;

/// Set a client's own ACL on the mediator to accept its own forwarded traffic.
///
/// Call this immediately after a connection to the mediator succeeds. The client
/// sets its per-DID ACL to accept its own forwarded traffic, which overrides any
/// restrictive global ACL settings on the mediator while still respecting
/// per-context ACLs configured for integrations.
///
/// **Fire-and-forget and fully non-blocking.** The entire operation — including
/// building the ATM profile and the mediator round-trip — runs on a spawned
/// background task, so neither VTA startup nor a client connect is delayed. This
/// returns as soon as the task is spawned; both call sites (VTA and PNM) get the
/// same non-blocking behaviour.
///
/// # Behavior
/// - If building the profile or setting the ACL fails, a warning/debug line is
///   logged but the caller's startup/connect continues unaffected.
pub async fn set_client_acl_on_connection(
    atm: &ATM,
    client_did: &str,
    mediator_did: &str,
    channel: &str,
    client_name: &str,
) {
    // Own everything so the work can outlive the caller's stack frame, then
    // spawn a single background task. One spawn — not a spawn-inside-a-spawn —
    // keeps the profile build and the ACL round-trip off the hot path together.
    let atm = atm.clone();
    let client_did = client_did.to_string();
    let mediator_did = mediator_did.to_string();
    let channel = channel.to_string();
    let client_name = client_name.to_string();

    tokio::spawn(async move {
        if let Err(e) =
            set_client_acl_internal(&atm, &client_did, &mediator_did, &channel, &client_name).await
        {
            warn!(
                channel,
                error = %e,
                client = client_name,
                "failed to set client ACL on mediator (startup continues)"
            );
        }
    });
}

/// Internal implementation of ACL setup. Runs on the background task spawned by
/// [`set_client_acl_on_connection`]; it is free to `await` the mediator
/// round-trip directly since nothing on the caller's path is waiting on it.
async fn set_client_acl_internal(
    atm: &ATM,
    client_did: &str,
    mediator_did: &str,
    channel: &str,
    client_name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // Build an ATM profile for the client with the mediator as the peer.
    let atm_profile = ATMProfile::new(
        atm,
        None,
        client_did.to_string(),
        Some(mediator_did.to_string()),
    )
    .await
    .map_err(|e| format!("failed to create ATM profile: {e}"))?;

    // SHA-256 hex of the DID — the mediator's account-key convention.
    let client_did_hash = client_acl_hash(client_did);

    // Build the own-account ACL (delivery only; see `build_own_account_acl`). Fields left
    // `None` (e.g. the self-manage flags) keep the mediator's existing value.
    let acl = build_own_account_acl();

    let atm_profile_arc = Arc::new(atm_profile);

    // Apply the ACL to the client's own DID via the mediator's trust-tasks
    // protocol. The messaging family's rationalization (affinidi-tdk-rs#667/#668)
    // retired the single-purpose `acl/set` task in favour of `account/update`,
    // which carries `acl` as one optional member alongside `accountType` and
    // `queueLimits` — passing `None` for those two leaves them untouched, so this
    // is an ACL-only partial update exactly as `acl_set` was.
    //
    // `account_update` waits for a response, but that response is *direct*
    // delivery on the socket this request arrived on — the mediator answering
    // its own client — not a forward. `receive_forwarded` gates only the
    // routing path (`Capability::ReceiveForwarded` is checked against the *next
    // hop's* ACL in the mediator's `routing.rs`), so a still-closed account does
    // not withhold this reply. An `Err` here is therefore a genuine transport
    // failure or a slow mediator; it is logged at debug rather than propagated
    // because the mediator applies the ACL before responding, so a lost or late
    // reply still leaves the update applied.
    match atm
        .trust_tasks()
        .account_update(
            &atm_profile_arc,
            Some(client_did_hash),
            None,
            Some(acl),
            None,
        )
        .await
    {
        Ok(_) => {
            info!(
                channel,
                client_did = %client_did,
                client = client_name,
                "client ACL configured on mediator"
            );
        }
        Err(e) => {
            debug!(
                channel,
                client_did = %client_did,
                error = %e,
                client = client_name,
                "client ACL request error (mediator may still process asynchronously)"
            );
        }
    }

    Ok(())
}

/// Provision a client's own mediator ACL over an **already
/// connected** profile, awaiting the result.
///
/// Unlike [`set_client_acl_on_connection`] (fire-and-forget, which builds its
/// own second `ATMProfile` for the DID), this reuses the caller's live
/// profile/socket — so no second websocket contends for the DID's
/// one-socket-per-DID slot — and *awaits* the mediator round-trip under a
/// timeout. A caller can therefore rely on the account being open before its
/// next forwarded-message operation, e.g. a health trust-ping whose reply the
/// mediator must forward back to this client (which a closed account rejects
/// with `receive_forwarded`).
///
/// The `account_update` reply rides the same live socket (direct delivery, not
/// forwarded), so it returns even while the account is still closed. Errors and
/// timeouts are logged, not propagated: the mediator applies the ACL before
/// responding, so a lost/late reply does not mean the update failed.
pub async fn set_client_acl_with_profile(
    atm: &ATM,
    profile: &Arc<ATMProfile>,
    client_did: &str,
    channel: &str,
    client_name: &str,
) {
    match try_set_client_acl_with_profile(atm, profile, client_did).await {
        Ok(()) => info!(
            channel,
            client_did = %client_did,
            client = client_name,
            "client ACL configured on mediator"
        ),
        Err(e) => debug!(
            channel,
            client_did = %client_did,
            error = %e,
            client = client_name,
            "client ACL request did not complete (mediator may still process asynchronously)"
        ),
    }
}

/// Why [`try_set_client_acl_with_profile`] could not confirm the update.
///
/// Neither case proves the update was *not* applied: the mediator applies the
/// ACL before it answers, so a lost or late reply can follow a successful
/// change. A caller that must not stay silent about a closed account (a
/// service whose inbound depends on it) reports these; a client connect, which
/// tolerates either, uses [`set_client_acl_with_profile`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AclSetupError {
    /// The mediator answered with an error, or the request failed in transit.
    #[error("account/update failed: {0}")]
    Failed(String),
    /// No answer within the bound.
    #[error("account/update unanswered after {0:?}")]
    TimedOut(std::time::Duration),
}

/// [`set_client_acl_with_profile`], returning the outcome instead of logging
/// it, so the caller decides how loudly to report a failure.
pub async fn try_set_client_acl_with_profile(
    atm: &ATM,
    profile: &Arc<ATMProfile>,
    client_did: &str,
) -> Result<(), AclSetupError> {
    // SHA-256 hex of the DID — the mediator's account-key convention.
    let client_did_hash = client_acl_hash(client_did);

    let acl = build_own_account_acl();

    // Bound the round-trip so a stuck mediator can't hang the caller.
    const ACL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
    match tokio::time::timeout(
        ACL_TIMEOUT,
        atm.trust_tasks()
            .account_update(profile, Some(client_did_hash), None, Some(acl), None),
    )
    .await
    {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(AclSetupError::Failed(e.to_string())),
        Err(_) => Err(AclSetupError::TimedOut(ACL_TIMEOUT)),
    }
}

/// Provision a client's own mediator ACL over **TSP**, as a Direct
/// message addressed to the mediator.
///
/// The TSP twin of [`set_client_acl_with_profile`], for a client whose mediator
/// it reaches over TSP — including a TSP-only mediator, which no DIDComm-issued
/// task can reach at all. Same task (`messaging/account/update/0.1`), same
/// own-account ACL, same account key (`sha256(did)`), so whichever arm runs, the
/// account ends up authorised for both transports.
///
/// **Reports what it sent, not what happened.** A successful send means the
/// mediator accepted the frame, not that it applied the ACL (R1.1) — and a
/// mediator predating affinidi-tdk-rs#783 will file it as mail and answer
/// nothing. Deliberately fire-and-forget: the mediator applies the ACL before
/// responding, so a reply adds no information, while waiting for one would
/// stall for the full timeout against a mediator that will never send it.
///
/// Best-effort like its twin — errors are logged, never propagated. The worst
/// case is an account left on the mediator's `global_acl_default`.
#[cfg(feature = "tsp")]
pub async fn set_client_acl_over_tsp(
    atm: &ATM,
    profile: &Arc<ATMProfile>,
    client_did: &str,
    mediator_did: &str,
    channel: &str,
    client_name: &str,
) {
    match try_set_client_acl_over_tsp(atm, profile, client_did, mediator_did).await {
        // Note the wording: *sent*, not *configured*. See the module docs.
        Ok(()) => debug!(
            channel,
            client_did = %client_did,
            client = client_name,
            "sent account/update to the mediator over TSP (delivery not confirmed)"
        ),
        Err(e) => debug!(
            channel,
            client_did = %client_did,
            error = %e,
            client = client_name,
            "could not send account/update over TSP (ACL unchanged)"
        ),
    }
}

/// [`set_client_acl_over_tsp`], returning the outcome instead of logging it,
/// for a caller that must not go on with its account closed.
///
/// `Err` means the mediator did not take it: the request could not be built,
/// the mediator refused it, or it did not answer the send in time. The send
/// is an HTTP POST the mediator answers only after it has run the task, so
/// every refusal of the task itself (proof, freshness, permission, a type it
/// withholds) is the POST's status and lands here.
///
/// `Ok` is the mediator's 200, which one case does not make a confirmation:
/// a mediator that does not know this task version at all files the message
/// as mail for itself and answers 200 just the same.
#[cfg(feature = "tsp")]
pub async fn try_set_client_acl_over_tsp(
    atm: &ATM,
    profile: &Arc<ATMProfile>,
    client_did: &str,
    mediator_did: &str,
) -> Result<(), AclSetupError> {
    // Bound the send so a stuck mediator can't hang the caller.
    const ACL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
    let send = async {
        let doc = build_account_update_document(atm, client_did, mediator_did)
            .await
            .map_err(|e| AclSetupError::Failed(e.to_string()))?;
        // Kept on one line: the TSP binding census finds this send by its text.
        let sent = atm.tsp().send(profile, mediator_did, &doc).await;
        sent.map_err(|e| AclSetupError::Failed(e.to_string()))
    };
    tokio::time::timeout(ACL_TIMEOUT, send)
        .await
        .unwrap_or(Err(AclSetupError::TimedOut(ACL_TIMEOUT)))
}

/// The `messaging/account/update/0.1` request that opens `client_did`'s account,
/// serialised as the bare Trust Task document TSP carries.
///
/// Bare on purpose: the TSP binding puts the document on the wire directly,
/// where DIDComm wraps it in a binding envelope whose `body` is the document.
/// The mediator's TSP arm recognises a request by parsing the payload and
/// matching its type, so what goes here has to be the document itself.
///
/// Signed by the client: mediator 0.62 refuses an unsigned `account/update`
/// (`e.p.proofRequired`), and the DIDComm arm's SDK signs its copy too.
#[cfg(feature = "tsp")]
async fn build_account_update_document(
    atm: &ATM,
    client_did: &str,
    mediator_did: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    use trust_tasks_rs::TrustTask;

    let payload: account::update::v0_2::Payload = account::update::v0_2::Payload::builder()
        .did(client_acl_hash(client_did))
        .acl(Some(build_own_account_acl()))
        .try_into()
        .map_err(|e| format!("account/update payload: {e:?}"))?;

    // `issuer`/`recipient` are set explicitly: the mediator's
    // `validate_basic` checks the document is addressed to it, and the TSP
    // envelope's sender is what authorises the change, so both have to be on
    // the document rather than inferred.
    let mut doc = TrustTask::for_payload(format!("urn:uuid:{}", uuid::Uuid::new_v4()), payload);
    doc.issuer = Some(client_did.to_string());
    doc.recipient = Some(mediator_did.to_string());
    // Mediator 0.62 refuses a document without `issuedAt` (SPEC §7.2: its
    // consumer policy bounds the duplicate-execution record by it), as
    // `e.p.expired`. Whole seconds, never in the future.
    doc.issued_at = Some(trust_tasks_rs::issued_at_now());

    let mut doc: TrustTask<serde_json::Value> = serde_json::from_value(serde_json::to_value(doc)?)?;
    let key = client_signing_key(atm, client_did).await?;
    crate::trust_task_sign::sign_in_place_with(&mut doc, &key).await?;
    Ok(serde_json::to_vec(&doc)?)
}

/// The client's own Ed25519 key, as the ATM holds it: the first of its DID's
/// `authentication` methods whose secret the ATM's resolver has. The same
/// choice the SDK makes when it signs a Trust Task for a profile.
#[cfg(feature = "tsp")]
async fn client_signing_key(
    atm: &ATM,
    client_did: &str,
) -> Result<crate::trust_task_sign::HolderKey, Box<dyn std::error::Error + Send + Sync>> {
    use affinidi_did_common::DocumentExt as _;
    use affinidi_tdk::secrets_resolver::SecretsResolver as _;
    use affinidi_tdk::secrets_resolver::secrets::KeyType;

    let tdk = atm.get_tdk();
    let resolved = tdk.did_resolver().resolve(client_did).await?;
    for kid in resolved.doc.find_authentication(None) {
        if let Some(secret) = tdk.secrets_resolver().get_secret(kid).await
            && secret.get_key_type() == KeyType::Ed25519
        {
            return Ok(crate::trust_task_sign::HolderKey::new(
                kid,
                secret.get_private_keymultibase()?,
            )?);
        }
    }
    Err(format!("no Ed25519 authentication key held for {client_did}").into())
}

/// SHA-256 hex of a DID — the mediator's per-account ACL key
/// (`sha256::digest(did)` in affinidi-messaging-sdk). Self-referential: a
/// client always provisions the account keyed by the hash of its own DID.
fn client_acl_hash(did: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(did);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

/// Build the wire-format ACL a client sets on its own mediator account.
///
/// Opens what the client's own traffic needs: sending and receiving, and
/// forwarded delivery both ways, which is how every reply from a VTA arrives.
/// The access-list mode is ExplicitDeny (denylist semantics).
///
/// **`anon_receive` and `create_invites` are left unset (VTI-B051).** Unset
/// means the mediator keeps its own value, which for a new account is the
/// operator's `global_acl_default`. Neither is something a client needs:
/// every VTA, VTC and client message is authcrypt, so names its sender, and
/// no client mints out-of-band invitations through the mediator. Opening
/// them here overrode an operator who had closed them, so anyone could fill
/// the mailbox anonymously. The self-manage flags are unset for the same
/// reason.
fn build_own_account_acl() -> account::update::v0_2::MediatorAcl {
    account::update::v0_2::MediatorAcl::builder()
        .blocked(Some(false))
        .local(Some(true))
        .send_messages(Some(true))
        .receive_messages(Some(true))
        .send_forwarded(Some(true))
        .receive_forwarded(Some(true))
        .access_list_mode(Some(
            account::update::v0_2::MediatorAclAccessListMode::ExplicitDeny,
        ))
        .try_into()
        .expect("MediatorAcl has no required member")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_acl_hash_matches_mediator_account_key_convention() {
        // Vector = sha256(did) hex, taken from a real mediator ACL entry — this
        // is exactly the account key the mediator derives, so a mismatch means
        // we would provision the wrong account.
        assert_eq!(
            client_acl_hash("did:key:z6MkovnNkdRq64BNcpZqpCnQGDhPe3g2cHeB35A5e7k4sNkS"),
            "30a923cb69a99f8247469b72ea5b45b534e9f52a09200f92ce72f44e16714136"
        );
    }

    #[test]
    fn client_acl_hash_is_64_char_lowercase_hex() {
        let h = client_acl_hash("did:webvh:QmExample:vta.example.com");
        assert_eq!(h.len(), 64);
        assert!(
            h.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }

    #[test]
    fn own_account_acl_opens_delivery_and_nothing_else() {
        // Serialized so the assertion is agnostic to the wire type's field-name
        // casing: every boolean set must be `true` except `blocked`, and the
        // forwarded-delivery flags (the whole point) must be present.
        let v = serde_json::to_value(build_own_account_acl()).expect("MediatorAcl serializes");
        let obj = v.as_object().expect("acl serializes to a JSON object");
        let mut saw_forwarded = false;
        for (field, value) in obj {
            let Some(b) = value.as_bool() else { continue };
            if field.to_ascii_lowercase().contains("block") {
                assert!(!b, "`{field}` must be false");
            } else {
                assert!(b, "`{field}` must be true");
            }
            if field.to_ascii_lowercase().contains("forwarded") {
                saw_forwarded = true;
            }
        }
        assert!(saw_forwarded, "the forwarded-delivery flags must be set");
    }

    /// VTI-B051: a client does not open its account to anonymous senders or
    /// to invite creation; those stay at the operator's mediator default.
    #[test]
    fn own_account_acl_leaves_anonymous_receive_and_invites_to_the_mediator() {
        let v = serde_json::to_value(build_own_account_acl()).expect("MediatorAcl serializes");
        let obj = v.as_object().expect("acl serializes to a JSON object");
        for (field, value) in obj {
            let f = field.to_ascii_lowercase();
            if f.contains("anon") || f.contains("invite") {
                assert!(value.is_null(), "`{field}` must be left unset, got {value}");
            }
        }
    }
}
