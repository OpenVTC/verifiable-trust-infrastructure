//! The owner's approval of a waiting payment (payments.md §8;
//! `payments/_shared/0.1/CONVENTIONS.md` §5).
//!
//! A payment the owner's mandates do not cover waits. The VTA then asks the
//! instrument's owner, and only them, through task consent: one
//! `task-consent/request` bound to the owner, whose one effect,
//! `payment.authorize`, shows what the VTA fetched from the seller. The
//! owner's signed decision is turned into exactly what the owner could have
//! sent themselves: a mandate for that one payment, or its denial. So every
//! rule about who may approve what stays in `vta_payments::service`.

use serde_json::{Value, json};
use vta_payments::model::PaymentReference;
use vta_payments::service::{Caller, Capabilities, Waiting};
use vti_common::acl::Capability;

use super::uris;
use crate::policy::consent::{self, PendingTaskConsent};
use crate::policy::effects::Effect;
use crate::server::AppState;

/// The approver set a payment's consent request names. It has no members of
/// its own: each request is bound to the instrument's owner.
pub(crate) const APPROVER_SET: &str = "com.affinidi.payments.instrument-owner";

/// The effect kind a consent surface renders for a payment.
pub(crate) const EFFECT_KIND: &str = "payment.authorize";

/// The audit channel of a change made on the owner's signed decision.
const CHANNEL: &str = "task-consent";

/// What the owner's decision is bound to: the payment, who asked, who is
/// paid and how much. A seller asking for anything else is another request.
fn bound(waiting: &Waiting) -> Value {
    json!({
        "instrumentId": waiting.instrument_id,
        "reference": waiting.reference.as_str(),
        "agent": waiting.agent,
        "seller": waiting.seller_id,
        "amount": { "amount": waiting.amount.amount, "currency": waiting.amount.currency.as_str() },
    })
}

fn digest(waiting: &Waiting) -> Option<String> {
    consent::payload_digest(uris::PAY, &bound(waiting)).ok()
}

fn rfc3339(time: chrono::DateTime<chrono::Utc>) -> String {
    time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// What the owner's device shows. The seller's name is the seller's own
/// text, bounded and marked by whether its identity was verified.
fn effect(waiting: &Waiting) -> Effect {
    let seller: String = waiting
        .seller_name
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect();
    let checked = if waiting.seller_verified {
        "identity verified"
    } else {
        "identity NOT verified"
    };
    let card = match &waiting.last_four {
        Some(four) => format!("{} ending {four}", waiting.label),
        None => waiting.label.clone(),
    };
    let mut effect = Effect::new(
        EFFECT_KIND,
        format!(
            "Pay {} to \"{seller}\" ({checked}) with {card}",
            waiting.amount.shown()
        ),
    );
    let mut detail = serde_json::Map::new();
    for (name, value) in [
        ("instrumentId", json!(waiting.instrument_id)),
        ("reference", json!(waiting.reference.as_str())),
        ("agent", json!(waiting.agent)),
        ("seller", json!(waiting.seller_id)),
        ("sellerName", json!(seller)),
        ("sellerVerified", json!(waiting.seller_verified)),
        ("amount", json!(waiting.amount.amount)),
        ("currency", json!(waiting.amount.currency.as_str())),
        ("expiresAt", json!(rfc3339(waiting.expires_at))),
        (
            "userVerification",
            json!(if waiting.needs_proof {
                "required"
            } else {
                "notRequired"
            }),
        ),
    ] {
        detail.insert(name.to_owned(), value);
    }
    effect.detail = Some(detail);
    effect
}

/// Ask the owner about the waiting payment in `payment` (a `pay` response's
/// `payment`). Raised once per payment and terms: asking again while it
/// waits re-rings nothing. Best effort: the payment waits either way, and
/// the owner can still decide with `payments/mandates/create` or `cancel`.
pub(super) async fn ask_owner(state: &AppState, payment: &Value, thread: Option<&str>) {
    let (Some(instrument), Some(reference)) = (
        payment["instrumentId"].as_str(),
        payment["reference"]
            .as_str()
            .and_then(|reference| PaymentReference::new(reference).ok()),
    ) else {
        return;
    };
    let waiting = match state.payments.service.waiting(instrument, &reference).await {
        Ok(Some(waiting)) => waiting,
        Ok(None) => return,
        Err(error) => {
            tracing::warn!(%error, "waiting payment not read; its owner was not asked");
            return;
        }
    };
    if let Err(error) = raise(state, &waiting, thread).await {
        tracing::warn!(%error, "the owner was not asked about a waiting payment");
    }
}

async fn raise(
    state: &AppState,
    waiting: &Waiting,
    thread: Option<&str>,
) -> Result<(), crate::error::AppError> {
    let now = u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0);
    let expires_at = u64::try_from(waiting.expires_at.timestamp()).unwrap_or(0);
    if expires_at <= now {
        return Ok(());
    }
    let task_payload = bound(waiting);
    // 256 bits: the replay nonce and the wire digest's salt.
    let challenge = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let pending = PendingTaskConsent {
        digest: consent::payload_digest(uris::PAY, &task_payload)?,
        wire_digest: consent::wire_digest(uris::PAY, &task_payload, &challenge)?,
        correlator: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        type_uri: uris::PAY.to_owned(),
        requester_did: waiting.agent.clone(),
        approver_set: APPROVER_SET.to_owned(),
        min_approvals: 1,
        // An owner paying through their own agent identity still decides.
        exclude_requester: false,
        challenge,
        approvals: Vec::new(),
        state_pin: None,
        guards: Default::default(),
        subject_context: None,
        requester_authorized: true,
        bound_approver: Some(waiting.owner.clone()),
        created_at: now,
        expires_at,
    };
    if !consent::store_bound_pending(&state.task_consent_ks, &pending, expires_at).await? {
        return Ok(());
    }
    let minted = async {
        let class = super::super::class_for(uris::PAY).ok_or_else(|| {
            crate::error::AppError::Internal("payments/pay is unclassified".into())
        })?;
        super::super::consent_request::mint_signed_requests(
            state,
            &pending,
            std::slice::from_ref(&waiting.owner),
            class,
            &[effect(waiting)],
            None,
            None,
            thread,
            None,
        )
        .await
    }
    .await;
    match minted {
        Ok(requests) => {
            super::super::boxed_task(|| {
                super::super::consent_request::push_signed_requests(state, &requests)
            })
            .await;
            Ok(())
        }
        Err(error) => {
            // Nobody was asked: withdraw it, so the agent's next ask raises it again.
            if let Err(discard) =
                consent::discard_bound_pending(&state.task_consent_ks, &pending).await
            {
                tracing::warn!(error = %discard, "payment consent request not withdrawn");
            }
            Err(error)
        }
    }
}

/// How the owner was verified on their device for an approval, beyond the
/// device's signature (conventions §5 item 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Proof {
    /// A passkey of the owner's own DID.
    Passkey,
    /// The passkey the owner's device enrolled as its user-verification key.
    DevicePasskey,
    /// The device's hardware user-verification key.
    HardwareKey,
    /// The device's passkey-sealed user-verification key.
    PrfSealedKey,
    /// The device's PIN, checked here.
    Pin,
}

impl Proof {
    /// The audit channel of an approval made with this proof.
    fn channel(self) -> &'static str {
        match self {
            Self::Passkey => "task-consent+passkey",
            Self::DevicePasskey => "task-consent+device-passkey",
            Self::HardwareKey => "task-consent+hardware-key",
            Self::PrfSealedKey => "task-consent+prf-sealed-key",
            Self::Pin => "task-consent+pin",
        }
    }
}

/// Why a decision's proof of user verification does not stand.
#[derive(Debug)]
pub(crate) enum ProofRefusal {
    /// The instrument's rules ask for one and the decision carries none.
    Required,
    /// One was carried and does not verify. The text names no secret.
    Invalid(&'static str),
}

/// How far a nested decision's `issuedAt` may be from now, either way.
const NESTED_SKEW_SECS: i64 = 300;

/// The waiting payment `pending` was raised for, as it waits now.
async fn waiting_for(
    state: &AppState,
    pending: &PendingTaskConsent,
    owner: &str,
) -> Result<Option<Waiting>, vta_payments::service::ServiceError> {
    Ok(state
        .payments
        .service
        .waiting_of(owner)
        .await?
        .into_iter()
        .find(|waiting| {
            waiting.agent == pending.requester_did
                && digest(waiting).as_deref() == Some(pending.digest.as_str())
        }))
}

/// Check what an owner's decision on a waiting payment carries as proof that
/// the owner was verified on their device, and whether the instrument's
/// rules ask for one. Called by the `task-consent/decision` handler before it
/// records the decision, once the signer is known to be the owner.
///
/// A proof that is carried is always verified. One is required only of an
/// approval, and only where the rules, read now, say so.
pub(crate) async fn check_proof(
    state: &AppState,
    pending: &PendingTaskConsent,
    owner: &str,
    doc: &trust_tasks_rs::TrustTask<Value>,
    approving: bool,
) -> Result<Option<Proof>, ProofRefusal> {
    use vta_sdk::protocols::device_management::{
        EXT_UV_CONSENT, UvKeyMaterial, uv_pin_grant_message,
    };
    let decision = &doc.payload;
    let (Some(challenge), Some(payload_digest)) = (
        decision["challenge"].as_str(),
        decision["payloadDigest"].as_str(),
    ) else {
        return Err(ProofRefusal::Invalid("the decision names no challenge"));
    };
    let evidence = decision.get("evidence");
    let device = decision.get("ext").and_then(|ext| ext.get(EXT_UV_CONSENT));
    let uv_key = super::super::helpers::device_uv_key(state, owner).await;

    let proof = match (evidence, device) {
        (Some(_), Some(_)) => {
            return Err(ProofRefusal::Invalid("a decision carries one proof"));
        }
        (Some(evidence), None) => {
            if evidence["kind"] != "webauthn" {
                return Err(ProofRefusal::Invalid(
                    "only webauthn evidence is verified here",
                ));
            }
            let assertion = evidence["assertion"].clone();
            match uv_key.as_ref().map(|key| &key.enrolment.key) {
                // The passkey this device enrolled.
                Some(UvKeyMaterial::Webauthn {
                    credential_id,
                    public_key_multibase,
                    rp_id,
                    origin,
                }) => {
                    let assertion = serde_json::from_value(assertion)
                        .map_err(|_| ProofRefusal::Invalid("not a WebAuthn assertion"))?;
                    crate::operations::vault::oob_sign_in::verify_passkey(
                        &assertion,
                        challenge,
                        credential_id,
                        public_key_multibase,
                        rp_id,
                        origin,
                        owner,
                    )
                    .await
                    .map_err(|_| ProofRefusal::Invalid("the passkey assertion does not verify"))?;
                    Some(Proof::DevicePasskey)
                }
                // A passkey of the owner's own DID.
                _ => {
                    let assertion = serde_json::from_value(assertion)
                        .map_err(|_| ProofRefusal::Invalid("not a WebAuthn assertion"))?;
                    super::super::step_up::verify_webauthn_gate(
                        state, owner, owner, challenge, &assertion,
                    )
                    .await
                    .map_err(|_| ProofRefusal::Invalid("the passkey assertion does not verify"))?;
                    Some(Proof::Passkey)
                }
            }
        }
        (None, Some(device)) => {
            let Some(uv_key) = &uv_key else {
                return Err(ProofRefusal::Invalid(
                    "no user-verification key is enrolled for this device",
                ));
            };
            match &uv_key.enrolment.key {
                UvKeyMaterial::HardwareKey { did } => {
                    nested_decision(state, device, did, challenge, payload_digest).await?;
                    Some(Proof::HardwareKey)
                }
                UvKeyMaterial::PrfSealedKey { did } => {
                    nested_decision(state, device, did, challenge, payload_digest).await?;
                    Some(Proof::PrfSealedKey)
                }
                UvKeyMaterial::VtaPin { .. } => {
                    let proof = device["pinProof"]
                        .as_str()
                        .ok_or(ProofRefusal::Invalid("a PIN approval carries pinProof"))?;
                    super::super::helpers::check_device_pin(
                        state,
                        owner,
                        uv_key,
                        &uv_pin_grant_message(payload_digest),
                        proof,
                        "payment-approval",
                    )
                    .await
                    .map_err(|_| ProofRefusal::Invalid("the PIN proof was refused"))?;
                    Some(Proof::Pin)
                }
                _ => {
                    return Err(ProofRefusal::Invalid(
                        "this device's user-verification key proves nothing here",
                    ));
                }
            }
        }
        (None, None) => None,
    };
    if proof.is_some() || !approving {
        return Ok(proof);
    }
    // No proof on an approval: the rules, as they stand, decide. A payment
    // no longer waiting needs none, since nothing will be approved; rules
    // that cannot be read are taken to ask for it.
    match waiting_for(state, pending, owner).await {
        Ok(Some(waiting)) if !waiting.needs_proof => Ok(None),
        Ok(None) => Ok(None),
        Ok(Some(_)) | Err(_) => Err(ProofRefusal::Required),
    }
}

/// Verify the second `task-consent/decision` a device's own user-verification
/// key made: for this VTA, fresh, approving, over the same challenge and
/// digest as the owner's decision, and signed by exactly `uv_did`.
async fn nested_decision(
    state: &AppState,
    device: &Value,
    uv_did: &str,
    challenge: &str,
    payload_digest: &str,
) -> Result<(), ProofRefusal> {
    let bad = ProofRefusal::Invalid;
    let nested = device
        .get("decision")
        .filter(|nested| nested.is_object())
        .ok_or(bad("this device's approval carries its key's decision"))?;
    if nested["type"] != vta_sdk::trust_tasks::TASK_TASK_CONSENT_DECISION_0_2 {
        return Err(bad("the device key's decision is not a decision"));
    }
    let vta_did = state.config.read().await.vta_did.clone();
    if vta_did.is_none() || nested["recipient"].as_str() != vta_did.as_deref() {
        return Err(bad("the device key's decision is not addressed here"));
    }
    let now = chrono::Utc::now();
    let fresh = nested["issuedAt"]
        .as_str()
        .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok())
        .is_some_and(|at| {
            (now - at.with_timezone(&chrono::Utc)).num_seconds().abs() <= NESTED_SKEW_SECS
        });
    if !fresh {
        return Err(bad("the device key's decision is stale"));
    }
    if let Some(expires) = nested.get("expiresAt") {
        let live = expires
            .as_str()
            .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok())
            .is_some_and(|at| at > now);
        if !live {
            return Err(bad("the device key's decision has expired"));
        }
    }
    let inner = &nested["payload"];
    if inner["decision"] != "approve"
        || inner["challenge"].as_str() != Some(challenge)
        || inner["payloadDigest"].as_str() != Some(payload_digest)
        || inner.get("evidence").is_some()
    {
        return Err(bad("the device key's decision approves something else"));
    }
    let signer = vta_sdk::trust_task_proof::verify_approval_proof_value(
        nested,
        &vta_sdk::trust_task_proof::TrustTaskVmResolver::did_key_only(),
    )
    .await
    .map_err(|_| bad("the device key's decision does not verify"))?;
    if signer != uv_did || nested["issuer"].as_str() != Some(uv_did) {
        return Err(bad("not signed by this device's user-verification key"));
    }
    Ok(())
}

/// The owner's decision on a waiting payment, from the `task-consent/decision`
/// handler once it has verified and recorded it. Approved: a mandate for
/// exactly that payment, given as the owner. Declined: the payment is denied.
///
/// Either is done as the owner and through the owner's own tasks, so it is
/// refused exactly where the owner's own request would be: without
/// `PaymentPay`, for an instrument they do not own, or for terms that are no
/// longer what the payment waits for. Best effort: a decision that could not
/// be applied leaves the payment waiting, to lapse with the seller's request.
pub(crate) async fn consent_decided(
    state: &AppState,
    pending: &PendingTaskConsent,
    approver: &str,
    approved: bool,
    proof: Option<Proof>,
) {
    if pending.approver_set != APPROVER_SET || pending.type_uri != uris::PAY {
        return;
    }
    if pending.bound_approver.as_deref() != Some(approver) {
        tracing::warn!("payment consent decided by a party it was not put to; ignored");
        return;
    }
    let service = &state.payments.service;
    let now = chrono::Utc::now();
    // The approval is spent here, whatever comes of it: one decision, one use.
    if approved {
        let spent = consent::consume_grant(
            &state.task_consent_ks,
            &pending.requester_did,
            uris::PAY,
            &pending.digest,
            u64::try_from(now.timestamp()).unwrap_or(0),
        )
        .await;
        if !matches!(spent, Ok(Some(_))) {
            tracing::warn!("payment approval had no unspent grant; ignored");
            return;
        }
    }
    let waiting = match waiting_for(state, pending, approver).await {
        Ok(waiting) => waiting,
        Err(error) => {
            tracing::warn!(%error, "waiting payments not read; the owner's decision was not applied");
            return;
        }
    };
    let Some(waiting) = waiting else {
        // It ended, or the seller now asks for something else.
        tracing::info!("payment consent decided for a payment no longer waiting on those terms");
        return;
    };
    // Checked by the decision handler before it recorded the approval; held
    // here too, so no other caller can approve past the instrument's rules.
    if approved && waiting.needs_proof && proof.is_none() {
        tracing::warn!("payment approval without the proof its instrument asks for; ignored");
        return;
    }
    let nowhere = |_: &str| false;
    let pay =
        super::super::helpers::did_holds_capability(state, approver, Capability::PaymentPay).await;
    let owner = Caller {
        did: approver,
        capabilities: Capabilities {
            pay,
            ..Capabilities::default()
        },
        acts_in: &nowhere,
        channel: proof.map_or(CHANNEL, Proof::channel),
    };
    let applied = if approved {
        let payload = serde_json::from_value(json!({
            "instrumentId": waiting.instrument_id,
            "agent": waiting.agent,
            "terms": {
                "kind": "closed",
                "reference": waiting.reference.as_str(),
                "seller": waiting.seller_id,
                "amount": bound(&waiting)["amount"],
                "notAfter": rfc3339(waiting.expires_at),
            },
        }));
        match payload {
            Ok(payload) => service
                .create_mandate(&owner, &payload, now)
                .await
                .map(drop),
            Err(error) => {
                tracing::error!(%error, "approval is not a mandates/create payload");
                return;
            }
        }
    } else {
        let payload = serde_json::from_value(json!({
            "instrumentId": waiting.instrument_id,
            "reference": waiting.reference.as_str(),
        }));
        match payload {
            Ok(payload) => service.cancel(&owner, &payload, now).await.map(drop),
            Err(error) => {
                tracing::error!(%error, "denial is not a cancel payload");
                return;
            }
        }
    };
    if let Err(error) = applied {
        tracing::warn!(%error, approved, "the owner's decision on a payment was not applied");
    }
}
