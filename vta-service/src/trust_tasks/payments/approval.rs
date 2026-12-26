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
use vta_payments::service::{Caller, Capabilities, Standing, Waiting};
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

fn rfc3339(time: std::time::SystemTime) -> String {
    crate::clock::rfc3339_secs(time)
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
    let now = crate::clock::now_secs_u64();
    let expires_at = u64::try_from(crate::clock::unix_secs(waiting.expires_at)).unwrap_or(0);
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
    // A community instrument: every administrator is asked, and
    // `paymentApprovals` of them (as many as there are, at most) decide.
    let governed = state
        .payments
        .service
        .governed(&waiting.instrument_id)
        .await
        .map_err(|error| crate::error::AppError::Internal(error.to_string()))?;
    if let Some(governed) = governed {
        return raise_to_administrators(state, waiting, governed, task_payload, challenge, thread)
            .await;
    }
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
        approval_reach: None,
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

/// A waiting payment on a community instrument, put to all its
/// administrators. Raised once while it is pending.
async fn raise_to_administrators(
    state: &AppState,
    waiting: &Waiting,
    governed: vta_payments::service::Governed,
    task_payload: Value,
    challenge: String,
    thread: Option<&str>,
) -> Result<(), crate::error::AppError> {
    let now = crate::clock::now_secs_u64();
    let digest = consent::payload_digest(uris::PAY, &task_payload)?;
    if governed.governors.is_empty()
        || consent::get_pending(&state.task_consent_ks, &digest, now)
            .await?
            .is_some()
    {
        return Ok(());
    }
    let everyone = u32::try_from(governed.governors.len()).unwrap_or(u32::MAX);
    let pending = PendingTaskConsent {
        wire_digest: consent::wire_digest(uris::PAY, &task_payload, &challenge)?,
        digest,
        correlator: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        type_uri: uris::PAY.to_owned(),
        requester_did: waiting.agent.clone(),
        approver_set: ADMINISTRATORS_SET.to_owned(),
        min_approvals: waiting.approvals.min(everyone).max(1),
        exclude_requester: false,
        challenge,
        approvals: Vec::new(),
        state_pin: None,
        guards: Default::default(),
        approval_reach: Some(administrators_reach(governed.context.as_deref())),
        subject_context: governed.context,
        requester_authorized: true,
        bound_approver: None,
        created_at: now,
        expires_at: u64::try_from(crate::clock::unix_secs(waiting.expires_at)).unwrap_or(0),
    };
    consent::store_pending(&state.task_consent_ks, &pending).await?;
    let class = super::super::class_for(uris::PAY)
        .ok_or_else(|| crate::error::AppError::Internal("payments/pay is unclassified".into()))?;
    let requests = super::super::consent_request::mint_signed_requests(
        state,
        &pending,
        &governed.governors,
        class,
        &[effect(waiting)],
        None,
        None,
        thread,
        None,
    )
    .await?;
    super::super::boxed_task(|| {
        super::super::consent_request::push_signed_requests(state, &requests)
    })
    .await;
    Ok(())
}

/// Whether a decision on `pending` is one whose proof of user verification
/// this module checks: a waiting payment or an unfreeze.
pub(crate) fn checks_proof(pending: &PendingTaskConsent) -> bool {
    pending.approver_set == APPROVER_SET
        || (pending.approver_set == ADMINISTRATORS_SET && pending.type_uri == uris::PAY)
}

/// The approver set of a change to a community instrument. Its members are
/// not configured: they are the administrators of the instrument's context
/// when each decision arrives (`administrators_now`).
pub(crate) const ADMINISTRATORS_SET: &str = "com.affinidi.payments.instrument-administrators";

/// The approve authority a change to a community instrument asks of its
/// administrators (VTI-APV-006): the instrument's context, the rule
/// `policy_gate::approval_reach` applies — an instrument in no context reaches
/// every one, so only approve scope `all` covers it.
fn administrators_reach(context: Option<&str>) -> consent::ApprovalReach {
    consent::ApprovalReach {
        contexts: context.map(str::to_owned).into_iter().collect(),
        all: context.is_none(),
    }
}

/// The effect of a change to a community instrument, as each administrator's
/// device shows it.
pub(crate) const EFFECT_CHANGE: &str = "payment.instrument.change";

/// How long the other administrators have to approve a change.
const QUORUM_WINDOW_SECS: u64 = 24 * 60 * 60;

/// Who may decide a pending change to a community instrument: the
/// administrators of the context it was raised for, read now.
pub(crate) async fn administrators_now(
    state: &AppState,
    pending: &PendingTaskConsent,
) -> Vec<String> {
    state
        .payments
        .service
        .administrators(pending.subject_context.as_deref())
        .await
}

/// The other administrators' approvals of exactly this request, taken (they
/// are spent by one use) for the handler to act on or hand back.
pub(super) struct Quorum {
    /// How many administrators other than the requester approved and still
    /// govern the instrument.
    pub(super) count: u32,
    grant: Option<consent::TaskConsentGrant>,
}

impl Quorum {
    /// Takes the approvals collected for `doc` as sent by `requester`.
    pub(super) async fn take(
        state: &AppState,
        requester: &str,
        doc: &trust_tasks_rs::TrustTask<Value>,
    ) -> Self {
        Self::take_for(
            state,
            requester,
            &doc.type_uri.for_routing().to_string(),
            &doc.payload,
        )
        .await
    }

    /// Takes the approvals collected for `payload` of `type_uri` as sent by
    /// `requester`.
    pub(super) async fn take_for(
        state: &AppState,
        requester: &str,
        type_uri: &str,
        payload: &Value,
    ) -> Self {
        let none = Self {
            count: 0,
            grant: None,
        };
        let Some(instrument) = payload.get("instrumentId").and_then(Value::as_str) else {
            return none;
        };
        let Ok(digest) = consent::payload_digest(type_uri, payload) else {
            return none;
        };
        let now = crate::clock::now_secs_u64();
        let Ok(Some(grant)) =
            consent::consume_grant(&state.task_consent_ks, requester, type_uri, &digest, now).await
        else {
            return none;
        };
        // Counted against who governs now, never who did when they approved.
        let governors = match state.payments.service.governed(instrument).await {
            Ok(Some(governed)) => governed.governors,
            _ => Vec::new(),
        };
        let count = grant
            .approvers
            .iter()
            .filter(|did| did.as_str() != requester && governors.contains(did))
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        Self {
            count: u32::try_from(count).unwrap_or(u32::MAX),
            grant: Some(grant),
        }
    }

    /// Hands the approvals back: the change was not made, so they are not spent.
    pub(super) async fn put_back(self, state: &AppState) {
        if let Some(grant) = self.grant
            && let Err(error) = consent::store_grant(&state.task_consent_ks, &grant).await
        {
            tracing::warn!(%error, "approvals of a change not made could not be kept");
        }
    }
}

/// Put a change to a community instrument to its other administrators, and
/// answer the requester that it is held. Raised once per request while it is
/// pending; the requester sends the same request again once enough approve.
pub(super) async fn ask_administrators(
    state: &AppState,
    requester: &str,
    doc: &trust_tasks_rs::TrustTask<Value>,
    instrument: &str,
    still_needed: u32,
) -> Result<(), crate::error::AppError> {
    let internal = |why: &str| crate::error::AppError::Internal(why.to_owned());
    let governed = state
        .payments
        .service
        .governed(instrument)
        .await
        .map_err(|error| internal(&error.to_string()))?
        .ok_or_else(|| internal("not a community instrument"))?;
    let others: Vec<String> = governed
        .governors
        .iter()
        .filter(|did| did.as_str() != requester)
        .cloned()
        .collect();
    if u32::try_from(others.len()).unwrap_or(u32::MAX) < still_needed {
        return Err(crate::error::AppError::Forbidden(
            "too few administrators govern this instrument to approve the change".into(),
        ));
    }
    let type_uri = doc.type_uri.for_routing().to_string();
    let digest = consent::payload_digest(&type_uri, &doc.payload)?;
    let now = crate::clock::now_secs_u64();
    if consent::get_pending(&state.task_consent_ks, &digest, now)
        .await?
        .is_some()
    {
        return Ok(());
    }
    let challenge = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let pending = PendingTaskConsent {
        wire_digest: consent::wire_digest(&type_uri, &doc.payload, &challenge)?,
        digest,
        correlator: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        type_uri: type_uri.clone(),
        requester_did: requester.to_owned(),
        approver_set: ADMINISTRATORS_SET.to_owned(),
        min_approvals: still_needed.max(1),
        exclude_requester: true,
        challenge,
        approvals: Vec::new(),
        state_pin: None,
        guards: Default::default(),
        subject_context: governed.context.clone(),
        requester_authorized: true,
        bound_approver: None,
        approval_reach: Some(administrators_reach(governed.context.as_deref())),
        created_at: now,
        expires_at: now + QUORUM_WINDOW_SECS,
    };
    consent::store_pending(&state.task_consent_ks, &pending).await?;
    let task = type_uri
        .rsplit("/spec/")
        .next()
        .unwrap_or(&type_uri)
        .to_owned();
    let mut effect = Effect::new(
        EFFECT_CHANGE,
        format!(
            "Change the community card \"{}\" ({task}), asked by {requester}",
            governed.label
        ),
    );
    let mut detail = serde_json::Map::new();
    for (name, value) in [
        ("instrumentId", json!(instrument)),
        ("task", json!(task)),
        ("requestedBy", json!(requester)),
        // What is asked, as it was sent: the approval is bound to its digest.
        ("request", doc.payload.clone()),
    ] {
        detail.insert(name.to_owned(), value);
    }
    effect.detail = Some(detail);
    let class = super::super::class_for(&type_uri)
        .ok_or_else(|| internal("a payments task is unclassified"))?;
    let requests = super::super::consent_request::mint_signed_requests(
        state,
        &pending,
        &others,
        class,
        &[effect],
        None,
        None,
        doc.thread_id.as_deref(),
        None,
    )
    .await?;
    super::super::boxed_task(|| {
        super::super::consent_request::push_signed_requests(state, &requests)
    })
    .await;
    Ok(())
}

/// Tell an instrument's owner it was frozen (`payments/instruments/frozen`).
/// Only for the freeze this request placed: the one standing was made by
/// `by` at `at`. A freeze sent again while one stands tells nobody. Best
/// effort: the instrument is already stopped, and its `freeze` member is the
/// record.
pub(super) async fn notify_frozen(
    state: &AppState,
    instrument: &str,
    by: &str,
    at: std::time::SystemTime,
    revoked: u64,
) {
    let standing = match state.payments.service.standing_freeze(instrument).await {
        Ok(Some(standing)) if standing.frozen_by == by && standing.frozen_at == at => standing,
        Ok(_) => return,
        Err(error) => {
            tracing::warn!(%error, "freeze not read; its owner was not told");
            return;
        }
    };
    let mut payload = json!({
        "instrumentId": standing.instrument_id,
        "label": standing.label,
        "freeze": { "by": standing.frozen_by, "at": rfc3339(standing.frozen_at) },
        "credentialsRevoked": revoked,
    });
    if let Some(four) = &standing.last_four {
        payload["lastFour"] = json!(four);
    }
    if let Some(reason) = &standing.reason {
        payload["freeze"]["reason"] = json!(reason);
    }
    // Sent only as the specification's own shape.
    type Notice = vti_specs::affinidi::payments::instruments::frozen::v0_1::Payload;
    if let Err(error) = serde_json::from_value::<Notice>(payload.clone()) {
        tracing::error!(%error, "a freeze notice is not its specification's shape; not sent");
        return;
    }
    // A community instrument's freeze is told to every administrator.
    let recipients = match state.payments.service.governed(instrument).await {
        Ok(Some(governed)) => governed.governors,
        _ => vec![standing.owner.clone()],
    };
    let vta_did = state.config.read().await.vta_did.clone();
    for recipient in recipients {
        let mut doc = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": uris::INSTRUMENTS_FROZEN,
            "recipient": recipient,
            "issuedAt": rfc3339(crate::clock::now()),
            "payload": payload,
        });
        if let Some(did) = &vta_did {
            doc["issuer"] = json!(did);
        }
        if !super::super::sign_outbound_request(state, &mut doc).await {
            tracing::warn!("a freeze notice could not be signed; its owner was not told");
            return;
        }
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        match super::super::step_up::push_to_device(
            state,
            &recipient,
            &doc,
            vti_common::trust_task_push::ATTEMPT_WINDOW,
        )
        .await
        {
            // Queued; whether it arrived is the delivery layer's.
            super::super::step_up::DevicePush::Queued { .. } => {
                tracing::debug!("a freeze notice was queued for the instrument's owner")
            }
            super::super::step_up::DevicePush::NoRoute { .. } => {
                tracing::warn!(
                    "no route to an instrument's owner; they were not told of its freeze"
                )
            }
            super::super::step_up::DevicePush::Refused => {}
        }
    }
}

/// The effect of lifting a freeze, as the owner's device shows it.
pub(crate) const EFFECT_UNFREEZE: &str = "payment.instrument.unfreeze";

/// How long the owner has to approve an unfreeze on their device.
const UNFREEZE_WINDOW_SECS: u64 = 600;

/// What the owner's decision to unfreeze is bound to: the instrument and the
/// freeze that stands on it. A later freeze is another decision.
fn bound_unfreeze(standing: &Standing) -> Value {
    json!({
        "instrumentId": standing.instrument_id,
        "frozenAt": rfc3339(standing.frozen_at),
        "frozenBy": standing.frozen_by,
    })
}

/// Put lifting the freeze on `instrument` to its owner's device. Called when
/// the owner asked to unfreeze and the instrument's rules want a proof that
/// they are present. Raised once per freeze while it is pending. Best
/// effort: the instrument stays frozen either way.
pub(super) async fn ask_unfreeze(
    state: &AppState,
    instrument: &str,
    asked_by: &str,
    thread: Option<&str>,
) {
    // Only ever put to one who decides for the instrument (its owner, or an
    // administrator of a community instrument), and only at their own asking.
    let standing = match state.payments.service.standing_freezes_of(asked_by).await {
        Ok(standing) => match standing.into_iter().find(|s| s.instrument_id == instrument) {
            Some(standing) => standing,
            None => return,
        },
        Err(error) => {
            tracing::warn!(%error, "freeze not read; its lifting was not put to the owner");
            return;
        }
    };
    if let Err(error) = raise_unfreeze(state, &standing, asked_by, thread).await {
        tracing::warn!(%error, "an unfreeze was not put to the owner's device");
    }
}

async fn raise_unfreeze(
    state: &AppState,
    standing: &Standing,
    asked_by: &str,
    thread: Option<&str>,
) -> Result<(), crate::error::AppError> {
    let now = crate::clock::now_secs_u64();
    let expires_at = now + UNFREEZE_WINDOW_SECS;
    let task_payload = bound_unfreeze(standing);
    let challenge = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let pending = PendingTaskConsent {
        digest: consent::payload_digest(uris::UNFREEZE, &task_payload)?,
        wire_digest: consent::wire_digest(uris::UNFREEZE, &task_payload, &challenge)?,
        correlator: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        type_uri: uris::UNFREEZE.to_owned(),
        requester_did: asked_by.to_owned(),
        approver_set: APPROVER_SET.to_owned(),
        min_approvals: 1,
        // Whoever asked, proven present, decides.
        exclude_requester: false,
        challenge,
        approvals: Vec::new(),
        state_pin: None,
        guards: Default::default(),
        subject_context: None,
        requester_authorized: true,
        bound_approver: Some(asked_by.to_owned()),
        approval_reach: None,
        created_at: now,
        expires_at,
    };
    if !consent::store_bound_pending(&state.task_consent_ks, &pending, expires_at).await? {
        return Ok(());
    }
    let card = match &standing.last_four {
        Some(four) => format!("{} ending {four}", standing.label),
        None => standing.label.clone(),
    };
    // The reason is its giver's own text: bounded, and shown as theirs.
    let reason: String = standing
        .reason
        .as_deref()
        .unwrap_or("no reason given")
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect();
    let mut effect = Effect::new(
        EFFECT_UNFREEZE,
        format!(
            "Unfreeze {card} and let it pay again. Frozen by {}: \"{reason}\"",
            standing.frozen_by
        ),
    );
    let mut detail = serde_json::Map::new();
    for (name, value) in [
        ("instrumentId", json!(standing.instrument_id)),
        ("frozenBy", json!(standing.frozen_by)),
        ("frozenAt", json!(rfc3339(standing.frozen_at))),
        ("reason", json!(standing.reason)),
        ("userVerification", json!("required")),
    ] {
        detail.insert(name.to_owned(), value);
    }
    effect.detail = Some(detail);
    let minted = async {
        let class = super::super::class_for(uris::UNFREEZE).ok_or_else(|| {
            crate::error::AppError::Internal("payments/unfreeze is unclassified".into())
        })?;
        super::super::consent_request::mint_signed_requests(
            state,
            &pending,
            &[asked_by.to_owned()],
            class,
            &[effect],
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
            if let Err(discard) =
                consent::discard_bound_pending(&state.task_consent_ks, &pending).await
            {
                tracing::warn!(error = %discard, "unfreeze consent request not withdrawn");
            }
            Err(error)
        }
    }
}

/// The owner's proven approval to lift a freeze: applied as the owner's own
/// `payments/unfreeze`, so it is refused wherever theirs would be.
async fn unfreeze_decided(
    state: &AppState,
    pending: &PendingTaskConsent,
    approver: &str,
    approved: bool,
    proof: Option<Proof>,
) {
    if !approved {
        return;
    }
    let now = crate::clock::now();
    // Spent here, whatever comes of it: one decision, one use.
    let spent = consent::consume_grant(
        &state.task_consent_ks,
        &pending.requester_did,
        uris::UNFREEZE,
        &pending.digest,
        u64::try_from(crate::clock::unix_secs(now)).unwrap_or(0),
    )
    .await;
    if !matches!(spent, Ok(Some(_))) {
        tracing::warn!("unfreeze approval had no unspent grant; ignored");
        return;
    }
    // Held here as well as in the decision handler: never without a proof.
    let Some(proof) = proof else {
        tracing::warn!("unfreeze approval without a proof of user verification; ignored");
        return;
    };
    // The freeze it was raised for, and no later one.
    let standing = match frozen_for(state, pending, approver).await {
        Ok(Some(standing)) => standing,
        Ok(None) => {
            tracing::info!("unfreeze approved for a freeze that no longer stands");
            return;
        }
        Err(error) => {
            tracing::warn!(%error, "freeze not read; the owner's approval was not applied");
            return;
        }
    };
    // Where the decider acts, from their live entry: an administrator of a
    // community instrument sees it through its context, not as its owner.
    let entry = super::super::helpers::acl_entry_of(state, approver).await;
    let acts_in = |context: &str| entry.as_ref().is_some_and(|e| e.can_act_in(context));
    let manage = super::super::helpers::did_holds_capability(
        state,
        approver,
        Capability::PaymentInstrumentManage,
    )
    .await;
    let owner = Caller {
        did: approver,
        capabilities: Capabilities {
            instrument_manage: manage,
            ..Capabilities::default()
        },
        acts_in: &acts_in,
        channel: proof.channel(),
        co_approvals: 0,
    };
    let request = json!({ "instrumentId": standing.instrument_id });
    // A community instrument: the other administrators' approvals of this
    // administrator's unfreeze request, which the request left unspent.
    let quorum = Quorum::take_for(state, approver, uris::UNFREEZE, &request).await;
    let owner = Caller {
        co_approvals: quorum.count,
        ..owner
    };
    let payload = match serde_json::from_value(request) {
        Ok(payload) => payload,
        Err(error) => {
            tracing::error!(%error, "approval is not an unfreeze payload");
            return;
        }
    };
    if let Err(error) = state
        .payments
        .service
        .unfreeze(&owner, &payload, true)
        .await
    {
        quorum.put_back(state).await;
        tracing::warn!(%error, "the owner's approval to unfreeze could not be applied");
    }
}

/// The freeze `pending` was raised for, if it still stands and is `owner`'s.
async fn frozen_for(
    state: &AppState,
    pending: &PendingTaskConsent,
    owner: &str,
) -> Result<Option<Standing>, vta_payments::service::ServiceError> {
    let mut found = None;
    for standing in state.payments.service.standing_freezes_of(owner).await? {
        let digest = consent::payload_digest(uris::UNFREEZE, &bound_unfreeze(&standing)).ok();
        if digest.as_deref() == Some(pending.digest.as_str()) {
            found = Some(standing);
        }
    }
    Ok(found)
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
    // Lifting a freeze is only ever put to the owner because the rules ask
    // for a proof: an approval of it without one is never enough.
    if pending.type_uri == uris::UNFREEZE {
        return Err(ProofRefusal::Required);
    }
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
    let now = crate::clock::now();
    let fresh = nested["issuedAt"]
        .as_str()
        .and_then(crate::clock::parse)
        .is_some_and(|at| {
            crate::clock::secs_between(now, at).unsigned_abs() <= NESTED_SKEW_SECS.unsigned_abs()
        });
    if !fresh {
        return Err(bad("the device key's decision is stale"));
    }
    if let Some(expires) = nested.get("expiresAt") {
        let live = expires
            .as_str()
            .and_then(crate::clock::parse)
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
    // A waiting payment on a community instrument is decided by its
    // administrators (membership was checked as each decided).
    let community = pending.approver_set == ADMINISTRATORS_SET && pending.type_uri == uris::PAY;
    if pending.approver_set != APPROVER_SET && !community {
        return;
    }
    if pending.type_uri == uris::UNFREEZE {
        if pending.bound_approver.as_deref() != Some(approver) {
            tracing::warn!("unfreeze decided by a party it was not put to; ignored");
            return;
        }
        return unfreeze_decided(state, pending, approver, approved, proof).await;
    }
    if pending.type_uri != uris::PAY {
        return;
    }
    if !community && pending.bound_approver.as_deref() != Some(approver) {
        tracing::warn!("payment consent decided by a party it was not put to; ignored");
        return;
    }
    let mut others = 0;
    let service = &state.payments.service;
    let now = crate::clock::now();
    // The approval is spent here, whatever comes of it: one decision, one use.
    if approved {
        let spent = consent::consume_grant(
            &state.task_consent_ks,
            &pending.requester_did,
            uris::PAY,
            &pending.digest,
            u64::try_from(crate::clock::unix_secs(now)).unwrap_or(0),
        )
        .await;
        let Ok(Some(grant)) = spent else {
            tracing::warn!("payment approval had no unspent grant; ignored");
            return;
        };
        if community {
            // Counted against who administers the context now.
            let now_admins = administrators_now(state, pending).await;
            let distinct: std::collections::BTreeSet<_> = grant
                .approvers
                .iter()
                .filter(|did| did.as_str() != approver && now_admins.contains(did))
                .collect();
            others = u32::try_from(distinct.len()).unwrap_or(u32::MAX);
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
    // Where the decider acts, from their live entry: an administrator of a
    // community instrument sees it through its context, not as its owner.
    let entry = super::super::helpers::acl_entry_of(state, approver).await;
    let acts_in = |context: &str| entry.as_ref().is_some_and(|e| e.can_act_in(context));
    let pay =
        super::super::helpers::did_holds_capability(state, approver, Capability::PaymentPay).await;
    let owner = Caller {
        did: approver,
        capabilities: Capabilities {
            pay,
            ..Capabilities::default()
        },
        acts_in: &acts_in,
        channel: proof.map_or(CHANNEL, Proof::channel),
        co_approvals: others,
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
