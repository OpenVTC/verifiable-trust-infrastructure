//! The community's payment cards (`payments/community/*/0.1`, feature `payments`;
//! payments design note §10, *Community cards in a VTC*; [`crate::community_payments`]).
//!
//! | task | who (read now) | how |
//! |---|---|---|
//! | `cards/enrol` | `vtc.payments.manage` unqualified | consent-gated ([`Act::ChangePaymentCard`]) |
//! | `cards/authorize` | the governor who enrolled the card, `vtc.payments.manage` unqualified | their bound step-up; never parked |
//! | `cards/limits`, `groups/open`, `cards/unfreeze`, `cards/delete` | `vtc.payments.manage` for the card | consent-gated |
//! | `cards/freeze`, `groups/close` | `vtc.payments.manage` for the card | at once: a stop |
//! | `cards/list`, `transactions/list` | `vtc.payments.manage` for the card | a read |
//! | `approvals/decide` | `vtc.payments.manage` for the card | the decider's bound step-up |
//! | `mine`, `pay`, `status` | an active member | `pay` and `status` only in a group the card is open to |
//!
//! A governor's consent-gated change takes the requester's operation-bound step-up and
//! the community's consent threshold of the other approvers for `vtc.payments.manage`
//! (the requester alone in single-administrator mode); it parks, and runs itself on the
//! last approval with every check made again. Nothing is sent to the VTA before that.
//!
//! `cards/authorize` carries a provider's authorization code, a credential while it
//! lives: it goes to the VTA and nowhere else ([`super::carries_credential`]).
//!
//! A card the caller may not see — no such card, a removed one, one the caller governs
//! no part of, or (for a member) one not open to a group of theirs now — is the same
//! `payments:instrumentNotFound`.

use serde_json::{Value, json};
use trust_tasks_rs::TrustTask;
use vti_common::error::AppError;
use vti_specs::affinidi::payments::community::{
    approvals::decide::v0_1 as decide, approvers::enrol::finish::v0_1 as approver_finish,
    approvers::enrol::start::v0_1 as approver_start, approvers::list::v0_1 as approver_list,
    approvers::notices::v0_1 as approver_notices, approvers::revoke::v0_1 as approver_revoke,
    cards::authorize::v0_1 as authorize, cards::delete::v0_1 as card_delete,
    cards::enrol::v0_1 as enrol, cards::freeze::v0_1 as freeze, cards::limits::v0_1 as limits,
    cards::list::v0_1 as cards_list, cards::unfreeze::v0_1 as unfreeze,
    groups::close::v0_1 as group_close, groups::open::v0_1 as group_open, mine::v0_1 as mine,
    pay::v0_1 as pay, status::v0_1 as status, transactions::list::v0_1 as transactions,
};
use vti_trust_task_server::reject::{extended_code, reject_with_code};

use super::routing::{Routes, on};
use super::{JoinAuthCtx, TrustTaskOutcome, app_error_to_reject, parse_spec_payload};
use crate::acl::admin_consent::Act;
use crate::acl::{AdminActor, Capability, ResourceQualifier};
use crate::community_payments::{
    self as cp, CardRecord, GroupOpening, MemberStepUp, PaymentRecord, WalletError, absorb,
    approval_for, community_payment, effective_status, governor_view, member_payment,
    reads_as_card_number, stamp, stricter,
};
use crate::server::AppState;

type Doc = TrustTask<Value>;

const INSTRUMENT_NOT_FOUND: &str = "payments:instrumentNotFound";
const GROUP_NOT_FOUND: &str = "payments:groupNotFound";
const REFERENCE_REUSED: &str = "payments:referenceReused";
const CARD_DATA_REFUSED: &str = "payments:cardDataRefused";
const NOT_APPROVABLE: &str = "payments:notApprovable";
const BUSY: &str = "payments:busy";
const MAX_AMOUNT_REQUIRED: &str = "payments:maxAmountRequired";
const WALLET_UNAVAILABLE: &str = "payments:walletUnavailable";
const WALLET_REFUSED: &str = "payments:walletRefused";
const AUTHORIZATION_REFUSED: &str = "payments:authorizationRefused";
const RAIL_UNAVAILABLE: &str = "payments:railUnavailable";
const REDIRECT_NOT_ALLOWED: &str = "payments:redirectNotAllowed";
const REDIRECT_REQUIRED: &str = "payments:redirectRequired";

/// `cards/authorize`: its request carries an authorization code.
pub(super) const CARDS_AUTHORIZE_TYPE: &str =
    <authorize::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// Register the community card tasks.
pub(super) fn register(routes: Routes) -> Routes {
    let routes = on!(routes, enrol::Payload => |state, ctx, doc| handle_enrol(state, ctx, doc));
    let routes =
        on!(routes, authorize::Payload => |state, ctx, doc| handle_authorize(state, ctx, doc));
    let routes =
        on!(routes, cards_list::Payload => |state, ctx, doc| handle_cards_list(state, ctx, doc));
    let routes = on!(routes, limits::Payload => |state, ctx, doc| handle_limits(state, ctx, doc));
    let routes = on!(routes, freeze::Payload => |state, ctx, doc| handle_freeze(state, ctx, doc));
    let routes =
        on!(routes, unfreeze::Payload => |state, ctx, doc| handle_unfreeze(state, ctx, doc));
    let routes =
        on!(routes, card_delete::Payload => |state, ctx, doc| handle_delete(state, ctx, doc));
    let routes =
        on!(routes, group_open::Payload => |state, ctx, doc| handle_group_open(state, ctx, doc));
    let routes =
        on!(routes, group_close::Payload => |state, ctx, doc| handle_group_close(state, ctx, doc));
    let routes = on!(routes, transactions::Payload => |state, ctx, doc| handle_transactions(state, ctx, doc));
    let routes = on!(routes, decide::Payload => |state, ctx, doc| handle_decide(state, ctx, doc));
    let routes = on!(routes, mine::Payload => |state, ctx, doc| handle_mine(state, ctx, doc));
    let routes = on!(routes, pay::Payload => |state, ctx, doc| handle_pay(state, ctx, doc));
    let routes = on!(routes, status::Payload => |state, ctx, doc| handle_status(state, ctx, doc));
    let routes = on!(routes, approver_start::Payload => |state, ctx, doc| handle_approver_start(state, ctx, doc));
    let routes = on!(routes, approver_finish::Payload => |state, ctx, doc| handle_approver_finish(state, ctx, doc));
    let routes = on!(routes, approver_list::Payload => |state, ctx, doc| handle_approver_list(state, ctx, doc));
    let routes = on!(routes, approver_revoke::Payload => |state, ctx, doc| handle_approver_revoke(state, ctx, doc));
    on!(routes, approver_notices::Payload => |state, ctx, doc| handle_approver_notices(state, ctx, doc))
}

// ─── shared ──────────────────────────────────────────────────────────────

/// Refuse with `code` where the task's specification declares it; anything else is
/// an internal error, never a code the task does not have.
fn refuse(
    doc: &Doc,
    code: &str,
    message: impl Into<String>,
    details: Option<Value>,
) -> TrustTaskOutcome {
    let uri = doc.type_uri.for_routing().to_string();
    let declared = vti_specs::schema_index::error_codes_for(&uri)
        .is_some_and(|codes| codes.iter().any(|c| c.code == code));
    if declared {
        return reject_with_code(doc, extended_code(code), message, details);
    }
    let message = message.into();
    tracing::warn!(task = %uri, code, %message, "a community card refusal this task does not declare");
    app_error_to_reject(doc, &AppError::Internal(message))
}

fn not_found(doc: &Doc) -> TrustTaskOutcome {
    refuse(
        doc,
        INSTRUMENT_NOT_FOUND,
        "no community card you may see has this identifier",
        None,
    )
}

/// The VTA's answer, as this task can say it.
fn wallet_reject(doc: &Doc, e: WalletError) -> TrustTaskOutcome {
    match e {
        WalletError::Unavailable(m) => refuse(doc, WALLET_UNAVAILABLE, m, None),
        WalletError::Refused { code, message } if code == "payments:busy" => {
            refuse(doc, BUSY, message, None)
        }
        // The VTA's own list decides the return address; its refusals keep their codes,
        // so a governor learns what to change.
        WalletError::Refused { code, .. } if code == REDIRECT_NOT_ALLOWED => refuse(
            doc,
            REDIRECT_NOT_ALLOWED,
            "`redirectUri` is not a return address the community's VTA lists for this rail, \
             character for character, or the rail takes none; nothing was enrolled",
            None,
        ),
        WalletError::Refused { code, .. } if code == REDIRECT_REQUIRED => refuse(
            doc,
            REDIRECT_REQUIRED,
            "the community's VTA lists several return addresses for this rail: name one of \
             them in `redirectUri`; nothing was enrolled",
            None,
        ),
        WalletError::Refused { code, message } => refuse(
            doc,
            WALLET_REFUSED,
            format!("the community's wallet refused: {message}"),
            Some(json!({ "code": code })),
        ),
    }
}

/// Answer with a response the specification admits; anything else is an internal
/// error, never sent.
fn answer<R: serde::de::DeserializeOwned + serde::Serialize>(
    doc: &Doc,
    value: Value,
) -> TrustTaskOutcome {
    match serde_json::from_value::<R>(value) {
        Ok(r) => vti_trust_task_server::reject::success_response(doc, r),
        Err(e) => app_error_to_reject(
            doc,
            &AppError::Internal(format!("a community card answer the schema refuses: {e}")),
        ),
    }
}

macro_rules! tri {
    ($doc:expr, $e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return app_error_to_reject($doc, &e),
        }
    };
}

macro_rules! ask {
    ($doc:expr, $e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return wallet_reject($doc, e),
        }
    };
}

macro_rules! gate {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(reject) => return reject,
        }
    };
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// The context at the VTA the cards are scoped to, or the refusal naming the
/// setting: `[payments] context`, else `vta_context`. Absent `[payments]` is off.
async fn wallet_context(state: &AppState, doc: &Doc) -> Result<String, TrustTaskOutcome> {
    let cfg = state.config.read().await;
    let Some(payments) = cfg.payments.as_ref() else {
        return Err(refuse(
            doc,
            WALLET_UNAVAILABLE,
            "this community has no payment cards: `[payments]` is not configured",
            None,
        ));
    };
    match payments.context.clone().or_else(|| cfg.vta_context.clone()) {
        Some(c) => Ok(c),
        None => Err(refuse(
            doc,
            WALLET_UNAVAILABLE,
            "set `[payments] context` (or `vta_context`): the context at the VTA the cards are in",
            None,
        )),
    }
}

async fn community_did(state: &AppState, doc: &Doc) -> Result<String, TrustTaskOutcome> {
    state
        .config
        .read()
        .await
        .vtc_did
        .clone()
        .filter(|d| !d.is_empty())
        .ok_or_else(|| {
            app_error_to_reject(doc, &AppError::Internal("VTC DID not configured".into()))
        })
}

fn card_qualifier(id: &str) -> ResourceQualifier {
    ResourceQualifier::Card(id.to_string())
}

/// A governor of `card_id`, and its record. Anyone who governs no part of it, and a
/// card that does not exist or was removed, is `instrumentNotFound`; a signer who
/// holds no `vtc.payments.manage` at all is `permissionDenied`.
async fn governed(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: &Doc,
    card_id: &str,
) -> Result<(AdminActor, CardRecord), TrustTaskOutcome> {
    let actor = super::capable_signer_any(state, ctx, doc, Capability::PaymentsManage).await?;
    wallet_context(state, doc).await?;
    if !actor.can(Capability::PaymentsManage, Some(&card_qualifier(card_id))) {
        return Err(not_found(doc));
    }
    match state.community_payments.card(card_id).await {
        Ok(Some(r)) if !r.removed => Ok((actor, r)),
        Ok(_) => Err(not_found(doc)),
        Err(e) => Err(app_error_to_reject(doc, &e)),
    }
}

/// Refuse a payload that carries what reads as a card number, before anything is
/// stored or sent.
fn no_card_data(doc: &Doc) -> Result<(), TrustTaskOutcome> {
    if reads_as_card_number(&doc.payload) {
        tracing::warn!(security_alert = true, task = %doc.type_uri, "a community card request carried what reads as a card number");
        return Err(refuse(
            doc,
            CARD_DATA_REFUSED,
            "the request carries what reads as a card number; nothing was stored or sent",
            None,
        ));
    }
    Ok(())
}

/// The card as it stands, read from the VTA and taken into the record. Without an
/// answer, the record's own copy.
async fn read_card(state: &AppState, record: &mut CardRecord) -> (Value, Value) {
    let (instrument, policy, _) = read_card_and_page(state, record).await;
    (instrument, policy)
}

/// [`read_card`], with the provider's page of a card not linked yet. The page is for the
/// governor who finishes the card and nobody else ([`finishes`]).
async fn read_card_and_page(
    state: &AppState,
    record: &mut CardRecord,
) -> (Value, Value, Option<Value>) {
    let payments = &state.community_payments;
    match payments
        .ask(cp::W_GET, json!({ "instrumentId": record.card_id }))
        .await
    {
        Ok(got) => {
            absorb(record, &got["instrument"]);
            record.policy = got["policy"].clone();
            let page = link_page(&got).cloned();
            (got["instrument"].clone(), got["policy"].clone(), page)
        }
        Err(_) => (json!({}), record.policy.clone(), None),
    }
}

async fn card_answer<R: serde::de::DeserializeOwned + serde::Serialize>(
    state: &AppState,
    doc: &Doc,
    record: &mut CardRecord,
    extra: Value,
) -> TrustTaskOutcome {
    let (instrument, policy) = read_card(state, record).await;
    tri!(doc, state.community_payments.put_card(record).await);
    let mut body = json!({ "card": governor_view(record, &instrument, &policy) });
    if let (Value::Object(b), Value::Object(e)) = (&mut body, extra) {
        b.extend(e);
    }
    answer::<R>(doc, body)
}

async fn consent(
    state: &AppState,
    actor: &AdminActor,
    doc: &Doc,
    subject: &str,
    what: &str,
) -> Result<(), TrustTaskOutcome> {
    super::acl_tasks::settle_consent_gate(
        state,
        actor,
        doc,
        Act::ChangePaymentCard,
        subject,
        what,
        what,
    )
    .await
}

/// The decider's gesture, bound to this one document.
async fn bound_gesture(
    state: &AppState,
    actor: &str,
    doc: &Doc,
    reason: &str,
) -> Result<(), TrustTaskOutcome> {
    use crate::acl::bound_step_up::{self, Gate};
    match bound_step_up::redeem_or_request(
        state,
        actor,
        &doc.type_uri.to_string(),
        &doc.payload,
        reason,
    )
    .await
    {
        Ok(Gate::Satisfied) => Ok(()),
        Ok(Gate::Required(request)) => Err(super::helpers::task_error_to_reject(
            doc,
            &crate::error::TaskError::step_up(request),
        )),
        Err(e) => Err(app_error_to_reject(doc, &e)),
    }
}

// ─── governors ───────────────────────────────────────────────────────────

async fn handle_enrol(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let actor =
        gate!(super::capable_signer(state, ctx, &doc, Capability::PaymentsManage, None).await);
    gate!(parse_spec_payload::<enrol::Payload>(&doc));
    gate!(no_card_data(&doc));
    let context = gate!(wallet_context(state, &doc).await);
    gate!(
        consent(
            state,
            &actor,
            &doc,
            "card:new",
            "enrol a community payment card"
        )
        .await
    );
    let payments = &state.community_payments;
    let _guard = payments.lock().await;
    let p = &doc.payload;
    let mut request = json!({
        "label": p["label"],
        "railId": p["railId"],
        "scope": { "kind": "contextTree", "path": context },
        "policy": p["policy"],
        "approval": approval_for(&p["policy"]),
    });
    // Exactly as the governors approved it. Only the VTA knows its list, so nothing is
    // checked, corrected or filled in here.
    if let Some(redirect) = p.get("redirectUri") {
        request["redirectUri"] = redirect.clone();
    }
    let enrolled = ask!(&doc, payments.ask(cp::W_ENROL, request).await);
    let instrument = &enrolled["instrument"];
    let mut record = CardRecord {
        card_id: str_of(instrument, "instrumentId").to_string(),
        enrolled_by: Some(actor.did.clone()),
        label: str_of(p, "label").to_string(),
        brand: None,
        last_four: None,
        status: "pending".into(),
        policy: p["policy"].clone(),
        groups: Default::default(),
        frozen: None,
        owed_revocations: vec![],
        removed: false,
        member_step_up: None,
    };
    absorb(&mut record, instrument);
    tracing::info!(card = %record.card_id, by = %actor.did, "community card enrolled");
    let extra = match enrolled.get("ownerActionUrl") {
        Some(u) => json!({ "ownerActionUrl": u }),
        None => json!({}),
    };
    card_answer::<enrol::Response>(state, &doc, &mut record, extra).await
}

/// Whether `actor` is the governor who finishes linking this card: the one who enrolled
/// it, still holding what enrolling takes. Whoever finishes chooses the account at the
/// provider, and the other governors consented to this governor's enrolment.
fn finishes(actor: &AdminActor, record: &CardRecord) -> bool {
    actor.can(Capability::PaymentsManage, None)
        && record.enrolled_by.as_deref() == Some(actor.did.as_str())
}

/// The provider's page for a card not linked yet, from the VTA's answer.
fn link_page(got: &Value) -> Option<&Value> {
    (got["instrument"]["status"] == "pending")
        .then(|| got.get("ownerActionUrl"))
        .flatten()
}

/// `cards/authorize`: pass the provider's `state` and `code` to the VTA, which holds what
/// makes the code usable. No other governor is asked again: this can change nothing of the
/// enrolment they consented to, and a parked document would keep the code.
///
/// Nothing here quotes the payload. The schema's own refusal does, so it is replaced.
async fn handle_authorize(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let actor =
        gate!(super::capable_signer(state, ctx, &doc, Capability::PaymentsManage, None).await);
    if parse_spec_payload::<authorize::Payload>(&doc).is_err() {
        return super::reject_with(
            &doc,
            trust_tasks_rs::RejectReason::MalformedRequest {
                reason: "the payload is not a `cardId`, `state` and `code` as the provider \
                         returned them (the detail is withheld: it could quote the code)"
                    .into(),
            },
        );
    }
    gate!(no_card_data(&doc));
    gate!(wallet_context(state, &doc).await);
    let card_id = str_of(&doc.payload, "cardId").to_string();
    let record = gate!(reread(state, &doc, &card_id).await);
    if !finishes(&actor, &record) {
        return app_error_to_reject(
            &doc,
            &AppError::Forbidden(
                "only the governor who enrolled this card finishes linking it: they choose the \
                 account at the provider"
                    .into(),
            ),
        );
    }
    gate!(
        bound_gesture(
            state,
            &actor.did,
            &doc,
            &format!(
                "finish linking the community payment card `{}`",
                record.label
            ),
        )
        .await
    );
    let payments = &state.community_payments;
    let _guard = payments.lock().await;
    let mut record = gate!(reread(state, &doc, &card_id).await);
    // Asked before the code is sent: a card already linked needs none, and a VTA that is
    // not there spends none.
    let got = match payments
        .ask(cp::W_GET, json!({ "instrumentId": card_id }))
        .await
    {
        Ok(got) => got,
        Err(WalletError::Unavailable(_)) => {
            return refuse(
                &doc,
                WALLET_UNAVAILABLE,
                "the community's VTA was not reached, so the authorization was not sent and is \
                 not used; send it again",
                None,
            );
        }
        Err(e) => return wallet_reject(&doc, e),
    };
    if got["instrument"]["status"] == "pending" {
        let sent = payments
            .ask(
                cp::W_AUTHORIZE,
                json!({
                    "instrumentId": card_id,
                    "state": doc.payload["state"],
                    "code": doc.payload["code"],
                }),
            )
            .await;
        match sent {
            Ok(linked) => absorb(&mut record, &linked["instrument"]),
            Err(e) => {
                tracing::info!(card = %card_id, by = %actor.did, "a community card's link was not finished");
                return authorize_reject(&doc, e);
            }
        }
    }
    let (instrument, policy, page) = read_card_and_page(state, &mut record).await;
    tri!(&doc, payments.put_card(&record).await);
    tracing::info!(card = %card_id, by = %actor.did, status = %record.status, "community card link handed to the VTA");
    let mut card = governor_view(&record, &instrument, &policy);
    if let Some(page) = page {
        card["ownerActionUrl"] = page;
    }
    answer::<authorize::Response>(&doc, json!({ "card": card }))
}

/// Why the VTA did not link the account. The VTA's own words are left out: it was sent the
/// code, and nothing it says back is worth the chance of repeating it.
fn authorize_reject(doc: &Doc, e: WalletError) -> TrustTaskOutcome {
    let (code, message, details) = match e {
        WalletError::Unavailable(_) => (
            WALLET_UNAVAILABLE,
            "the community's VTA did not answer, and may have used the authorization. List the \
             cards to see whether this one is linked; sending the same authorization again is safe",
            None,
        ),
        WalletError::Refused { code, .. } if code == AUTHORIZATION_REFUSED => (
            AUTHORIZATION_REFUSED,
            "no authorization is waiting for this card under that `state`, or the provider refused \
             the code. Nothing was linked. List the cards for the page to start again from",
            None,
        ),
        WalletError::Refused { code, .. } if code == RAIL_UNAVAILABLE => (
            RAIL_UNAVAILABLE,
            "the provider was not reached, and the code may be used up. Nothing is linked yet. \
             List the cards for the page to start again from",
            None,
        ),
        WalletError::Refused { code, .. } if code == CARD_DATA_REFUSED => (
            CARD_DATA_REFUSED,
            "the request carries what reads as a card number; nothing was linked",
            None,
        ),
        WalletError::Refused { code, .. } => (
            WALLET_REFUSED,
            "the community's wallet refused; nothing was linked",
            Some(json!({ "code": code })),
        ),
    };
    refuse(doc, code, message, details)
}

async fn handle_cards_list(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let actor =
        gate!(super::capable_signer_any(state, ctx, &doc, Capability::PaymentsManage).await);
    gate!(parse_spec_payload::<cards_list::Payload>(&doc));
    gate!(wallet_context(state, &doc).await);
    let payments = &state.community_payments;
    let mut cards = Vec::new();
    for mut record in tri!(&doc, payments.cards().await) {
        if record.removed
            || !actor.can(
                Capability::PaymentsManage,
                Some(&card_qualifier(&record.card_id)),
            )
        {
            continue;
        }
        let (instrument, policy, page) = read_card_and_page(state, &mut record).await;
        tri!(&doc, payments.put_card(&record).await);
        let mut card = governor_view(&record, &instrument, &policy);
        if let Some(page) = page.filter(|_| finishes(&actor, &record)) {
            card["ownerActionUrl"] = page;
        }
        cards.push(card);
    }
    answer::<cards_list::Response>(&doc, json!({ "cards": cards }))
}

async fn handle_limits(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    gate!(parse_spec_payload::<limits::Payload>(&doc));
    let member_step_up = gate!(member_step_up_of(&doc));
    let card_id = str_of(&doc.payload, "cardId").to_string();
    let (actor, _) = gate!(governed(state, ctx, &doc, &card_id).await);
    gate!(
        consent(
            state,
            &actor,
            &doc,
            &format!("card:{card_id}"),
            "change a community card's limits"
        )
        .await
    );
    let payments = &state.community_payments;
    let _guard = payments.lock().await;
    let mut record = gate!(reread(state, &doc, &card_id).await);
    let policy = doc.payload["policy"].clone();
    ask!(
        &doc,
        payments
            .ask(
                cp::W_POLICY,
                json!({
                    "instrumentId": card_id,
                    "policy": policy,
                    "approval": approval_for(&policy),
                }),
            )
            .await
    );
    if let Some(m) = member_step_up {
        record.member_step_up = m;
        tri!(&doc, payments.put_card(&record).await);
    }
    payments.settle_owed(&mut record).await;
    card_answer::<limits::Response>(state, &doc, &mut record, json!({})).await
}

/// The payload's `memberStepUp`, if sent: `Ok(None)` when absent,
/// `Ok(Some(None))` for `off`. An amount without `above`, or `above` without
/// one, is `malformedRequest` (CONVENTIONS rule 11).
#[allow(clippy::type_complexity)]
fn member_step_up_of(doc: &Doc) -> Result<Option<Option<MemberStepUp>>, TrustTaskOutcome> {
    match doc.payload.get("memberStepUp") {
        None => Ok(None),
        Some(v) => MemberStepUp::read(v)
            .map(|m| Some(m.stored()))
            .map_err(|reason| {
                super::reject_with(
                    doc,
                    trust_tasks_rs::RejectReason::MalformedRequest { reason },
                )
            }),
    }
}

/// The record again, under the lock, after a consent: it may have changed or gone.
async fn reread(
    state: &AppState,
    doc: &Doc,
    card_id: &str,
) -> Result<CardRecord, TrustTaskOutcome> {
    match state.community_payments.card(card_id).await {
        Ok(Some(r)) if !r.removed => Ok(r),
        Ok(_) => Err(not_found(doc)),
        Err(e) => Err(app_error_to_reject(doc, &e)),
    }
}

/// A stop: recorded here first, so the community pays nothing with the card from
/// this moment, then sent to the VTA, which revokes the card's unused credentials. A
/// VTA that cannot be reached leaves the freeze standing here and answers
/// `walletUnavailable`, to be sent again.
async fn handle_freeze(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    gate!(parse_spec_payload::<freeze::Payload>(&doc));
    let card_id = str_of(&doc.payload, "cardId").to_string();
    let (actor, _) = gate!(governed(state, ctx, &doc, &card_id).await);
    gate!(no_card_data(&doc));
    let payments = &state.community_payments;
    let _guard = payments.lock().await;
    let mut record = gate!(reread(state, &doc, &card_id).await);
    if record.frozen.is_none() {
        let mut mark = json!({ "by": actor.did, "at": stamp(crate::clock::now()) });
        if let Some(reason) = doc.payload.get("reason") {
            mark["reason"] = reason.clone();
        }
        record.frozen = Some(mark);
        tri!(&doc, payments.put_card(&record).await);
        tracing::warn!(card = %card_id, by = %actor.did, "community card frozen");
    }
    let mut ask_body = json!({ "instrumentId": card_id });
    if let Some(reason) = doc.payload.get("reason") {
        ask_body["reason"] = reason.clone();
    }
    let frozen = ask!(&doc, payments.ask(cp::W_FREEZE, ask_body).await);
    let revoked = frozen["credentialsRevoked"].as_u64().unwrap_or(0);
    card_answer::<freeze::Response>(
        state,
        &doc,
        &mut record,
        json!({ "credentialsRevoked": revoked }),
    )
    .await
}

async fn handle_unfreeze(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    gate!(parse_spec_payload::<unfreeze::Payload>(&doc));
    let card_id = str_of(&doc.payload, "cardId").to_string();
    let (actor, _) = gate!(governed(state, ctx, &doc, &card_id).await);
    gate!(
        consent(
            state,
            &actor,
            &doc,
            &format!("card:{card_id}"),
            "lift a community card's freeze"
        )
        .await
    );
    let payments = &state.community_payments;
    let _guard = payments.lock().await;
    let mut record = gate!(reread(state, &doc, &card_id).await);
    let lifted = ask!(
        &doc,
        payments
            .ask(cp::W_UNFREEZE, json!({ "instrumentId": card_id }))
            .await
    );
    // The VTA lifts nothing it wants proven; the community's rules say `never`, so
    // a `next` here means the card's rules were changed outside the community.
    if lifted.get("next").is_some() {
        return refuse(
            &doc,
            WALLET_REFUSED,
            "the community's wallet wants the owner verified before it lifts the freeze",
            Some(json!({ "code": "payments:ownerVerificationRequired" })),
        );
    }
    record.frozen = None;
    tracing::info!(card = %card_id, by = %actor.did, "community card unfrozen");
    card_answer::<unfreeze::Response>(state, &doc, &mut record, json!({})).await
}

async fn handle_delete(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    gate!(parse_spec_payload::<card_delete::Payload>(&doc));
    let card_id = str_of(&doc.payload, "cardId").to_string();
    let (actor, _) = gate!(governed(state, ctx, &doc, &card_id).await);
    gate!(
        consent(
            state,
            &actor,
            &doc,
            &format!("card:{card_id}"),
            "delete a community card"
        )
        .await
    );
    let payments = &state.community_payments;
    let _guard = payments.lock().await;
    let mut record = gate!(reread(state, &doc, &card_id).await);
    ask!(
        &doc,
        payments
            .ask(cp::W_DELETE, json!({ "instrumentId": card_id }))
            .await
    );
    // Its mandates went with it at the VTA; its payments keep their members here.
    record.removed = true;
    record.status = "removed".into();
    record.groups.clear();
    record.owed_revocations.clear();
    tri!(&doc, payments.put_card(&record).await);
    tracing::info!(card = %card_id, by = %actor.did, "community card deleted");
    let policy = record.policy.clone();
    answer::<card_delete::Response>(
        &doc,
        json!({ "card": governor_view(&record, &json!({}), &policy) }),
    )
}

async fn handle_group_open(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    gate!(parse_spec_payload::<group_open::Payload>(&doc));
    let p = doc.payload.clone();
    let card_id = str_of(&p, "cardId").to_string();
    let group_id = str_of(&p, "groupId").to_string();
    let (actor, _) = gate!(governed(state, ctx, &doc, &card_id).await);
    gate!(no_card_data(&doc));
    match crate::groups::get(state.directory.ks(), &group_id).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return refuse(
                &doc,
                GROUP_NOT_FOUND,
                "no group of this community has this identifier",
                None,
            );
        }
        Err(e) => return app_error_to_reject(&doc, &e),
    }
    let not_after = match crate::clock::parse(str_of(&p, "notAfter")) {
        Some(t) => t,
        None => {
            return app_error_to_reject(
                &doc,
                &AppError::Validation("notAfter is not an instant".into()),
            );
        }
    };
    let member_step_up = gate!(member_step_up_of(&doc)).flatten();
    let vtc_did = gate!(community_did(state, &doc).await);
    gate!(
        consent(
            state,
            &actor,
            &doc,
            &format!("card:{card_id}"),
            "open a community card to a group"
        )
        .await
    );
    let payments = &state.community_payments;
    let _guard = payments.lock().await;
    let mut record = gate!(reread(state, &doc, &card_id).await);
    // The new mandate first: a group re-opened never goes without one, and the old
    // one is revoked once the new one stands.
    let made = ask!(
        &doc,
        payments
            .ask(
                cp::W_MANDATE,
                json!({
                    "instrumentId": card_id,
                    "agent": vtc_did,
                    "terms": {
                        "kind": "open",
                        "notAfter": p["notAfter"],
                        "policy": p["policy"],
                        "sellers": p["sellers"],
                    },
                }),
            )
            .await
    );
    let mandate_id = str_of(&made["mandate"], "mandateId").to_string();
    if let Some(old) = record.groups.insert(
        group_id.clone(),
        GroupOpening {
            mandate_id,
            policy: p["policy"].clone(),
            sellers: p["sellers"].clone(),
            not_after,
            opened_at: crate::clock::now(),
            member_step_up,
        },
    ) {
        record.owed_revocations.push(old.mandate_id);
    }
    tri!(&doc, payments.put_card(&record).await);
    payments.settle_owed(&mut record).await;
    tracing::info!(card = %card_id, group = %group_id, by = %actor.did, "community card opened to a group");
    card_answer::<group_open::Response>(state, &doc, &mut record, json!({})).await
}

/// A stop: the group comes off the card here first — the mandate is given to this
/// community alone, so nothing can spend under it from that moment — then the
/// mandate is revoked at the VTA, or owed until it can be.
async fn handle_group_close(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    gate!(parse_spec_payload::<group_close::Payload>(&doc));
    let card_id = str_of(&doc.payload, "cardId").to_string();
    let group_id = str_of(&doc.payload, "groupId").to_string();
    let (actor, _) = gate!(governed(state, ctx, &doc, &card_id).await);
    let payments = &state.community_payments;
    let _guard = payments.lock().await;
    let mut record = gate!(reread(state, &doc, &card_id).await);
    if let Some(old) = record.groups.remove(&group_id) {
        record.owed_revocations.push(old.mandate_id);
        tri!(&doc, payments.put_card(&record).await);
        tracing::info!(card = %card_id, group = %group_id, by = %actor.did, "community card closed to a group");
    }
    payments.settle_owed(&mut record).await;
    card_answer::<group_close::Response>(state, &doc, &mut record, json!({})).await
}

async fn handle_transactions(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    gate!(parse_spec_payload::<transactions::Payload>(&doc));
    let p = &doc.payload;
    let card_id = str_of(p, "cardId").to_string();
    gate!(governed(state, ctx, &doc, &card_id).await);
    let mut ask_body = json!({ "instrumentId": card_id });
    for key in ["limit", "cursor"] {
        if let Some(v) = p.get(key) {
            ask_body[key] = v.clone();
        }
    }
    let payments = &state.community_payments;
    let page = ask!(&doc, payments.ask(cp::W_TRANSACTIONS, ask_body).await);
    let group = p.get("groupId").and_then(Value::as_str);
    let mut out = Vec::new();
    for payment in page["payments"].as_array().into_iter().flatten() {
        let Some(record) = tri!(&doc, payments.payment(str_of(payment, "reference")).await) else {
            continue;
        };
        if group.is_some_and(|g| g != record.group_id) {
            continue;
        }
        out.push(community_payment(payment, &record));
    }
    let mut body = json!({ "payments": out });
    if let Some(c) = page.get("nextCursor") {
        body["nextCursor"] = c.clone();
    }
    answer::<transactions::Response>(&doc, body)
}

/// One governor decides a payment no mandate covers, after a step-up bound to this
/// decision: approving gives the VTA a closed mandate for exactly that payment,
/// declining cancels it.
async fn handle_decide(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    gate!(parse_spec_payload::<decide::Payload>(&doc));
    let p = doc.payload.clone();
    let card_id = str_of(&p, "cardId").to_string();
    let reference = str_of(&p, "reference").to_string();
    let (actor, _) = gate!(governed(state, ctx, &doc, &card_id).await);
    let payments = &state.community_payments;
    let record = match tri!(&doc, payments.payment(&reference).await) {
        Some(r) if r.card_id == card_id => r,
        _ => return not_found(&doc),
    };
    let current = ask!(
        &doc,
        payments
            .ask(
                cp::W_STATUS,
                json!({ "instrumentId": card_id, "reference": reference })
            )
            .await
    );
    if str_of(&current["payment"], "state") != "awaitingApproval" {
        return refuse(
            &doc,
            NOT_APPROVABLE,
            "the payment is not waiting for approval",
            None,
        );
    }
    let vtc_did = gate!(community_did(state, &doc).await);
    gate!(bound_gesture(state, &actor.did, &doc, "decide a community card payment").await);
    let _guard = payments.lock().await;
    if str_of(&p, "decision") == "approve" {
        let payment = &current["payment"];
        ask!(
            &doc,
            payments
                .ask(
                    cp::W_MANDATE,
                    json!({
                        "instrumentId": card_id,
                        "agent": vtc_did,
                        "terms": {
                            "kind": "closed",
                            "reference": reference,
                            "seller": payment["seller"]["id"],
                            "amount": payment["amount"],
                            "notAfter": stamp(crate::clock::add(crate::clock::now(), std::time::Duration::from_secs(3_600))),
                        },
                    }),
                )
                .await
        );
    } else {
        ask!(
            &doc,
            payments
                .ask(
                    cp::W_CANCEL,
                    json!({ "instrumentId": card_id, "reference": reference })
                )
                .await
        );
    }
    tracing::info!(card = %card_id, decision = str_of(&p, "decision"), by = %actor.did, "community card payment decided");
    let after = ask!(
        &doc,
        payments
            .ask(
                cp::W_STATUS,
                json!({ "instrumentId": card_id, "reference": reference })
            )
            .await
    );
    answer::<decide::Response>(
        &doc,
        json!({ "payment": community_payment(&after["payment"], &record) }),
    )
}

// ─── members ─────────────────────────────────────────────────────────────

/// The member's directory entry and the groups they are an active member of now.
async fn active_groups(state: &AppState, did: &str) -> Result<Vec<String>, AppError> {
    let ks = state.directory.ks();
    let Some(card) = crate::directory::cards::by_did(ks, did).await? else {
        return Ok(vec![]);
    };
    Ok(crate::groups::groups_of(ks, &card.entry_id)
        .await?
        .into_iter()
        .filter(|m| m.state == "active")
        .map(|m| m.group_id)
        .collect())
}

/// The member a member's request is for, and whether a sign-in key the member
/// armed signed it (`PORTAL_SIGNING_SCOPE` names `mine`, `status` and `pay`; `pay`
/// then takes the member's own step-up — `handle_pay`). Either way an active
/// member now.
async fn member_reader(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: &Doc,
) -> Result<(String, bool), TrustTaskOutcome> {
    if let Some(signer) = ctx.verified_signer.as_deref() {
        let delegated = crate::member_portal::delegation::accept(
            state,
            signer,
            &doc.type_uri.to_string(),
            &doc.id.to_string(),
        )
        .await
        .map_err(|e| app_error_to_reject(doc, &e))?;
        if let Some(member) = delegated {
            return match crate::member_portal::active::active_member(state, &member).await {
                Ok(Some(_)) => Ok((member, true)),
                Ok(None) => Err(app_error_to_reject(
                    doc,
                    &AppError::Forbidden("not an active member of this community".into()),
                )),
                Err(e) => Err(app_error_to_reject(doc, &e)),
            };
        }
    }
    Ok((
        super::admin_tasks::member_signer(state, ctx, doc)
            .await?
            .did,
        false,
    ))
}

/// An amount as a person reads it: `25.00 USD`.
fn money_words(m: &Value) -> String {
    let amount = m.get("amount").and_then(Value::as_u64).unwrap_or(0);
    let currency = m.get("currency").and_then(Value::as_str).unwrap_or("");
    let places = match currency {
        "BIF" | "CLP" | "DJF" | "GNF" | "JPY" | "KMF" | "KRW" | "PYG" | "RWF" | "UGX" | "VND"
        | "VUV" | "XAF" | "XOF" | "XPF" => 0,
        "BHD" | "JOD" | "KWD" | "OMR" | "TND" => 3,
        _ => 2,
    };
    if places == 0 {
        return format!("{amount} {currency}");
    }
    let unit = 10u64.pow(places);
    format!(
        "{}.{:0width$} {currency}",
        amount / unit,
        amount % unit,
        width = places as usize
    )
}

/// The member's own step-up for a payment a sign-in key asked for: what their
/// device shows names the card, the group, the target and the ceiling (community
/// `pay` rule 5). A member with no factor is told what to do instead.
async fn member_payment_step_up(
    state: &AppState,
    doc: &Doc,
    member: &str,
    record: &CardRecord,
    group_id: &str,
    target: &str,
    max: &Value,
) -> Result<(), TrustTaskOutcome> {
    let factors = crate::acl::bound_step_up::payment_factors_of(state, member)
        .await
        .map_err(|e| app_error_to_reject(doc, &e))?;
    if factors.is_empty() {
        return Err(app_error_to_reject(
            doc,
            &AppError::Forbidden(
                "paying from this page needs your approval on a device of yours, and you have \
                 none enrolled at this community: enrol one from your wallet app (Payments → \
                 Approval devices), or pay from your own agent"
                    .into(),
            ),
        ));
    }
    let group = match crate::groups::get(state.directory.ks(), group_id).await {
        Ok(Some(g)) => g.name,
        _ => group_id.to_string(),
    };
    let card = match (&record.brand, &record.last_four) {
        (Some(b), Some(l)) => format!("{} ({b} ···· {l})", record.label),
        _ => record.label.clone(),
    };
    let reason = format!(
        "Pay up to {} at {target} with {card} for {group}",
        money_words(max)
    );
    use crate::acl::bound_step_up::{self, Gate};
    // The one door that offers the member's payment approvers as well.
    match bound_step_up::redeem_or_request_member_payment(
        state,
        member,
        &doc.type_uri.to_string(),
        &doc.payload,
        &reason,
    )
    .await
    {
        Ok(Gate::Satisfied) => Ok(()),
        Ok(Gate::Required(request)) => Err(super::helpers::task_error_to_reject(
            doc,
            &crate::error::TaskError::step_up(request),
        )),
        Err(e) => Err(app_error_to_reject(doc, &e)),
    }
}

// ─── a member's payment approvers ──────────────────────────────────────

/// The member, signing with a key of their own DID: never the portal's key or
/// a console key (enrolment's Authorization: such a key is what a payment
/// approver guards against).
async fn own_did_member(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: &Doc,
) -> Result<String, TrustTaskOutcome> {
    let (member, delegated) = member_reader(state, ctx, doc).await?;
    let console_key = match ctx.verified_signer.as_deref() {
        Some(signer) => crate::step_up_approver::is_delegated_key(state, signer)
            .await
            .map_err(|e| app_error_to_reject(doc, &e))?,
        None => false,
    };
    if delegated || console_key || ctx.verified_signer.as_deref() != Some(member.as_str()) {
        return Err(app_error_to_reject(
            doc,
            &AppError::Forbidden(
                "a payment approver is enrolled from your own wallet, signed as you; a sign-in \
                 key cannot enrol one"
                    .into(),
            ),
        ));
    }
    Ok(member)
}

fn approver_outcome<R: serde::de::DeserializeOwned + serde::Serialize>(
    doc: &Doc,
    result: Result<Value, crate::payment_approvers::Refusal>,
) -> TrustTaskOutcome {
    match result {
        Ok(payload) => answer::<R>(doc, payload),
        Err(crate::payment_approvers::Refusal::Code(code, message)) => {
            refuse(doc, code, message, None)
        }
        Err(crate::payment_approvers::Refusal::CodeWith(code, message, details)) => {
            refuse(doc, code, message, Some(details))
        }
        // Held for one of the member's payment approvers (`enrol/finish` rule 7).
        Err(crate::payment_approvers::Refusal::StepUp(request)) => {
            super::helpers::task_error_to_reject(doc, &crate::error::TaskError::step_up(request))
        }
        Err(crate::payment_approvers::Refusal::Denied(message)) => reject_with_code(
            doc,
            trust_tasks_rs::TrustTaskCode::Standard(trust_tasks_rs::StandardCode::PermissionDenied),
            message,
            None,
        ),
        Err(crate::payment_approvers::Refusal::Internal(e)) => app_error_to_reject(doc, &e),
    }
}

async fn handle_approver_start(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let member = gate!(own_did_member(state, ctx, &doc).await);
    gate!(parse_spec_payload::<approver_start::Payload>(&doc));
    approver_outcome::<approver_start::Response>(
        &doc,
        crate::payment_approvers::start(state, &member).await,
    )
}

async fn handle_approver_finish(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let member = gate!(own_did_member(state, ctx, &doc).await);
    let payload = gate!(parse_spec_payload::<approver_finish::Payload>(&doc));
    let statement = doc.payload.get("statement").cloned().unwrap_or(Value::Null);
    let type_uri = doc.type_uri.to_string();
    approver_outcome::<approver_finish::Response>(
        &doc,
        crate::payment_approvers::finish(
            state,
            &member,
            payload.enrollment_id.as_str(),
            payload.approver_did.as_str(),
            payload.label.as_ref().map(|l| l.to_string()),
            &statement,
            crate::payment_approvers::Operation {
                type_uri: &type_uri,
                payload: &doc.payload,
            },
        )
        .await,
    )
}

async fn handle_approver_list(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let (member, _) = gate!(member_reader(state, ctx, &doc).await);
    gate!(parse_spec_payload::<approver_list::Payload>(&doc));
    approver_outcome::<approver_list::Response>(
        &doc,
        crate::payment_approvers::list(state, &member).await,
    )
}

async fn handle_approver_revoke(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let (member, _) = gate!(member_reader(state, ctx, &doc).await);
    let payload = gate!(parse_spec_payload::<approver_revoke::Payload>(&doc));
    approver_outcome::<approver_revoke::Response>(
        &doc,
        crate::payment_approvers::revoke(state, &member, payload.approver_did.as_str()).await,
    )
}

async fn handle_mine(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let (member_did, _) = gate!(member_reader(state, ctx, &doc).await);
    gate!(parse_spec_payload::<mine::Payload>(&doc));
    gate!(wallet_context(state, &doc).await);
    let groups = tri!(&doc, active_groups(state, &member_did).await);
    let now = crate::clock::now();
    let mut cards = Vec::new();
    for record in tri!(&doc, state.community_payments.cards().await) {
        if record.removed {
            continue;
        }
        for (group_id, opening) in &record.groups {
            if !groups.contains(group_id) || opening.not_after <= now {
                continue;
            }
            let mut card = json!({
                "cardId": record.card_id,
                "label": record.label,
                "status": effective_status(&record, None),
                "groupId": group_id,
                "notAfter": stamp(opening.not_after),
            });
            if let Some(b) = &record.brand {
                card["brand"] = json!(b);
            }
            if let Some(l) = &record.last_four {
                card["lastFour"] = json!(l);
            }
            if let Some(m) = stricter(
                record.member_step_up.as_ref(),
                opening.member_step_up.as_ref(),
            ) {
                card["memberStepUp"] = m.to_wire();
            }
            cards.push(card);
        }
    }
    answer::<mine::Response>(&doc, json!({ "cards": cards }))
}

/// The opening a member pays under: the card open to `group_id`, which the member is
/// an active member of now, not past its end.
async fn member_opening(
    state: &AppState,
    doc: &Doc,
    member: &str,
    card_id: &str,
    group_id: &str,
) -> Result<(CardRecord, GroupOpening), TrustTaskOutcome> {
    let record = match state.community_payments.card(card_id).await {
        Ok(Some(r)) if !r.removed => r,
        Ok(_) => return Err(not_found(doc)),
        Err(e) => return Err(app_error_to_reject(doc, &e)),
    };
    let Some(opening) = record.groups.get(group_id).cloned() else {
        return Err(not_found(doc));
    };
    let groups = active_groups(state, member)
        .await
        .map_err(|e| app_error_to_reject(doc, &e))?;
    if !groups.iter().any(|g| g == group_id) || opening.not_after <= crate::clock::now() {
        return Err(not_found(doc));
    }
    Ok((record, opening))
}

async fn handle_pay(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let (member_did, delegated) = gate!(member_reader(state, ctx, &doc).await);
    gate!(parse_spec_payload::<pay::Payload>(&doc));
    gate!(no_card_data(&doc));
    let p = doc.payload.clone();
    let max_amount = p.get("maxAmount").cloned();
    // A sign-in key never spends alone (CONVENTIONS rule 9): it names a ceiling,
    // and the member's own device approves exactly this request.
    if delegated && max_amount.is_none() {
        return refuse(
            &doc,
            MAX_AMOUNT_REQUIRED,
            "a payment from a sign-in key must name maxAmount",
            None,
        );
    }
    let card_id = str_of(&p, "cardId").to_string();
    let group_id = str_of(&p, "groupId").to_string();
    let target = str_of(&p, "target").to_string();
    let member_reference = str_of(&p, "reference").to_string();
    let context = gate!(wallet_context(state, &doc).await);
    let (record, opening) =
        gate!(member_opening(state, &doc, &member_did, &card_id, &group_id).await);
    if record.frozen.is_some() {
        return refuse(
            &doc,
            WALLET_REFUSED,
            "the card is frozen",
            Some(json!({ "code": "payments:instrumentStopped" })),
        );
    }
    // A payment the member signs with their own DID waits for their device
    // where the card or the group asks (rule 7); a sign-in key's always does.
    let asks = stricter(
        record.member_step_up.as_ref(),
        opening.member_step_up.as_ref(),
    )
    .is_some_and(|m| m.asks(max_amount.as_ref()));
    if asks && max_amount.is_none() {
        return refuse(
            &doc,
            MAX_AMOUNT_REQUIRED,
            "this card asks your device to approve payments: name maxAmount",
            None,
        );
    }
    let step_up = delegated || asks;
    let reference = cp::vta_reference(&member_did, &member_reference);
    let payments = &state.community_payments;
    // Recorded before it is sent: a payment the VTA made always has its member here.
    match tri!(&doc, payments.payment(&reference).await) {
        Some(held)
            if held.card_id != card_id
                || held.group_id != group_id
                || held.target != target
                || held.max_amount != max_amount =>
        {
            return refuse(
                &doc,
                REFERENCE_REUSED,
                "this reference names an earlier payment with a different card, group, target \
                 or maxAmount",
                None,
            );
        }
        // Carrying on a payment already asked for takes no second step-up.
        Some(_) => {}
        None => {
            if step_up {
                gate!(
                    member_payment_step_up(
                        state,
                        &doc,
                        &member_did,
                        &record,
                        &group_id,
                        &target,
                        max_amount.as_ref().unwrap_or(&Value::Null),
                    )
                    .await
                );
            }
            tri!(
                &doc,
                payments
                    .put_payment(&PaymentRecord {
                        reference: reference.clone(),
                        card_id: card_id.clone(),
                        group_id: group_id.clone(),
                        member: member_did.clone(),
                        member_reference: member_reference.clone(),
                        target: target.clone(),
                        requested_at: crate::clock::now(),
                        max_amount: max_amount.clone(),
                    })
                    .await
            )
        }
    }
    let held = tri!(&doc, payments.payment(&reference).await)
        .ok_or_else(|| AppError::Internal("a payment record vanished".into()));
    let held = tri!(&doc, held);
    let mut ask = json!({
        "reference": reference,
        "instrumentId": card_id,
        "context": context,
        "target": target,
        "mandateId": opening.mandate_id,
    });
    if let Some(m) = &max_amount {
        ask["maxAmount"] = m.clone();
    }
    let paid = ask!(&doc, payments.ask(cp::W_PAY, ask).await);
    let mut body = json!({
        "payment": member_payment(&paid["payment"], &held),
        "next": paid["next"],
    });
    for key in ["wait", "delivery"] {
        if let Some(v) = paid.get(key) {
            body[key] = v.clone();
        }
    }
    answer::<pay::Response>(&doc, body)
}

async fn handle_status(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let (member_did, _) = gate!(member_reader(state, ctx, &doc).await);
    gate!(parse_spec_payload::<status::Payload>(&doc));
    gate!(wallet_context(state, &doc).await);
    let card_id = str_of(&doc.payload, "cardId").to_string();
    let reference = cp::vta_reference(&member_did, str_of(&doc.payload, "reference"));
    let payments = &state.community_payments;
    let held = match tri!(&doc, payments.payment(&reference).await) {
        Some(r) if r.card_id == card_id && r.member == member_did => r,
        _ => return not_found(&doc),
    };
    let got = ask!(
        &doc,
        payments
            .ask(
                cp::W_STATUS,
                json!({ "instrumentId": card_id, "reference": reference })
            )
            .await
    );
    answer::<status::Response>(
        &doc,
        json!({ "payment": member_payment(&got["payment"], &held) }),
    )
}

/// `approvers/notices`: the signer is the approver itself, by its own
/// `did:key` — never a member, never the portal's key. Who may read is
/// `payment_approvers::notices`'s to decide.
async fn handle_approver_notices(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: Doc,
) -> TrustTaskOutcome {
    let Some(signer) = ctx.verified_signer.clone() else {
        return super::reject_with(&doc, trust_tasks_rs::RejectReason::ProofRequired);
    };
    let payload = gate!(parse_spec_payload::<approver_notices::Payload>(&doc));
    approver_outcome::<approver_notices::Response>(
        &doc,
        crate::payment_approvers::notices(
            state,
            &signer,
            payload.after.as_ref().map(|a| a.as_str()),
        )
        .await,
    )
}
