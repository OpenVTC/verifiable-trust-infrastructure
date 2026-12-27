//! Community payment cards: the `payments/community/*/0.1` tasks a VTC serves (the draft
//! `payments/*` family under `trust-tasks.affinidi.com`; payments design note, *Community cards
//! in a VTC*).
//!
//! The community's DID owns each card at the community's own VTA. Administrators holding
//! `vtc.payments.manage` (unqualified, or `card:<cardId>`) govern it; each group a card is open
//! to has its own mandate there; a member asks the community to pay and it pays under their
//! group's mandate.
//!
//! - **Governors**: `cards/{enrol,authorize,list,limits,freeze,unfreeze,delete}`,
//!   `groups/{open,close}`, `transactions/list` and `approvals/decide`. A change that can start or widen spending
//!   (enrol, limits, open, unfreeze, delete) is parked for the other approvers
//!   ([`VtcError::Parked`]) and runs on the last approval. A stop (freeze, close) runs at once.
//!   Deciding a payment takes the decider's step-up, bound to that one request.
//! - **Members**: `mine`, `pay` and `status`, and their own approval devices:
//!   `approvers/{list,revoke}`. Enrolling one (`approvers/enrol/{start,finish}`) is the
//!   wallet's: it needs the device's own enrolment statement, signed as the member, and,
//!   once the member holds an approver, that approver's step-up.
//! - **Approvers**: `approvers/notices`, signed by the approver's own `did:key`: every
//!   enrolment, held enrolment and removal of its member's approvers.
//!
//! No request or answer here has a member for a card number, and the community refuses any
//! request that carries what reads as one. A card is shown by brand and last four digits.
//!
//! Sent as every `acl/*` call is ([`crate::acl`]), signed with a [`HolderKey`] or over the
//! client's session. Requests are validated against the published schema before they are sent;
//! replies are decoded into the generated `Response` types.

use serde_json::{Value, json};
use trust_tasks_rs::validate::ValidatedPayload;

use crate::{HolderKey, VtcClient, VtcError};

/// The generated wire types, re-exported so a caller names the reply types without depending
/// on `vti-specs` itself.
pub use vti_specs::affinidi::payments::community::{
    approvals::decide::v0_1 as decide,
    approvers::{
        list::v0_1 as approvers_list, notices::v0_1 as approvers_notices,
        revoke::v0_1 as approvers_revoke,
    },
    cards::{
        authorize::v0_1 as cards_authorize, delete::v0_1 as cards_delete,
        enrol::v0_1 as cards_enrol, freeze::v0_1 as cards_freeze, limits::v0_1 as cards_limits,
        list::v0_1 as cards_list, unfreeze::v0_1 as cards_unfreeze,
    },
    groups::{close::v0_1 as groups_close, open::v0_1 as groups_open},
    mine::v0_1 as mine,
    pay::v0_1 as pay,
    status::v0_1 as status,
    transactions::list::v0_1 as transactions_list,
};

/// The Type URI of each task, read off the generated payloads.
pub mod task {
    use trust_tasks_rs::Payload;

    pub const CARDS_ENROL: &str = <super::cards_enrol::Payload as Payload>::TYPE_URI;
    pub const CARDS_AUTHORIZE: &str = <super::cards_authorize::Payload as Payload>::TYPE_URI;
    pub const CARDS_LIST: &str = <super::cards_list::Payload as Payload>::TYPE_URI;
    pub const CARDS_LIMITS: &str = <super::cards_limits::Payload as Payload>::TYPE_URI;
    pub const CARDS_FREEZE: &str = <super::cards_freeze::Payload as Payload>::TYPE_URI;
    pub const CARDS_UNFREEZE: &str = <super::cards_unfreeze::Payload as Payload>::TYPE_URI;
    pub const CARDS_DELETE: &str = <super::cards_delete::Payload as Payload>::TYPE_URI;
    pub const GROUPS_OPEN: &str = <super::groups_open::Payload as Payload>::TYPE_URI;
    pub const GROUPS_CLOSE: &str = <super::groups_close::Payload as Payload>::TYPE_URI;
    pub const TRANSACTIONS_LIST: &str = <super::transactions_list::Payload as Payload>::TYPE_URI;
    pub const DECIDE: &str = <super::decide::Payload as Payload>::TYPE_URI;
    pub const MINE: &str = <super::mine::Payload as Payload>::TYPE_URI;
    pub const PAY: &str = <super::pay::Payload as Payload>::TYPE_URI;
    pub const STATUS: &str = <super::status::Payload as Payload>::TYPE_URI;
    pub const APPROVERS_LIST: &str = <super::approvers_list::Payload as Payload>::TYPE_URI;
    pub const APPROVERS_NOTICES: &str = <super::approvers_notices::Payload as Payload>::TYPE_URI;
    pub const APPROVERS_REVOKE: &str = <super::approvers_revoke::Payload as Payload>::TYPE_URI;
}

/// `payload` for `type_uri`, once it validates against that task's published schema.
///
/// # Errors
/// [`VtcError::InvalidPayload`] for a payload out of schema, or a Type URI that is not one of
/// the community card tasks.
pub fn checked(type_uri: &str, payload: Value) -> Result<Value, VtcError> {
    fn v<P: ValidatedPayload>(p: &Value) -> Result<(), VtcError> {
        P::validate_value(p).map_err(|e| VtcError::InvalidPayload(e.to_string()))
    }
    match type_uri {
        task::CARDS_ENROL => v::<cards_enrol::Payload>(&payload)?,
        // The schema's own words quote what they refuse, and the code is a credential.
        task::CARDS_AUTHORIZE => {
            cards_authorize::Payload::validate_value(&payload).map_err(|_| {
                VtcError::InvalidPayload(
                    "the card id, `state` or `code` is not one the provider could have returned"
                        .into(),
                )
            })?
        }
        task::CARDS_LIST => v::<cards_list::Payload>(&payload)?,
        task::CARDS_LIMITS => v::<cards_limits::Payload>(&payload)?,
        task::CARDS_FREEZE => v::<cards_freeze::Payload>(&payload)?,
        task::CARDS_UNFREEZE => v::<cards_unfreeze::Payload>(&payload)?,
        task::CARDS_DELETE => v::<cards_delete::Payload>(&payload)?,
        task::GROUPS_OPEN => v::<groups_open::Payload>(&payload)?,
        task::GROUPS_CLOSE => v::<groups_close::Payload>(&payload)?,
        task::TRANSACTIONS_LIST => v::<transactions_list::Payload>(&payload)?,
        task::DECIDE => v::<decide::Payload>(&payload)?,
        task::MINE => v::<mine::Payload>(&payload)?,
        task::PAY => v::<pay::Payload>(&payload)?,
        task::STATUS => v::<status::Payload>(&payload)?,
        other => {
            return Err(VtcError::InvalidPayload(format!(
                "{other} is not a payments/community task"
            )));
        }
    }
    Ok(payload)
}

/// The error codes `type_uri` declares, for decoding a refusal.
#[must_use]
pub fn declared(type_uri: &str) -> &'static [trust_tasks_rs::DeclaredErrorCode] {
    match type_uri {
        task::CARDS_ENROL => cards_enrol::ERROR_CODES,
        task::CARDS_AUTHORIZE => cards_authorize::ERROR_CODES,
        task::CARDS_LIST => cards_list::ERROR_CODES,
        task::CARDS_LIMITS => cards_limits::ERROR_CODES,
        task::CARDS_FREEZE => cards_freeze::ERROR_CODES,
        task::CARDS_UNFREEZE => cards_unfreeze::ERROR_CODES,
        task::CARDS_DELETE => cards_delete::ERROR_CODES,
        task::GROUPS_OPEN => groups_open::ERROR_CODES,
        task::GROUPS_CLOSE => groups_close::ERROR_CODES,
        task::TRANSACTIONS_LIST => transactions_list::ERROR_CODES,
        task::DECIDE => decide::ERROR_CODES,
        task::MINE => mine::ERROR_CODES,
        task::PAY => pay::ERROR_CODES,
        task::STATUS => status::ERROR_CODES,
        _ => &[],
    }
}

/// What a group may spend under a card, for [`VtcClient::payments_groups_open`].
#[derive(Debug, Clone)]
pub struct GroupOpening<'a> {
    pub card_id: &'a str,
    pub group_id: &'a str,
    /// The group's limits (`Policy`: `{ "lines": [ … ] }`). They count only the group's own
    /// payments; the card's limits count everything.
    pub policy: Value,
    /// `{ "kind": "anyVerified" }`, or `{ "kind": "only", "sellers": [ … ] }`.
    pub sellers: Value,
    /// When the group's use of the card ends (RFC 3339).
    pub not_after: &'a str,
    /// Whether the group's members' own payments ask their device (`MemberStepUp`,
    /// CONVENTIONS rule 11). `None` is off; the card's own setting applies as well.
    pub member_step_up: Option<Value>,
}

impl VtcClient {
    /// One community card task, checked against its schema, signed with `key` (or over the
    /// session) and decoded into `R`.
    async fn payments_task<R: serde::de::DeserializeOwned>(
        &self,
        type_uri: &str,
        payload: Value,
        key: &HolderKey,
    ) -> Result<R, VtcError> {
        let payload = checked(type_uri, payload)?;
        self.acl_task(type_uri, payload, key, declared(type_uri))
            .await
    }

    /// `payments/community/cards/enrol/0.1` — enrol a card at the community's VTA, its owner
    /// the community. Takes `vtc.payments.manage` unqualified; parked for the other approvers.
    /// The answer's `ownerActionUrl`, when present, is the provider's page where the card is
    /// entered — the card number goes there, never through the community. For a rail that
    /// links an account, [`Self::payments_cards_authorize`] then finishes the card.
    ///
    /// `redirect_uri` is for a rail that links an account: the address the provider returns
    /// the cardholder to, equal to one the VTA's operator lists. `None` is enough when one is
    /// listed.
    ///
    /// # Errors
    /// [`VtcError::Parked`] while it waits for approval; [`VtcError::InvalidPayload`] out of
    /// schema; the VTC's refusal otherwise (`walletUnavailable`, `walletRefused`,
    /// `redirectNotAllowed`, `redirectRequired`, …).
    pub async fn payments_cards_enrol(
        &self,
        label: &str,
        rail_id: &str,
        policy: Value,
        redirect_uri: Option<&str>,
        key: &HolderKey,
    ) -> Result<cards_enrol::Response, VtcError> {
        let mut body = json!({ "label": label, "railId": rail_id, "policy": policy });
        if let Some(redirect) = redirect_uri {
            body["redirectUri"] = json!(redirect);
        }
        self.payments_task(task::CARDS_ENROL, body, key).await
    }

    /// `payments/community/cards/authorize/0.1` — finish linking a card the signer enrolled:
    /// hand the community the `state` and `code` the provider returned to the signer's
    /// browser. Never parked; it takes the signer's step-up, bound to this request, so without
    /// the gesture the refusal carries `stepUpRequest`.
    ///
    /// The `code` is a single-use credential. No error here quotes it.
    ///
    /// # Errors
    /// The VTC's refusal: `authorizationRefused` and `railUnavailable` (start again from the
    /// card's `ownerActionUrl` in [`Self::payments_cards_list`]), `walletUnavailable` (the code
    /// may have been used; sending it again is safe), `permissionDenied` for a governor who
    /// did not enrol the card, `instrumentNotFound`.
    pub async fn payments_cards_authorize(
        &self,
        card_id: &str,
        state: &str,
        code: &str,
        key: &HolderKey,
    ) -> Result<cards_authorize::Response, VtcError> {
        self.payments_task(
            task::CARDS_AUTHORIZE,
            json!({ "cardId": card_id, "state": state, "code": code }),
            key,
        )
        .await
    }

    /// `payments/community/cards/list/0.1` — the cards the signer governs.
    ///
    /// # Errors
    /// The VTC's refusal (`permissionDenied` without `vtc.payments.manage`).
    pub async fn payments_cards_list(
        &self,
        key: &HolderKey,
    ) -> Result<cards_list::Response, VtcError> {
        self.payments_task(task::CARDS_LIST, json!({}), key).await
    }

    /// `payments/community/cards/limits/0.1` — replace a card's limits. Parked.
    ///
    /// # Errors
    /// As [`Self::payments_cards_enrol`]; `instrumentNotFound` for a card the signer does not
    /// govern.
    ///
    /// `member_step_up` (`MemberStepUp`: `{"mode": "off" | "always" | "above", "above"?: Money}`)
    /// replaces whether a member's own payments ask their device (CONVENTIONS rule 11);
    /// `None` leaves it as it is.
    pub async fn payments_cards_limits(
        &self,
        card_id: &str,
        policy: Value,
        member_step_up: Option<Value>,
        key: &HolderKey,
    ) -> Result<cards_limits::Response, VtcError> {
        let mut body = json!({ "cardId": card_id, "policy": policy });
        if let Some(m) = member_step_up {
            body["memberStepUp"] = m;
        }
        self.payments_task(task::CARDS_LIMITS, body, key).await
    }

    /// `payments/community/cards/freeze/0.1` — stop a card at once. Never parked: it holds at
    /// the community before the VTA is asked, and the VTA revokes the card's unused
    /// credentials.
    ///
    /// # Errors
    /// `walletUnavailable` when the VTA was not reached — the freeze still holds at the
    /// community; send it again.
    pub async fn payments_cards_freeze(
        &self,
        card_id: &str,
        reason: Option<&str>,
        key: &HolderKey,
    ) -> Result<cards_freeze::Response, VtcError> {
        let mut body = json!({ "cardId": card_id });
        if let Some(r) = reason {
            body["reason"] = json!(r);
        }
        self.payments_task(task::CARDS_FREEZE, body, key).await
    }

    /// `payments/community/cards/unfreeze/0.1` — lift a freeze. Parked.
    ///
    /// # Errors
    /// As [`Self::payments_cards_enrol`].
    pub async fn payments_cards_unfreeze(
        &self,
        card_id: &str,
        key: &HolderKey,
    ) -> Result<cards_unfreeze::Response, VtcError> {
        self.payments_task(task::CARDS_UNFREEZE, json!({ "cardId": card_id }), key)
            .await
    }

    /// `payments/community/cards/delete/0.1` — remove a card from the community's VTA, and
    /// every group's use of it. Parked. Its payments keep their members at the community.
    ///
    /// # Errors
    /// As [`Self::payments_cards_enrol`].
    pub async fn payments_cards_delete(
        &self,
        card_id: &str,
        key: &HolderKey,
    ) -> Result<cards_delete::Response, VtcError> {
        self.payments_task(task::CARDS_DELETE, json!({ "cardId": card_id }), key)
            .await
    }

    /// `payments/community/groups/open/0.1` — open a card to a group's members, or replace
    /// the terms of a group it is open to. Parked.
    ///
    /// # Errors
    /// As [`Self::payments_cards_enrol`]; `groupNotFound`.
    pub async fn payments_groups_open(
        &self,
        opening: GroupOpening<'_>,
        key: &HolderKey,
    ) -> Result<groups_open::Response, VtcError> {
        let mut body = json!({
            "cardId": opening.card_id,
            "groupId": opening.group_id,
            "policy": opening.policy,
            "sellers": opening.sellers,
            "notAfter": opening.not_after,
        });
        if let Some(m) = opening.member_step_up {
            body["memberStepUp"] = m;
        }
        self.payments_task(task::GROUPS_OPEN, body, key).await
    }

    /// `payments/community/groups/close/0.1` — end a group's use of a card at once. Never
    /// parked.
    ///
    /// # Errors
    /// The VTC's refusal (`instrumentNotFound`).
    pub async fn payments_groups_close(
        &self,
        card_id: &str,
        group_id: &str,
        key: &HolderKey,
    ) -> Result<groups_close::Response, VtcError> {
        self.payments_task(
            task::GROUPS_CLOSE,
            json!({ "cardId": card_id, "groupId": group_id }),
            key,
        )
        .await
    }

    /// `payments/community/transactions/list/0.1` — a card's payments, each with the member
    /// and group it was made for; one group's with `group_id`.
    ///
    /// # Errors
    /// The VTC's refusal (`instrumentNotFound`, `walletUnavailable`).
    pub async fn payments_transactions_list(
        &self,
        card_id: &str,
        group_id: Option<&str>,
        cursor: Option<&str>,
        limit: Option<u32>,
        key: &HolderKey,
    ) -> Result<transactions_list::Response, VtcError> {
        let mut body = json!({ "cardId": card_id });
        if let Some(g) = group_id {
            body["groupId"] = json!(g);
        }
        if let Some(c) = cursor {
            body["cursor"] = json!(c);
        }
        if let Some(l) = limit {
            body["limit"] = json!(l);
        }
        self.payments_task(task::TRANSACTIONS_LIST, body, key).await
    }

    /// `payments/community/approvals/decide/0.1` — approve or decline a payment waiting for a
    /// governor (`reference` as `transactions/list` shows it). Takes the decider's step-up,
    /// bound to this one request; without the gesture the refusal carries `stepUpRequest`.
    ///
    /// # Errors
    /// The VTC's refusal (`notApprovable`, `instrumentNotFound`, `walletRefused`).
    pub async fn payments_decide(
        &self,
        card_id: &str,
        reference: &str,
        approve: bool,
        key: &HolderKey,
    ) -> Result<decide::Response, VtcError> {
        self.payments_task(
            task::DECIDE,
            json!({
                "cardId": card_id,
                "reference": reference,
                "decision": if approve { "approve" } else { "decline" },
            }),
            key,
        )
        .await
    }

    /// `payments/community/mine/0.1` — the cards open to the member's groups.
    ///
    /// # Errors
    /// The VTC's refusal.
    pub async fn payments_mine(&self, key: &HolderKey) -> Result<mine::Response, VtcError> {
        self.payments_task(task::MINE, json!({}), key).await
    }

    /// `payments/community/pay/0.1` — ask the community to pay for `target` with a card open
    /// to `group_id`. Sending the same `reference` again asks about the same payment.
    ///
    /// # Errors
    /// The VTC's refusal (`instrumentNotFound`, `referenceReused`, `walletRefused`, …).
    pub async fn payments_pay(
        &self,
        card_id: &str,
        group_id: &str,
        reference: &str,
        target: &str,
        max_amount: Option<(u64, &str)>,
        key: &HolderKey,
    ) -> Result<pay::Response, VtcError> {
        let mut payload = json!({
            "cardId": card_id,
            "groupId": group_id,
            "reference": reference,
            "target": target,
        });
        // A ceiling the member agrees to; the seller's price is read from the seller.
        if let Some((amount, currency)) = max_amount {
            payload["maxAmount"] = json!({ "amount": amount, "currency": currency });
        }
        self.payments_task(task::PAY, payload, key).await
    }

    /// `payments/community/status/0.1` — where one of the member's own payments stands.
    ///
    /// # Errors
    /// The VTC's refusal (`instrumentNotFound` for a payment that is not the member's).
    pub async fn payments_status(
        &self,
        card_id: &str,
        reference: &str,
        key: &HolderKey,
    ) -> Result<status::Response, VtcError> {
        self.payments_task(
            task::STATUS,
            json!({ "cardId": card_id, "reference": reference }),
            key,
        )
        .await
    }

    /// `payments/community/approvers/list/0.1` — the member's own approval devices.
    ///
    /// # Errors
    /// The VTC's refusal.
    pub async fn payments_approvers_list(
        &self,
        key: &HolderKey,
    ) -> Result<approvers_list::Response, VtcError> {
        self.payments_task(task::APPROVERS_LIST, json!({}), key)
            .await
    }

    /// `payments/community/approvers/revoke/0.1` — remove one of the member's approval
    /// devices. Its key is never accepted again.
    ///
    /// # Errors
    /// The VTC's refusal (`approverNotFound`).
    pub async fn payments_approvers_revoke(
        &self,
        approver_did: &str,
        key: &HolderKey,
    ) -> Result<approvers_revoke::Response, VtcError> {
        self.payments_task(
            task::APPROVERS_REVOKE,
            json!({ "approverDid": approver_did }),
            key,
        )
        .await
    }

    /// `payments/community/approvers/notices/0.1` — what changed the payment
    /// approvers of the member `key` approves for, read by the approver itself:
    /// `key` is the approver's own `did:key`. A device polls it and warns its
    /// member of an enrolment it did not make (`after`: the last notice seen).
    ///
    /// # Errors
    /// The VTC's refusal (`permissionDenied` to anyone but such an approver).
    pub async fn payments_approvers_notices(
        &self,
        after: Option<&str>,
        key: &HolderKey,
    ) -> Result<approvers_notices::Response, VtcError> {
        let payload = match after {
            Some(a) => json!({ "after": a }),
            None => json!({}),
        };
        self.payments_task(task::APPROVERS_NOTICES, payload, key)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_task_is_checked_against_its_own_schema() {
        assert!(checked(task::CARDS_LIST, json!({})).is_ok());
        assert!(checked(task::CARDS_FREEZE, json!({ "cardId": "ins_a" })).is_ok());
        // A member the schema does not have is refused here, before anything is sent.
        assert!(checked(task::CARDS_FREEZE, json!({ "cardId": "ins_a", "pan": "x" })).is_err());
        assert!(checked(task::PAY, json!({ "cardId": "ins_a" })).is_err());
        assert!(checked("https://trusttasks.org/spec/vtc/boards/list/0.1", json!({})).is_err());
    }

    #[test]
    fn a_refused_authorization_never_quotes_the_code() {
        let state = "kT9xQ2mV7pL4sR8wZ1nB5cD3";
        let body = |code: &str| json!({ "cardId": "ins_a", "state": state, "code": code });
        assert!(checked(task::CARDS_AUTHORIZE, body("c_1")).is_ok());
        let why = checked(task::CARDS_AUTHORIZE, body("secret code"))
            .unwrap_err()
            .to_string();
        assert!(
            !why.contains("secret code") && !why.contains(state),
            "{why}"
        );
    }

    #[test]
    fn every_task_is_a_pinned_payments_community_uri() {
        for uri in [
            task::CARDS_ENROL,
            task::CARDS_AUTHORIZE,
            task::CARDS_LIST,
            task::CARDS_LIMITS,
            task::CARDS_FREEZE,
            task::CARDS_UNFREEZE,
            task::CARDS_DELETE,
            task::GROUPS_OPEN,
            task::GROUPS_CLOSE,
            task::TRANSACTIONS_LIST,
            task::DECIDE,
            task::MINE,
            task::PAY,
            task::STATUS,
            task::APPROVERS_LIST,
            task::APPROVERS_REVOKE,
            task::APPROVERS_NOTICES,
        ] {
            assert!(uri.contains("/spec/payments/community/"), "{uri}");
            assert!(vti_specs::schema_index::is_pinned(uri), "{uri}");
        }
    }
}
