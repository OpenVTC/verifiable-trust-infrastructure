#![cfg_attr(not(feature = "payments"), allow(dead_code))]
//! The community's payment cards (payments design note §10, *Community cards in a
//! VTC*; the `payments/community/*` tasks, served behind the `payments` feature by
//! `trust_tasks::payment_tasks`).
//!
//! A community card is held at the community's VTA like any card, and this community
//! is its single owner there. The VTA enforces the money: the card's limits, one open
//! mandate per group the card is open to (given to this community's own DID, so only
//! this community can pay under it), and every payment. This module keeps what the
//! VTA does not know — who in the community each payment was for — and reaches the VTA
//! over the community's messaging link ([`VtaChannel`]).
//!
//! Rules this module holds:
//!
//! - **No card number.** Nothing here has a member for one, and [`reads_as_card_number`]
//!   refuses any string a member or governor sends that reads as one before anything
//!   is stored or forwarded.
//! - **A member's payment is recorded before it is sent.** [`PaymentRecord`] is
//!   written, under the reference this community pays under ([`vta_reference`]),
//!   before `payments/pay` goes to the VTA, so a payment the VTA made always has its
//!   member here.
//! - **A stop holds here first.** Closing a group takes it off the card's record
//!   before its mandate is revoked at the VTA, and a freeze is recorded before the
//!   VTA is asked: the community pays under neither from that moment, whether or not
//!   the VTA was reached. A revocation the VTA did not take is owed
//!   ([`CardRecord::owed_revocations`]) and sent again at the next change.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::SystemTime;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::outbound::PeerError;
use crate::rooms::vta_storage::VtaChannel;

macro_rules! uri {
    ($($name:ident = $($seg:ident)::+;)*) => {
        $(pub(crate) const $name: &str =
            <vti_specs::affinidi::payments::$($seg)::+::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;)*
    };
}

// The tasks this community parks for consent (the action list names them).
uri! {
    ENROL_TYPE = community::cards::enrol;
    LIMITS_TYPE = community::cards::limits;
    UNFREEZE_TYPE = community::cards::unfreeze;
    DELETE_TYPE = community::cards::delete;
    GROUPS_OPEN_TYPE = community::groups::open;
}

// What this community asks its VTA.
uri! {
    W_ENROL = instruments::enrol;
    W_GET = instruments::get;
    W_AUTHORIZE = instruments::authorize;
    W_DELETE = instruments::delete;
    W_POLICY = policy::set;
    W_FREEZE = freeze;
    W_UNFREEZE = unfreeze;
    W_MANDATE = mandates::create;
    W_REVOKE = mandates::revoke;
    W_PAY = pay;
    W_STATUS = status;
    W_CANCEL = cancel;
    W_TRANSACTIONS = transactions::list;
}

/// How long one request to the VTA may take. A payment is one request, and the VTA
/// bounds each of its own seller requests well under this.
const ASK_TIMEOUT: Duration = Duration::from_secs(45);

/// Why the VTA gave no answer this community can use.
#[derive(Debug)]
pub enum WalletError {
    /// Not reached, or no usable answer: nothing is known to have happened.
    Unavailable(String),
    /// The VTA refused: its own code and message.
    Refused { code: String, message: String },
}

/// A group the card is open to, and the mandate at the VTA that spends for it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupOpening {
    pub mandate_id: String,
    pub policy: Value,
    pub sellers: Value,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub not_after: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub opened_at: SystemTime,
    /// Whether a payment the member signs with their own DID waits for their
    /// device (CONVENTIONS rule 11; `groups/open` rule 4). Absent: off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_step_up: Option<MemberStepUp>,
}

/// When a member's own device is asked (`MemberStepUp`, CONVENTIONS rule 11).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum StepUpMode {
    Off,
    Always,
    Above,
}

/// A card's or a group's `memberStepUp`, checked: `above` holds an amount
/// exactly when the mode is `above`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MemberStepUp {
    pub mode: StepUpMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub above: Option<Value>,
}

impl MemberStepUp {
    /// Read the payload's member, schema-checked already; refuses the one rule
    /// the schema does not state (an amount with exactly the `above` mode).
    pub fn read(v: &Value) -> Result<Self, String> {
        let s: Self = serde_json::from_value(v.clone())
            .map_err(|e| format!("memberStepUp is not valid: {e}"))?;
        match (s.mode, &s.above) {
            (StepUpMode::Above, Some(_)) | (StepUpMode::Off | StepUpMode::Always, None) => Ok(s),
            (StepUpMode::Above, None) => Err("memberStepUp `above` needs an amount".into()),
            _ => Err("memberStepUp names an amount only with the mode `above`".into()),
        }
    }

    /// `None` for `off`: nothing is asked.
    pub fn stored(self) -> Option<Self> {
        (self.mode != StepUpMode::Off).then_some(self)
    }

    /// Whether a payment naming `max_amount` waits for the member's device
    /// (`payments/community/pay` rule 7).
    pub fn asks(&self, max_amount: Option<&Value>) -> bool {
        match self.mode {
            StepUpMode::Off => false,
            StepUpMode::Always => true,
            StepUpMode::Above => {
                let (Some(max), Some(above)) = (max_amount, self.above.as_ref()) else {
                    return true;
                };
                if max.get("currency") != above.get("currency") {
                    return true;
                }
                match (
                    max.get("amount").and_then(Value::as_u64),
                    above.get("amount").and_then(Value::as_u64),
                ) {
                    (Some(m), Some(a)) => m > a,
                    _ => true,
                }
            }
        }
    }

    pub fn to_wire(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

/// The stricter of a card's and a group's settings: what a member is shown
/// (`MemberCard.memberStepUp`). Two `above` amounts in one currency keep the
/// lower; in two currencies every payment is asked by one of them, so
/// `always`.
pub fn stricter(a: Option<&MemberStepUp>, b: Option<&MemberStepUp>) -> Option<MemberStepUp> {
    match (a, b) {
        (None, x) | (x, None) => x.cloned(),
        (Some(a), Some(b)) => Some(match (a.mode, b.mode) {
            (StepUpMode::Always, _) | (_, StepUpMode::Always) => MemberStepUp {
                mode: StepUpMode::Always,
                above: None,
            },
            (StepUpMode::Off, _) => b.clone(),
            (_, StepUpMode::Off) => a.clone(),
            (StepUpMode::Above, StepUpMode::Above) => {
                let (x, y) = (a.above.as_ref(), b.above.as_ref());
                if x.and_then(|v| v.get("currency")) != y.and_then(|v| v.get("currency")) {
                    MemberStepUp {
                        mode: StepUpMode::Always,
                        above: None,
                    }
                } else {
                    let amount = |v: Option<&Value>| {
                        v.and_then(|v| v.get("amount"))
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                    };
                    if amount(x) <= amount(y) {
                        a.clone()
                    } else {
                        b.clone()
                    }
                }
            }
        }),
    }
}

/// What this community records about one of its cards. The VTA's record is the
/// card; this is who decides for it here and who may spend it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CardRecord {
    pub card_id: String,
    /// Who enrolled it; absent for a card found at the VTA without a record here
    /// (an enrolment that ended before its record was written).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolled_by: Option<String>,
    /// The card as the VTA last described it, for a member's list, which never
    /// waits on the VTA: label, brand, last four digits.
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_four: Option<String>,
    /// The VTA's status when last read.
    pub status: String,
    /// The card's limits when last read, shown when the VTA cannot be.
    pub policy: Value,
    #[serde(default)]
    pub groups: BTreeMap<String, GroupOpening>,
    /// A freeze this community recorded: it pays nothing with the card while set,
    /// whatever the VTA was told.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frozen: Option<Value>,
    /// Mandates taken off a group here whose revocation the VTA has not yet taken.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owed_revocations: Vec<String>,
    /// Deleted at the VTA. The record stays, so its payments keep their members.
    #[serde(default)]
    pub removed: bool,
    /// Whether a payment a member signs with their own DID waits for their
    /// device (CONVENTIONS rule 11; `cards/limits` rule 3). Absent: off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_step_up: Option<MemberStepUp>,
}

/// One payment a member asked for, kept under the reference this community paid
/// under.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PaymentRecord {
    pub reference: String,
    pub card_id: String,
    pub group_id: String,
    pub member: String,
    pub member_reference: String,
    pub target: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub requested_at: SystemTime,
    /// The member's `maxAmount`, as sent: part of what their reference names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_amount: Option<serde_json::Value>,
}

/// The community's payment cards: its records, and the VTA it reaches.
pub struct CommunityPayments {
    ks: KeyspaceHandle,
    vta: Option<Arc<dyn VtaChannel>>,
    /// Held across a change to a card (read, ask the VTA, write), so two changes to
    /// the community's cards never interleave.
    write_lock: tokio::sync::Mutex<()>,
}

fn card_key(id: &str) -> String {
    format!("card:{id}")
}

fn pay_key(reference: &str) -> String {
    format!("pay:{reference}")
}

/// The reference this community pays a member's payment under: the member and the
/// member's own reference, so the same request from the same member is the same
/// payment, and two members' references never meet.
pub fn vta_reference(member: &str, member_reference: &str) -> String {
    let mut h = Sha256::new();
    // Each part length-prefixed: a member's reference is theirs to choose, NUL
    // included, so no separator could keep two pairs apart.
    h.update(b"vtc-community-payment/v1");
    for part in [member, member_reference] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    let digest = h.finalize();
    let hex: String = digest.iter().take(24).map(|b| format!("{b:02x}")).collect();
    format!("vtc-{hex}")
}

impl CommunityPayments {
    /// The keyspace, for backup.
    pub fn ks(&self) -> &KeyspaceHandle {
        &self.ks
    }

    pub fn new(ks: KeyspaceHandle, vta: Option<Arc<dyn VtaChannel>>) -> Arc<Self> {
        Arc::new(Self {
            ks,
            vta,
            write_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// Take the lock every change to a card holds.
    pub async fn lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.write_lock.lock().await
    }

    /// Send one Trust Task to the VTA and read its answer.
    pub async fn ask(&self, type_uri: &str, payload: Value) -> Result<Value, WalletError> {
        let Some(vta) = self.vta.as_ref() else {
            return Err(WalletError::Unavailable(
                "this community has no link to its VTA (`vta_did` and `[messaging]`)".into(),
            ));
        };
        let reply = vta
            .exchange(type_uri, &payload, ASK_TIMEOUT)
            .await
            .map_err(|e| match e {
                PeerError::Transient(m) => WalletError::Unavailable(format!(
                    "the community's VTA could not be reached: {m}"
                )),
                PeerError::NoMatchingProtocol(m) => WalletError::Unavailable(format!(
                    "the community's VTA shares no transport with this community: {m}"
                )),
            })?;
        if reply.type_uri.slug() == "trust-task-error" {
            return Err(WalletError::Refused {
                code: reply.payload["code"]
                    .as_str()
                    .unwrap_or("unknown")
                    .to_string(),
                message: reply.payload["message"].as_str().unwrap_or("").to_string(),
            });
        }
        if reply.type_uri.to_string() != format!("{type_uri}#response") {
            return Err(WalletError::Unavailable(format!(
                "the community's VTA answered `{}` to `{type_uri}`",
                reply.type_uri
            )));
        }
        Ok(reply.payload)
    }

    pub async fn card(&self, id: &str) -> Result<Option<CardRecord>, AppError> {
        self.ks.get(card_key(id)).await
    }

    pub async fn put_card(&self, record: &CardRecord) -> Result<(), AppError> {
        self.ks.insert(card_key(&record.card_id), record).await
    }

    /// Every card this community has a record of, by identifier.
    pub async fn cards(&self) -> Result<Vec<CardRecord>, AppError> {
        let mut out = Vec::new();
        for (_, raw) in self.ks.prefix_iter_raw(b"card:".to_vec()).await? {
            out.push(
                serde_json::from_slice(&raw)
                    .map_err(|e| AppError::Internal(format!("a card record: {e}")))?,
            );
        }
        Ok(out)
    }

    pub async fn payment(&self, reference: &str) -> Result<Option<PaymentRecord>, AppError> {
        self.ks.get(pay_key(reference)).await
    }

    pub async fn put_payment(&self, record: &PaymentRecord) -> Result<(), AppError> {
        self.ks.insert(pay_key(&record.reference), record).await
    }

    /// Send again each revocation the VTA has not taken; keep those it still does
    /// not. A mandate the VTA no longer knows is revoked.
    pub async fn settle_owed(&self, record: &mut CardRecord) {
        let mut still = Vec::new();
        for mandate_id in std::mem::take(&mut record.owed_revocations) {
            match self
                .ask(
                    W_REVOKE,
                    json!({ "instrumentId": record.card_id, "mandateId": mandate_id }),
                )
                .await
            {
                Ok(_) => {}
                Err(WalletError::Refused { code, .. }) if code == "payments:mandateNotFound" => {}
                Err(_) => still.push(mandate_id),
            }
        }
        record.owed_revocations = still;
    }
}

/// Take the VTA's description of the card into the record: label, brand, last four
/// digits and status.
pub fn absorb(record: &mut CardRecord, instrument: &Value) {
    if let Some(label) = instrument["label"].as_str() {
        record.label = label.to_string();
    }
    record.brand = instrument["brand"].as_str().map(str::to_string);
    record.last_four = instrument["lastFour"].as_str().map(str::to_string);
    if let Some(status) = instrument["status"].as_str() {
        record.status = status.to_string();
    }
}

/// The card as a governor sees it (`CommunityCard`): the VTA's instrument and
/// policy, this community's groups, and a freeze recorded on either side.
pub fn governor_view(record: &CardRecord, instrument: &Value, policy: &Value) -> Value {
    let groups: Vec<Value> = record
        .groups
        .iter()
        .map(|(group_id, g)| {
            let mut group = json!({
                "groupId": group_id,
                "mandateId": g.mandate_id,
                "policy": g.policy,
                "sellers": g.sellers,
                "notAfter": stamp(g.not_after),
                "openedAt": stamp(g.opened_at),
            });
            if let Some(m) = &g.member_step_up {
                group["memberStepUp"] = m.to_wire();
            }
            group
        })
        .collect();
    let mut card = json!({
        "cardId": record.card_id,
        "label": instrument["label"].as_str().unwrap_or(&record.label),
        "status": effective_status(record, instrument["status"].as_str()),
        "policy": policy,
        "groups": groups,
    });
    for key in ["brand", "lastFour"] {
        if let Some(v) = instrument.get(key).filter(|v| v.is_string()) {
            card[key] = v.clone();
        }
    }
    if let Some(freeze) = instrument.get("freeze").filter(|v| v.is_object()) {
        card["freeze"] = freeze.clone();
    } else if let Some(freeze) = &record.frozen {
        card["freeze"] = freeze.clone();
    }
    if let Some(by) = &record.enrolled_by {
        card["enrolledBy"] = json!(by);
    }
    if let Some(m) = &record.member_step_up {
        card["memberStepUp"] = m.to_wire();
    }
    card
}

/// The card's status, with a freeze this community recorded counted even where the
/// VTA was not told.
pub fn effective_status(record: &CardRecord, vta_status: Option<&str>) -> String {
    let status = vta_status.unwrap_or(&record.status);
    if record.removed {
        return "removed".into();
    }
    if record.frozen.is_some() && status == "active" {
        return "frozen".into();
    }
    status.to_string()
}

/// A payment as its member sees it: their own reference, and themselves as the
/// agent. Nothing else of the VTA's answer is changed.
pub fn member_payment(payment: &Value, record: &PaymentRecord) -> Value {
    let mut p = payment.clone();
    p["reference"] = json!(record.member_reference);
    p["agent"] = json!(record.member);
    p
}

/// A payment as a governor sees it (`CommunityPayment`).
pub fn community_payment(payment: &Value, record: &PaymentRecord) -> Value {
    json!({
        "payment": payment,
        "member": record.member,
        "groupId": record.group_id,
        "memberReference": record.member_reference,
    })
}

/// The approval rules this community gives each card at the VTA: `never` for every
/// currency the policy names. The owner is this community, a service that cannot
/// prove presence on a device; a governor's bound step-up here is the proof, made
/// before anything is sent.
pub fn approval_for(policy: &Value) -> Value {
    let lines: Vec<Value> = policy["lines"]
        .as_array()
        .map(|lines| {
            lines
                .iter()
                .filter_map(|l| l["currency"].as_str())
                .map(|c| json!({ "currency": c, "proof": "never" }))
                .collect()
        })
        .unwrap_or_default();
    json!({ "lines": lines })
}

pub fn stamp(t: SystemTime) -> String {
    crate::clock::secs(t)
}

/// Whether any string in `value` reads as a card number: 12 to 19 digits, spaces
/// and dashes between them allowed, that pass the Luhn check. Conservative on
/// purpose — a reference that happens to be one is refused, never forwarded.
pub fn reads_as_card_number(value: &Value) -> bool {
    match value {
        Value::String(s) => string_has_card_number(s),
        Value::Array(items) => items.iter().any(reads_as_card_number),
        Value::Object(map) => map.values().any(reads_as_card_number),
        _ => false,
    }
}

fn string_has_card_number(s: &str) -> bool {
    // Groups of digits, and whether each is joined to the one before by a single
    // space or hyphen. A card number is a span of whole joined groups of 12 to 19
    // digits that passes Luhn: never a window cut out of a longer group, which a
    // long order number would match one time in ten.
    let mut groups: Vec<(Vec<u8>, bool)> = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    let mut joined = false;
    let mut gap = String::new();
    for c in s.chars() {
        if c.is_ascii_digit() {
            if current.is_empty() {
                joined = !groups.is_empty() && (gap == " " || gap == "-");
                gap.clear();
            }
            current.push(c as u8 - b'0');
        } else {
            if !current.is_empty() {
                groups.push((std::mem::take(&mut current), joined));
            }
            gap.push(c);
        }
    }
    if !current.is_empty() {
        groups.push((current, joined));
    }
    for start in 0..groups.len() {
        let mut digits: Vec<u8> = Vec::new();
        for (k, (group, joined)) in groups.iter().enumerate().skip(start) {
            if k > start && !joined {
                break;
            }
            digits.extend_from_slice(group);
            if digits.len() > 19 {
                break;
            }
            if digits.len() >= 12 && luhn(&digits) {
                return true;
            }
        }
    }
    false
}

fn luhn(digits: &[u8]) -> bool {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            let d = u32::from(d);
            if i % 2 == 1 {
                let x = d * 2;
                if x > 9 { x - 9 } else { x }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_card_number_is_seen_in_any_member_and_with_separators() {
        assert!(reads_as_card_number(&json!("4242424242424242")));
        assert!(reads_as_card_number(
            &json!({"a": ["x 4242 4242 4242 4242 y"]})
        ));
        assert!(reads_as_card_number(&json!("ref-4242-4242-4242-4242")));
        assert!(!reads_as_card_number(&json!("order-2026-12-17")));
        assert!(!reads_as_card_number(&json!("4242424242424241")));
        assert!(reads_as_card_number(&json!("2026 4242424242424242")));
        // A long order number is not searched for a card inside it.
        assert!(!reads_as_card_number(&json!("424242424242424242424242")));
        assert!(!reads_as_card_number(&json!(4242424242424242u64)));
    }

    #[test]
    fn a_reference_is_the_members_and_never_meets_anothers() {
        let a = vta_reference("did:key:alice", "order-1");
        assert_eq!(a, vta_reference("did:key:alice", "order-1"));
        assert_ne!(a, vta_reference("did:key:bob", "order-1"));
        assert_ne!(
            vta_reference("did:key:a", "b\0c"),
            vta_reference("did:key:a\0b", "c")
        );
        assert!(a.len() <= 128 && a.starts_with("vtc-"));
    }

    #[test]
    fn a_freeze_recorded_here_shows_whatever_the_vta_said() {
        let mut r = CardRecord {
            card_id: "ins_1".into(),
            enrolled_by: None,
            label: "Team".into(),
            brand: None,
            last_four: None,
            status: "active".into(),
            policy: json!({"lines": []}),
            groups: BTreeMap::new(),
            frozen: None,
            owed_revocations: vec![],
            removed: false,
            member_step_up: None,
        };
        assert_eq!(effective_status(&r, Some("active")), "active");
        r.frozen = Some(json!({"by": "did:key:x", "at": "2026-12-17T00:00:00Z"}));
        assert_eq!(effective_status(&r, Some("active")), "frozen");
        r.removed = true;
        assert_eq!(effective_status(&r, Some("active")), "removed");
    }
}
