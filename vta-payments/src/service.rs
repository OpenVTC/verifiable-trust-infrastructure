//! The `payments/*` tasks, over the core.
//!
//! [`Payments`] takes a task's generated payload and the [`Caller`] the spine
//! authenticated, and answers with the task's generated response or a
//! [`ServiceError`]. It is everything between the wire and the core:
//! who may do what, the mapping to and from the wire, the audit row before
//! each change, and the loop that carries a payment forward.
//!
//! The rules it holds (the family's `CONVENTIONS.md`):
//!
//! - **Only the owner changes an instrument.** A capability lets a party ask;
//!   ownership decides. Every changing operation checks both.
//! - **An instrument a caller may not see does not exist** for that caller:
//!   the same `instrumentNotFound` either way.
//! - **Audit before the change, failing closed.** A row that did not land
//!   stops the operation. For a payment the row is written before the step
//!   is committed, and a step that was not committed is run again: the rail
//!   and the seller treat the reference as the same payment.
//! - **Nothing here returns a credential.** The engine keeps a credential's
//!   secret out of the record, and a response is built from the record.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::time::SystemTime;
use vta_audit::SharedAuditSink;
use vti_specs_payments::affinidi::payments as wire;

use crate::checkout::{CheckoutProtocol, SellerIdentity};
use crate::engine::{
    self, Authority, Denial, EngineConfig, Env, PaymentRecord, Step, Wait, advance,
};
use crate::guard;
use crate::ledger::EntryState;
use crate::limits::{ApprovalPolicy, Limits, Policy, ProofRule, Window, WindowLimit};
use crate::mandate::{Mandate, MandateTerms};
use crate::model::{
    DeploymentMode, Instrument, InstrumentKind, InstrumentStatus, PaymentReference, PaymentState,
    RailBinding, RailId, Scope,
};
use crate::money::Currency;
use crate::rail::{EnrolOutcome, EnrolRequest, EnrolReturn, EnrolmentKind, Rail, RailError};
use crate::store::{
    FreezeMark, Governance, InstrumentRecord, OwnerMark, PaymentStores, Retention, StoreError,
};

/// The most steps one `payments/pay` takes before it answers.
const MAX_STEPS: usize = 16;
/// How often a step is run again after another writer changed the ledger.
const MAX_CONTENTION: usize = 6;
/// The largest delivery returned with a payment.
const MAX_DELIVERY_BYTES: usize = 1024 * 1024;
/// The page size of `payments/transactions/list` when none is asked for.
const DEFAULT_PAGE: usize = 50;

/// What the caller's ACL entry allows, as the spine read it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// `PaymentInstrumentRead`.
    pub instrument_read: bool,
    /// `PaymentInstrumentManage`.
    pub instrument_manage: bool,
    /// `PaymentPolicyManage`.
    pub policy_manage: bool,
    /// `PaymentPay`.
    pub pay: bool,
    /// `PaymentRequest`.
    pub request: bool,
    /// `PaymentHistoryRead`.
    pub history_read: bool,
    /// `PaymentHistoryExport`.
    pub history_export: bool,
}

/// The authenticated party a task came from.
#[derive(Clone, Copy)]
pub struct Caller<'a> {
    /// Its DID.
    pub did: &'a str,
    /// What it may ask for.
    pub capabilities: Capabilities,
    /// Whether it may act in a context.
    pub acts_in: &'a (dyn Fn(&str) -> bool + Send + Sync),
    /// The transport the task arrived on, for the audit row.
    pub channel: &'a str,
    /// How many **other** administrators the host has verified approved
    /// exactly this request. Zero from every task handler that has not
    /// collected and spent such approvals; it counts only on a community
    /// instrument.
    pub co_approvals: u32,
}

/// A payment waiting for its owner, as the host shows it to them: what the
/// VTA fetched from the seller and checked, never an agent's words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    /// The instrument it would be paid with.
    pub instrument_id: String,
    /// The instrument's label, as its owner named it.
    pub label: String,
    /// The card's last four digits, when the provider gave them.
    pub last_four: Option<String>,
    /// The instrument's owner: the only party whose decision counts.
    pub owner: String,
    /// The agent that asked.
    pub agent: String,
    /// The payment.
    pub reference: PaymentReference,
    /// The seller's stable identifier.
    pub seller_id: String,
    /// The seller's name. The seller's own text: untrusted.
    pub seller_name: String,
    /// Whether the seller's identity was verified.
    pub seller_verified: bool,
    /// What the seller asks for.
    pub amount: crate::money::Money,
    /// How many deciders must approve: 1, or a community instrument's
    /// `paymentApprovals`.
    pub approvals: u32,
    /// When the seller's request lapses.
    pub expires_at: SystemTime,
    /// Whether the instrument's rules, as they stand, ask for a proof that
    /// the owner was verified on their device before this is approved.
    pub needs_proof: bool,
}

/// What the host knows about the contexts and parties instruments name.
///
/// An instrument is checked against it each time it is about to pay, so a
/// deletion made by any path, online or offline, binds the next payment.
#[async_trait::async_trait]
pub trait Directory: Send + Sync {
    /// When the context at `path` was created; `None` when there is none.
    async fn context_created_at(&self, path: &str) -> Result<Option<SystemTime>, DirectoryError>;
    /// When `did`'s live entry on the host's access list was made; `None`
    /// when it holds none. An entry deleted and made again answers the later
    /// time.
    async fn entry_made_at(&self, did: &str) -> Result<Option<SystemTime>, DirectoryError>;
    /// Whether `did` still holds an entry on the host's access list.
    async fn holds_entry(&self, did: &str) -> Result<bool, DirectoryError> {
        Ok(self.entry_made_at(did).await?.is_some())
    }
    /// The administrators who may act in `context` now (`None`: in the
    /// whole VTA), each once. They govern a community instrument. A host
    /// that cannot say answers none, so nobody governs.
    async fn administrators_of(
        &self,
        _context: Option<&str>,
    ) -> Result<Vec<String>, DirectoryError> {
        Ok(Vec::new())
    }
}

/// Which way a change to an instrument moves what may be spent. A stop is
/// one administrator's to make on a community instrument; anything else
/// needs the instrument's approvals when it has several administrators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    /// Starts or widens spending, or removes a record.
    Widens,
    /// Only stops, or touches nothing that can be spent (a note, a flag).
    Stops,
    /// Approves one waiting payment, within the limits already set: a
    /// community instrument's `payment_approvals` of its administrators.
    Pays,
}

/// The directory could not be read. Nothing is decided without it.
#[derive(Debug, thiserror::Error)]
#[error("the directory could not be read")]
pub struct DirectoryError;

/// A community instrument, for the host to put a change to its governors.
#[derive(Debug, Clone)]
pub struct Governed {
    /// The instrument's label.
    pub label: String,
    /// The context its scope names; `None` for the whole VTA.
    pub context: Option<String>,
    /// Who governs it now.
    pub governors: Vec<String>,
}

/// A freeze that stands on an instrument, for the host to put its lifting
/// to the owner.
#[derive(Debug, Clone)]
pub struct Standing {
    /// The instrument.
    pub instrument_id: String,
    /// The owner's name for it.
    pub label: String,
    /// The last four digits, when known.
    pub last_four: Option<String>,
    /// The owner, the only party asked.
    pub owner: String,
    /// Who froze it.
    pub frozen_by: String,
    /// When. A decision is bound to this freeze and no later one.
    pub frozen_at: SystemTime,
    /// The reason given.
    pub reason: Option<String>,
}

/// What asking a rail to revoke one payment's credential came to.
enum Revoked {
    /// The rail was asked and the payment stands as recorded here.
    Step(PaymentRecord),
    /// The payment was already over, or paid: nothing was asked.
    Settled(PaymentRecord),
    /// No credential has been issued for it yet.
    NoCredential,
}

/// A task was refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ServiceError {
    /// The caller may not do this → the framework's `permissionDenied`.
    #[error("not permitted")]
    PermissionDenied,
    /// The payload passed its schema and still makes no sense →
    /// `malformedRequest`. The text is public.
    #[error("malformed request: {0}")]
    Malformed(&'static str),
    /// One of the family's declared codes, such as
    /// `payments:instrumentNotFound`.
    #[error("{0}")]
    Declared(&'static str),
    /// The audit row could not be written, so nothing was done. Retryable.
    #[error("the audit log is unavailable")]
    AuditUnavailable,
    /// The VTA failed. The text is for the operator's log, never the caller.
    #[error("internal: {0}")]
    Internal(String),
    /// A community instrument with several administrators: the change needs
    /// more of them to approve it. Nothing was done; the host collects the
    /// approvals and the caller sends the request again.
    #[error("more administrators must approve")]
    NeedsApprovals {
        /// The instrument.
        instrument: String,
        /// How many more administrators must approve.
        still_needed: u32,
    },
}

impl From<StoreError> for ServiceError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::CardData(_) => Self::Declared(codes::CARD_DATA_REFUSED),
            StoreError::InvalidId => Self::Malformed("an identifier is not usable"),
            other => Self::Internal(other.to_string()),
        }
    }
}

/// The family's error codes (`CONVENTIONS.md` §2).
pub mod codes {
    /// No such instrument, or not visible to the caller.
    pub const INSTRUMENT_NOT_FOUND: &str = "payments:instrumentNotFound";
    /// No such payment, or not visible to the caller.
    pub const PAYMENT_NOT_FOUND: &str = "payments:paymentNotFound";
    /// The reference names another payment.
    pub const REFERENCE_REUSED: &str = "payments:referenceReused";
    /// `pay`'s `mandateId` names no open mandate of the caller's on the
    /// instrument.
    pub const MANDATE_NOT_FOUND: &str = "payments:mandateNotFound";
    /// A payment on the instrument has not ended.
    pub const PAYMENTS_OUTSTANDING: &str = "payments:paymentsOutstanding";
    /// A credential may exist, so the payment runs its course.
    pub const NOT_CANCELLABLE: &str = "payments:notCancellable";
    /// No rail with that identifier is run here.
    pub const RAIL_UNKNOWN: &str = "payments:railUnknown";
    /// The rail's provider could not be reached.
    pub const RAIL_UNAVAILABLE: &str = "payments:railUnavailable";
    /// A member carried what reads as a card number.
    pub const CARD_DATA_REFUSED: &str = "payments:cardDataRefused";
    /// Nothing is waiting for that approval.
    pub const NOT_APPROVABLE: &str = "payments:notApprovable";
    /// The ledger changed under the request too many times.
    pub const BUSY: &str = "payments:busy";
    /// The payment has not reached the point where a credential may exist.
    pub const NO_CREDENTIAL: &str = "payments:noCredential";
    /// No authorization of this instrument waits under that state, or the
    /// provider refused the code.
    pub const AUTHORIZATION_REFUSED: &str = "payments:authorizationRefused";
    /// The redirect address asked for is not listed for the rail.
    pub const REDIRECT_NOT_ALLOWED: &str = "payments:redirectNotAllowed";
    /// Several redirect addresses are listed for the rail and none was named.
    pub const REDIRECT_REQUIRED: &str = "payments:redirectRequired";
}

/// The `payments.*` audit actions. No other module names one.
pub mod actions {
    /// An instrument's enrolment was started.
    pub const INSTRUMENT_ENROL: &str = "payments.instrument.enrol";
    /// A pending instrument became active.
    pub const INSTRUMENT_ACTIVATE: &str = "payments.instrument.activate";
    /// An instrument was suspended.
    pub const INSTRUMENT_SUSPEND: &str = "payments.instrument.suspend";
    /// An instrument was resumed.
    pub const INSTRUMENT_RESUME: &str = "payments.instrument.resume";
    /// The owner handed in a provider's account-link authorization for a
    /// pending instrument. The row never carries the code.
    pub const INSTRUMENT_AUTHORIZE: &str = "payments.instrument.authorize";
    /// An instrument's account link at a provider was ended because its
    /// owner's DID was deleted.
    pub const INSTRUMENT_UNLINK: &str = "payments.instrument.unlink";
    /// An instrument was deleted.
    pub const INSTRUMENT_DELETE: &str = "payments.instrument.delete";
    /// An instrument's limits were replaced.
    pub const POLICY_SET: &str = "payments.policy.set";
    /// A mandate was given.
    pub const MANDATE_CREATE: &str = "payments.mandate.create";
    /// A mandate was withdrawn.
    pub const MANDATE_REVOKE: &str = "payments.mandate.revoke";
    /// A payment moved from one state to another.
    pub const PAYMENT_STEP: &str = "payments.payment.step";
    /// A payment was stopped by its owner or its agent.
    pub const PAYMENT_CANCEL: &str = "payments.payment.cancel";
    /// An instrument's scope was replaced.
    pub const SCOPE_SET: &str = "payments.scope.set";
    /// Who decides for an instrument was changed.
    pub const GOVERNANCE_SET: &str = "payments.governance.set";
    /// An instrument was frozen by a party that may use or administer it.
    pub const INSTRUMENT_FREEZE: &str = "payments.instrument.freeze";
    /// A frozen instrument was put back into use by its owner.
    pub const INSTRUMENT_UNFREEZE: &str = "payments.instrument.unfreeze";
    /// A key rotation carried instruments and mandates to a successor.
    pub const IDENTITY_CARRY: &str = "payments.identity.carry";
    /// The owner asked for a payment's credential to be revoked.
    pub const CREDENTIAL_REVOKE: &str = "payments.credential.revoke";
    /// The owner replaced an instrument's retention.
    pub const RETENTION_SET: &str = "payments.retention.set";
    /// A pass removed receipt documents past an instrument's retention.
    pub const RETENTION_SWEEP: &str = "payments.retention.sweep";
    /// The owner set or removed their note on a payment.
    pub const PAYMENT_ANNOTATE: &str = "payments.payment.annotate";
    /// The owner set or removed their flag on a payment.
    pub const PAYMENT_FLAG: &str = "payments.payment.flag";
    /// A copy of an instrument's payments was taken out.
    pub const HISTORY_EXPORT: &str = "payments.history.export";

    /// Every action, for the census.
    /// The stops: changes that can do nothing but reduce what may be spent,
    /// and so go ahead when their audit row cannot be written. Named one by
    /// one; nothing that can start or widen spending belongs here.
    pub const STOPS: &[&str] = &[
        INSTRUMENT_FREEZE,
        INSTRUMENT_SUSPEND,
        MANDATE_REVOKE,
        CREDENTIAL_REVOKE,
        PAYMENT_CANCEL,
    ];

    pub const ALL: &[&str] = &[
        INSTRUMENT_ENROL,
        INSTRUMENT_ACTIVATE,
        INSTRUMENT_SUSPEND,
        INSTRUMENT_RESUME,
        INSTRUMENT_AUTHORIZE,
        INSTRUMENT_UNLINK,
        INSTRUMENT_DELETE,
        POLICY_SET,
        MANDATE_CREATE,
        MANDATE_REVOKE,
        PAYMENT_STEP,
        PAYMENT_CANCEL,
        SCOPE_SET,
        GOVERNANCE_SET,
        HISTORY_EXPORT,
        INSTRUMENT_FREEZE,
        INSTRUMENT_UNFREEZE,
        PAYMENT_ANNOTATE,
        PAYMENT_FLAG,
        RETENTION_SET,
        RETENTION_SWEEP,
        CREDENTIAL_REVOKE,
        IDENTITY_CARRY,
    ];
}

/// What [`Payments::end_links_of`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EndedLinks {
    /// Instruments whose link was ended.
    pub ended: usize,
    /// Instruments whose link a provider has not yet ended, or whose end is not
    /// yet recorded: ask again.
    pub waiting: usize,
}

/// Makes identifiers for new instruments and mandates.
pub type IdSource = Arc<dyn Fn() -> String + Send + Sync>;

/// The payments subsystem of one VTA.
#[derive(Clone)]
pub struct Payments {
    stores: PaymentStores,
    rails: Vec<Arc<dyn Rail>>,
    checkout: Arc<dyn CheckoutProtocol>,
    audit: SharedAuditSink,
    ids: IdSource,
    mode: DeploymentMode,
    config: EngineConfig,
    directory: Arc<dyn Directory>,
}

fn from_wire<T: Serialize>(value: &T) -> Result<Value, ServiceError> {
    serde_json::to_value(value).map_err(|e| ServiceError::Internal(e.to_string()))
}

/// Builds a generated response from JSON. A value the schema refuses is a
/// defect here, never something to send.
fn to_wire<T: DeserializeOwned>(value: Value) -> Result<T, ServiceError> {
    serde_json::from_value(value)
        .map_err(|e| ServiceError::Internal(format!("response does not fit its schema: {e}")))
}

fn text<'a>(value: &'a Value, name: &str) -> Result<&'a str, ServiceError> {
    value
        .get(name)
        .and_then(Value::as_str)
        .ok_or(ServiceError::Malformed("a required member is absent"))
}

/// At most `max` characters of `text`.
fn bounded(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn policy_from_wire(value: &Value) -> Result<Policy, ServiceError> {
    let lines = value
        .get("lines")
        .and_then(Value::as_array)
        .ok_or(ServiceError::Malformed("a policy has lines"))?;
    let mut policy = Policy::default();
    for line in lines {
        let currency = Currency::new(text(line, "currency")?)
            .map_err(|_| ServiceError::Malformed("not a currency"))?;
        let number = |value: &Value, name: &str| {
            value
                .get(name)
                .and_then(Value::as_u64)
                .ok_or(ServiceError::Malformed("a limit is absent"))
        };
        let window = |name: &str| -> Result<WindowLimit, ServiceError> {
            let window = line
                .get(name)
                .ok_or(ServiceError::Malformed("a window is absent"))?;
            Ok(WindowLimit {
                amount: number(window, "amount")?,
                count: u32::try_from(number(window, "count")?)
                    .map_err(|_| ServiceError::Malformed("a count is too large"))?,
            })
        };
        let limits = Limits {
            per_payment: number(line, "perPayment")?,
            day: window("day")?,
            week: window("week")?,
            month: window("month")?,
        };
        if policy.lines.insert(currency, limits).is_some() {
            return Err(ServiceError::Malformed("a currency appears twice"));
        }
    }
    Ok(policy)
}

/// The approval rules in `value`'s `approval`. Absent is no rules: every
/// approval then needs the proof.
/// `governance` of an enrolment: absent, the owner decides alone.
/// Governance as an audit row records it.
fn governance_to_wire(governance: Option<&Governance>, owner: &str) -> Value {
    match governance {
        Some(g) => json!({
            "kind": "administrators",
            "approvals": g.approvals,
            "paymentApprovals": g.payment_approvals,
        }),
        None => json!({"kind": "owner", "owner": owner}),
    }
}

fn governance_from_wire(value: &Value) -> Result<Option<Governance>, ServiceError> {
    let Some(governance) = value.get("governance") else {
        return Ok(None);
    };
    let number = |name: &str, least: u32, default: u32| match governance.get(name) {
        None => Ok(default),
        Some(value) => value
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| (least..=Governance::MAX_APPROVALS).contains(n))
            .ok_or(ServiceError::Malformed(
                "a number of approvals is out of range",
            )),
    };
    Ok(Some(Governance {
        approvals: number(
            "approvals",
            Governance::MIN_APPROVALS,
            Governance::MIN_APPROVALS,
        )?,
        payment_approvals: number("paymentApprovals", 1, 1)?,
    }))
}

fn approval_from_wire(value: &Value) -> Result<ApprovalPolicy, ServiceError> {
    let Some(approval) = value.get("approval") else {
        return Ok(ApprovalPolicy::default());
    };
    let lines = approval
        .get("lines")
        .and_then(Value::as_array)
        .ok_or(ServiceError::Malformed("approval rules have lines"))?;
    let mut rules = ApprovalPolicy::default();
    for line in lines {
        let currency = Currency::new(text(line, "currency")?)
            .map_err(|_| ServiceError::Malformed("not a currency"))?;
        let amount = line.get("amount").and_then(Value::as_u64);
        let rule = match (text(line, "proof")?, amount) {
            ("always", None) => ProofRule::Always,
            ("never", None) => ProofRule::Never,
            ("above", Some(amount)) => ProofRule::Above(amount),
            ("above", None) => {
                return Err(ServiceError::Malformed("an above rule has an amount"));
            }
            ("always" | "never", Some(_)) => {
                return Err(ServiceError::Malformed("only an above rule has an amount"));
            }
            _ => return Err(ServiceError::Malformed("not an approval rule")),
        };
        if rules.lines.insert(currency, rule).is_some() {
            return Err(ServiceError::Malformed("a currency appears twice"));
        }
    }
    Ok(rules)
}

fn approval_to_wire(rules: &ApprovalPolicy) -> Value {
    let lines: Vec<Value> = rules
        .lines
        .iter()
        .map(|(currency, rule)| match rule {
            ProofRule::Always => json!({"currency": currency.as_str(), "proof": "always"}),
            ProofRule::Never => json!({"currency": currency.as_str(), "proof": "never"}),
            ProofRule::Above(amount) => {
                json!({"currency": currency.as_str(), "proof": "above", "amount": amount})
            }
        })
        .collect();
    json!({ "lines": lines })
}

fn policy_to_wire(policy: &Policy) -> Value {
    let window = |limit: WindowLimit| json!({"amount": limit.amount, "count": limit.count});
    let lines: Vec<Value> = policy
        .lines
        .iter()
        .map(|(currency, limits)| {
            json!({
                "currency": currency.as_str(),
                "perPayment": limits.per_payment,
                "day": window(limits.day),
                "week": window(limits.week),
                "month": window(limits.month),
            })
        })
        .collect();
    json!({ "lines": lines })
}

fn instrument_to_wire(instrument: &Instrument) -> Value {
    let status = match instrument.status {
        InstrumentStatus::Pending => "pending",
        InstrumentStatus::Active => "active",
        InstrumentStatus::Suspended => "suspended",
        InstrumentStatus::Deleted => "removed",
        // Frozen, and any status added later: stopped, and not by the owner.
        _ => "frozen",
    };
    let kind = match instrument.kind {
        InstrumentKind::IssuedCard => "issuedCard",
        InstrumentKind::StablecoinAccount => "stablecoinAccount",
        _ => "ownerCard",
    };
    let mut wire = json!({
        "instrumentId": instrument.id,
        "kind": kind,
        "owner": instrument.owner,
        "label": instrument.label,
        "scope": instrument.scope,
        "status": status,
        "rails": instrument.rails.iter().map(|binding| binding.rail.as_str()).collect::<Vec<_>>(),
    });
    // A brand is shown only in the form the schema allows.
    let brand = instrument.brand.as_deref().map(str::to_ascii_lowercase);
    if let Some(brand) = brand.filter(|brand| {
        brand.len() <= 32
            && brand.starts_with(|c: char| c.is_ascii_lowercase())
            && brand
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    }) {
        wire["brand"] = json!(brand);
    }
    if let Some(last_four) = &instrument.last_four {
        wire["lastFour"] = json!(last_four.as_str());
    }
    wire
}

/// An instrument as a reader is shown it: the freeze that stands on it is
/// shown only to one who `decides` for it (its owner, or an administrator of
/// a community instrument).
fn record_to_wire(record: &InstrumentRecord, decides: bool) -> Value {
    let mut wire = instrument_to_wire(&record.instrument);
    if let Some(freeze) = &record.freeze
        && decides
    {
        wire["freeze"] = json!(freeze);
    }
    if let Some(governance) = &record.governance {
        wire["governance"] = json!({
            "kind": "administrators",
            "approvals": governance.approvals,
            "paymentApprovals": governance.payment_approvals,
        });
    }
    wire
}

fn terms_to_wire(terms: &MandateTerms) -> Value {
    match terms {
        MandateTerms::Open {
            policy,
            sellers,
            not_after,
        } => json!({
            "kind": "open",
            "notAfter": crate::time::rfc3339(*not_after),
            "policy": policy_to_wire(policy),
            "sellers": sellers,
        }),
        MandateTerms::Closed {
            reference,
            seller,
            amount,
            not_after,
        } => json!({
            "kind": "closed",
            "notAfter": crate::time::rfc3339(*not_after),
            "reference": reference,
            "seller": seller,
            "amount": amount,
        }),
    }
}

fn terms_from_wire(value: &Value) -> Result<MandateTerms, ServiceError> {
    let mut terms = value.clone();
    let kind = text(value, "kind")?;
    let has = |name: &str| value.get(name).is_some();
    let (needed, refused): (&[&str], &[&str]) = match kind {
        "open" => (&["policy", "sellers"], &["reference", "seller", "amount"]),
        "closed" => (&["reference", "seller", "amount"], &["policy", "sellers"]),
        _ => return Err(ServiceError::Malformed("not a kind of mandate")),
    };
    if !needed.iter().all(|name| has(name)) || refused.iter().any(|name| has(name)) {
        return Err(ServiceError::Malformed(
            "the members do not fit the kind of mandate",
        ));
    }
    if kind == "open" {
        // The core holds a policy by currency; the wire lists its lines.
        let policy = policy_from_wire(&value["policy"])?;
        terms["policy"] =
            serde_json::to_value(policy).map_err(|e| ServiceError::Internal(e.to_string()))?;
        let rule = text(&value["sellers"], "kind")?;
        if (rule == "only") != value["sellers"].get("sellers").is_some() {
            return Err(ServiceError::Malformed(
                "the sellers do not fit the kind of rule",
            ));
        }
    }
    serde_json::from_value(terms).map_err(|_| ServiceError::Malformed("not a mandate's terms"))
}

fn mandate_to_wire(mandate: &Mandate) -> Value {
    json!({
        "mandateId": mandate.id,
        "instrumentId": mandate.instrument,
        "owner": mandate.owner,
        "agent": mandate.agent,
        "issuedAt": crate::time::rfc3339(mandate.issued_at),
        "terms": terms_to_wire(&mandate.terms),
    })
}

fn state_to_wire(state: PaymentState) -> &'static str {
    match state {
        PaymentState::Requested => "requested",
        PaymentState::AwaitingApproval => "awaitingApproval",
        PaymentState::Denied => "denied",
        PaymentState::Expired => "expired",
        PaymentState::Held => "held",
        PaymentState::Released => "released",
        PaymentState::Submitted => "submitted",
        PaymentState::Failed => "failed",
        PaymentState::Captured => "captured",
        PaymentState::Refunded => "refunded",
        PaymentState::Disputed => "disputed",
        // Unknown, and any state added later: the outcome is not known.
        _ => "unknown",
    }
}

fn denial_to_wire(denial: &Denial) -> (&'static str, Option<&str>) {
    match denial {
        Denial::InstrumentNotUsable => ("instrumentNotUsable", None),
        Denial::SellerNotVerified => ("sellerNotVerified", None),
        Denial::OverBudget { detail } => ("overBudget", Some(detail)),
        Denial::NoRail => ("noRail", None),
        Denial::SellerRequestInvalid { detail } => ("sellerRequestInvalid", Some(detail)),
        Denial::CardDataInRequest => ("cardDataInRequest", None),
        Denial::OwnerDenied => ("ownerDenied", None),
        Denial::ApprovalExpired => ("approvalExpired", None),
        Denial::Cancelled => ("cancelled", None),
        Denial::HoldLapsed => ("holdLapsed", None),
        Denial::TermsChanged => ("termsChanged", None),
        Denial::RailDeclined { reason } => ("railDeclined", Some(reason)),
        Denial::RailRefused { detail } => ("railRefused", Some(detail)),
        Denial::SellerDeclined { reason } => ("sellerDeclined", Some(reason)),
        Denial::NeverCharged => ("neverCharged", None),
        Denial::OverMaxAmount => ("overMaxAmount", None),
    }
}

fn mark_to_wire(reference: &PaymentReference, mark: &OwnerMark) -> Value {
    let mut wire = json!({ "reference": reference });
    if let Some(note) = &mark.note {
        wire["note"] = json!(note);
    }
    if let Some(flag) = &mark.flag {
        wire["flag"] = json!(flag);
    }
    wire
}

/// A receipt as kept. The engine removed what read as card data before it
/// was stored; the document is bounded to what the schema carries.
fn receipt_to_wire(receipt: &crate::checkout::Receipt, removed: Option<SystemTime>) -> Value {
    let mut wire = json!({
        "verified": receipt.verified,
        "document": bounded(&receipt.document, 65_536),
    });
    if !receipt.charge.is_empty() {
        wire["charge"] = json!(bounded(&receipt.charge, 256));
    }
    if let Some(removed) = removed {
        wire["removedAt"] = json!(crate::time::rfc3339(removed));
    }
    wire
}

fn payment_to_wire(record: &PaymentRecord) -> Value {
    let at =
        |index: Option<&(SystemTime, PaymentState)>| index.map(|(at, _)| crate::time::rfc3339(*at));
    let mut wire = json!({
        "reference": record.reference,
        "instrumentId": record.instrument,
        "context": record.context,
        "agent": record.agent,
        "target": record.target,
        "state": state_to_wire(record.state),
        "requestedAt": at(record.history.first()),
        "updatedAt": at(record.history.last()),
    });
    if let Some(quote) = &record.quote {
        wire["amount"] = json!(quote.amount);
        let mut seller = json!({
            "id": bounded(&quote.seller.id, 256),
            "displayName": bounded(&quote.seller.display_name, 256),
            "verified": false,
        });
        if let SellerIdentity::Verified { did } = &quote.seller.identity {
            seller["verified"] = json!(true);
            if did.starts_with("did:") {
                seller["did"] = json!(did);
            }
        }
        wire["seller"] = seller;
        if !quote.description.is_empty() {
            wire["description"] = json!(bounded(&quote.description, 1024));
        }
    }
    if let Some(mandate) = &record.mandate {
        wire["mandateId"] = json!(mandate);
        wire["unattended"] = json!(record.unattended);
    }
    if let Some(receipt) = &record.receipt {
        if !receipt.charge.is_empty() {
            wire["charge"] = json!(bounded(&receipt.charge, 256));
        }
        wire["receiptVerified"] = json!(receipt.verified);
    }
    if let Some(denial) = &record.denial {
        let (reason, detail) = denial_to_wire(denial);
        wire["reason"] = json!(reason);
        if let Some(detail) = detail.filter(|detail| !detail.is_empty()) {
            wire["reasonDetail"] = json!(bounded(detail, 512));
        }
    }
    wire
}

/// Whether a payment has neither ended nor been paid: its budget is in play.
fn is_outstanding(state: PaymentState) -> bool {
    matches!(
        state,
        PaymentState::Held | PaymentState::Submitted | PaymentState::Unknown
    )
}

impl Payments {
    /// The payments subsystem over `stores`, paying through `rails` and
    /// `checkout`, auditing to `audit`. `ids` makes identifiers for new
    /// instruments and mandates; they must be unguessable and unique.
    pub fn new(
        stores: PaymentStores,
        rails: Vec<Arc<dyn Rail>>,
        checkout: Arc<dyn CheckoutProtocol>,
        audit: SharedAuditSink,
        ids: IdSource,
        mode: DeploymentMode,
        config: EngineConfig,
        directory: Arc<dyn Directory>,
    ) -> Self {
        Self {
            directory,
            stores,
            rails,
            checkout,
            audit,
            ids,
            mode,
            config,
        }
    }

    fn waiting_from(record: &InstrumentRecord, payment: &PaymentRecord) -> Option<Waiting> {
        let instrument = &record.instrument;
        if payment.state != PaymentState::AwaitingApproval {
            return None;
        }
        let quote = payment.quote.as_ref()?;
        Some(Waiting {
            instrument_id: instrument.id.clone(),
            label: instrument.label.clone(),
            last_four: instrument
                .last_four
                .as_ref()
                .map(|four| four.as_str().to_owned()),
            owner: instrument.owner.clone(),
            agent: payment.agent.clone(),
            reference: payment.reference.clone(),
            seller_id: quote.seller.id.clone(),
            seller_name: quote.seller.display_name.clone(),
            seller_verified: matches!(quote.seller.identity, SellerIdentity::Verified { .. }),
            needs_proof: record.approval.needs_proof(&quote.amount),
            approvals: record.governance.map_or(1, |g| g.payment_approvals),
            amount: quote.amount.clone(),
            expires_at: quote.expires_at,
        })
    }

    /// The payment `reference` on `instrument`, if it is waiting for its
    /// owner. For the host, which asks the owner; it answers no caller.
    pub async fn waiting(
        &self,
        instrument: &str,
        reference: &PaymentReference,
    ) -> Result<Option<Waiting>, ServiceError> {
        let (Some(record), Some(payment)) = (
            self.stores.instrument(instrument).await?,
            self.stores.payment(instrument, reference).await?,
        ) else {
            return Ok(None);
        };
        Ok(Self::waiting_from(&record, &payment))
    }

    /// The freeze standing on `instrument`, as its owner's device is shown
    /// it when asked to lift it. `None` when there is none.
    pub async fn standing_freeze(
        &self,
        instrument: &str,
    ) -> Result<Option<Standing>, ServiceError> {
        let Some(record) = self.stores.instrument(instrument).await? else {
            return Ok(None);
        };
        Ok(record.freeze.as_ref().map(|freeze| Standing {
            instrument_id: record.instrument.id.clone(),
            label: record.instrument.label.clone(),
            last_four: record
                .instrument
                .last_four
                .as_ref()
                .map(|four| four.as_str().to_owned()),
            owner: record.instrument.owner.clone(),
            frozen_by: freeze.by.clone(),
            frozen_at: freeze.at,
            reason: freeze.reason.clone(),
        }))
    }

    /// Every freeze standing on an instrument `owner` decides for.
    pub async fn standing_freezes_of(&self, owner: &str) -> Result<Vec<Standing>, ServiceError> {
        let mut standing = Vec::new();
        for record in self.stores.instruments().await? {
            if self.decides(&record, owner).await {
                standing.extend(self.standing_freeze(&record.instrument.id).await?);
            }
        }
        Ok(standing)
    }

    /// Every payment waiting for `owner`, on the instruments they decide for.
    pub async fn waiting_of(&self, owner: &str) -> Result<Vec<Waiting>, ServiceError> {
        let mut waiting = Vec::new();
        for record in self.stores.instruments().await? {
            if !self.decides(&record, owner).await {
                continue;
            }
            for payment in self.stores.payments(&record.instrument.id).await? {
                waiting.extend(Self::waiting_from(&record, &payment));
            }
        }
        Ok(waiting)
    }

    /// Whether an instrument's owner and scope still stand: its owner still
    /// holds an entry, and a scope naming a context names one that exists and
    /// is no newer than the scope. A context deleted and created again at the
    /// same path is a different context, and inherits no instrument.
    async fn stands(&self, record: &InstrumentRecord) -> Result<bool, ServiceError> {
        let unread = |_| ServiceError::Internal("the directory could not be read".into());
        if !self
            .directory
            .holds_entry(&record.instrument.owner)
            .await
            .map_err(unread)?
        {
            return Ok(false);
        }
        match &record.instrument.scope {
            Scope::Context { path } | Scope::ContextTree { path } => Ok(self
                .directory
                .context_created_at(path)
                .await
                .map_err(unread)?
                .is_some_and(|created| created <= record.scope_since)),
            Scope::Vta => Ok(true),
            // A scope added later stands only once it is given a rule here.
            #[allow(unreachable_patterns)]
            _ => Ok(false),
        }
    }

    /// Writes the audit row for a change that is about to be made. Fails
    /// closed: with no row, the caller makes no change.
    async fn audit(
        &self,
        caller: &Caller<'_>,
        action: &str,
        resource: &str,
        outcome: &str,
        detail: Value,
    ) -> Result<(), ServiceError> {
        // References only; and nothing that reads as a card number, wherever
        // it came from.
        let detail = if guard::check_json(&detail).is_ok() {
            detail.to_string()
        } else {
            json!({"withheld": "card data"}).to_string()
        };
        vta_audit::record_with_detail(
            &self.audit,
            action,
            caller.did,
            Some(resource),
            outcome,
            Some(caller.channel),
            None,
            Some(&detail),
        )
        .await
        .map_err(|error| {
            tracing::error!(%error, action, "payments audit row not written; refusing");
            ServiceError::AuditUnavailable
        })
    }

    /// Records a refusal. Best effort: the refusal stands either way.
    async fn refused(&self, caller: &Caller<'_>, action: &str, resource: &str) -> ServiceError {
        vta_audit::record_with_detail_best_effort(
            &self.audit,
            action,
            caller.did,
            Some(resource),
            "denied",
            Some(caller.channel),
            None,
            None,
        )
        .await;
        ServiceError::PermissionDenied
    }

    /// Whether `caller` may see `instrument` at all.
    fn sees(caller: &Caller<'_>, instrument: &Instrument, context: Option<&str>) -> bool {
        if instrument.owner == caller.did {
            return true;
        }
        if instrument.status == InstrumentStatus::Deleted {
            return false;
        }
        match context {
            Some(context) => instrument.scope.covers(context) && (caller.acts_in)(context),
            None => match &instrument.scope {
                Scope::Vta => true,
                Scope::Context { path } | Scope::ContextTree { path } => (caller.acts_in)(path),
            },
        }
    }

    /// The instrument, if `caller` may see it.
    async fn visible(
        &self,
        caller: &Caller<'_>,
        id: &str,
        context: Option<&str>,
    ) -> Result<InstrumentRecord, ServiceError> {
        match self.stores.instrument(id).await? {
            Some(record) if Self::sees(caller, &record.instrument, context) => Ok(record),
            _ => Err(ServiceError::Declared(codes::INSTRUMENT_NOT_FOUND)),
        }
    }

    /// The instrument, if `caller` owns it and holds `capability`. Anyone
    /// else who can see it is refused; anyone who cannot is told it does not
    /// exist.
    async fn owned(
        &self,
        caller: &Caller<'_>,
        id: &str,
        capability: bool,
        action: &str,
        change: Change,
    ) -> Result<InstrumentRecord, ServiceError> {
        let record = self.visible(caller, id, None).await?;
        if !capability {
            return Err(self.refused(caller, action, id).await);
        }
        let Some(governance) = record.governance else {
            if record.instrument.owner != caller.did {
                return Err(self.refused(caller, action, id).await);
            }
            return Ok(record);
        };
        // A community instrument: its scope's administrators, as the host
        // names them now. Unreadable or empty, nobody decides.
        let administrators = self.governors(&record).await;
        if !administrators.iter().any(|did| did == caller.did) {
            return Err(self.refused(caller, action, id).await);
        }
        if administrators.len() == 1 || change == Change::Stops {
            return Ok(record);
        }
        // Never more than there are administrators: with fewer, all of them.
        let everyone = u32::try_from(administrators.len()).unwrap_or(u32::MAX);
        let needed = match change {
            Change::Pays => governance.payment_approvals,
            _ => governance.approvals,
        }
        .min(everyone);
        let have = caller.co_approvals.saturating_add(1);
        if have >= needed {
            return Ok(record);
        }
        Err(ServiceError::NeedsApprovals {
            instrument: id.to_owned(),
            still_needed: needed - have,
        })
    }

    /// An instrument as `reader` is shown it.
    async fn shown(&self, record: &InstrumentRecord, reader: &str) -> Value {
        record_to_wire(record, self.decides(record, reader).await)
    }

    /// Whether `did` decides for this instrument: its owner, or for a
    /// community instrument one of its administrators now (the recorded
    /// owner has no say of its own there).
    pub async fn decides(&self, record: &InstrumentRecord, did: &str) -> bool {
        match record.governance {
            None => record.instrument.owner == did,
            Some(_) => self.governors(record).await.iter().any(|a| a == did),
        }
    }

    /// The administrators of `context` now (`None`: of the whole VTA), as
    /// the host names them. Empty when it cannot say.
    pub async fn administrators(&self, context: Option<&str>) -> Vec<String> {
        let mut administrators = self
            .directory
            .administrators_of(context)
            .await
            .unwrap_or_default();
        administrators.sort();
        administrators.dedup();
        administrators
    }

    /// A community instrument as the host puts a change to its governors:
    /// its label, the context its scope names and who governs it now. `None`
    /// for an instrument that is not one, or is not there.
    pub async fn governed(&self, instrument: &str) -> Result<Option<Governed>, ServiceError> {
        let Some(record) = self.stores.instrument(instrument).await? else {
            return Ok(None);
        };
        if record.governance.is_none() {
            return Ok(None);
        }
        let context = match &record.instrument.scope {
            Scope::Vta => None,
            Scope::Context { path } | Scope::ContextTree { path } => Some(path.clone()),
        };
        Ok(Some(Governed {
            label: record.instrument.label.clone(),
            governors: self.governors(&record).await,
            context,
        }))
    }

    /// The administrators who govern a community instrument now. Empty when
    /// the host cannot say.
    pub async fn governors(&self, record: &InstrumentRecord) -> Vec<String> {
        let context = match &record.instrument.scope {
            Scope::Vta => None,
            Scope::Context { path } | Scope::ContextTree { path } => Some(path.as_str()),
        };
        let mut administrators = self
            .directory
            .administrators_of(context)
            .await
            .unwrap_or_default();
        administrators.sort();
        administrators.dedup();
        administrators
    }

    fn rail(&self, id: &RailId) -> Option<&Arc<dyn Rail>> {
        self.rails.iter().find(|rail| &rail.describe().id == id)
    }

    /// Asks the rail whether a pending enrolment has finished, and activates
    /// the instrument if it has. Otherwise answers the provider's page the
    /// owner finishes at, which lets whoever holds it try to link an account
    /// here: the caller shows it to the owner only, and nothing logs it.
    async fn settle_enrolment(
        &self,
        caller: &Caller<'_>,
        record: &mut InstrumentRecord,
    ) -> Result<Option<String>, ServiceError> {
        let Some(rail_id) = record.pending_rail.clone() else {
            return Ok(None);
        };
        let Some(rail) = self.rail(&rail_id) else {
            return Ok(None);
        };
        let request = EnrolRequest {
            owner: record.instrument.owner.clone(),
            idempotency_key: record.instrument.id.clone(),
            redirect_uri: record.pending_redirect.clone(),
        };
        match rail.enrol(request).await {
            Ok(EnrolOutcome::Continue { url }) => {
                let usable = url.starts_with("https://") && guard::check_text(&url).is_ok();
                Ok(usable.then_some(url))
            }
            Ok(EnrolOutcome::Enrolled {
                provider_reference,
                brand,
                last_four,
            }) => {
                if guard::check_text(&provider_reference).is_err() {
                    return Err(ServiceError::Declared(codes::CARD_DATA_REFUSED));
                }
                record.instrument.brand = brand.filter(|brand| guard::check_text(brand).is_ok());
                record.instrument.last_four = last_four;
                record.instrument.rails = vec![RailBinding {
                    rail: rail_id.clone(),
                    provider_reference,
                }];
                record.instrument.status = InstrumentStatus::Active;
                record.pending_rail = None;
                record.pending_redirect = None;
                self.audit(
                    caller,
                    actions::INSTRUMENT_ACTIVATE,
                    &record.instrument.id,
                    "success",
                    json!({"rail": rail_id.as_str()}),
                )
                .await?;
                self.stores.put_instrument(record).await?;
                Ok(None)
            }
            // The provider is down: the instrument stays pending.
            Err(RailError::Unavailable) => Ok(None),
            Err(error) => {
                tracing::warn!(%error, instrument = record.instrument.id, "enrolment not settled");
                Ok(None)
            }
        }
    }

    /// `payments/instruments/enrol`.
    pub async fn enrol(
        &self,
        caller: &Caller<'_>,
        payload: &wire::instruments::enrol::v0_1::Payload,
        now: SystemTime,
    ) -> Result<wire::instruments::enrol::v0_1::Response, ServiceError> {
        if !caller.capabilities.instrument_manage {
            return Err(self.refused(caller, actions::INSTRUMENT_ENROL, "-").await);
        }
        let payload = from_wire(payload)?;
        if guard::check_json(&payload).is_err() {
            return Err(ServiceError::Declared(codes::CARD_DATA_REFUSED));
        }
        let rail_id = RailId::new(text(&payload, "railId")?)
            .map_err(|_| ServiceError::Malformed("not a rail identifier"))?;
        let Some(rail) = self.rail(&rail_id) else {
            return Err(ServiceError::Declared(codes::RAIL_UNKNOWN));
        };
        // Refused before anything is stored: an account link never starts
        // towards an address the operator did not list.
        let pending_redirect = rail
            .enrolment_redirect(payload.get("redirectUri").and_then(Value::as_str))
            .map_err(|error| {
                ServiceError::Declared(match error {
                    RailError::RedirectRequired => codes::REDIRECT_REQUIRED,
                    _ => codes::REDIRECT_NOT_ALLOWED,
                })
            })?;
        let scope: Scope = serde_json::from_value(payload["scope"].clone())
            .map_err(|_| ServiceError::Malformed("the path does not fit the kind of scope"))?;
        let mut record = InstrumentRecord {
            instrument: Instrument {
                id: (self.ids)(),
                kind: InstrumentKind::OwnerCard,
                owner: caller.did.to_owned(),
                label: text(&payload, "label")?.to_owned(),
                brand: None,
                last_four: None,
                scope,
                status: InstrumentStatus::Pending,
                rails: Vec::new(),
            },
            policy: policy_from_wire(&payload["policy"])?,
            approval: approval_from_wire(&payload)?,
            retention: Retention::default(),
            freeze: None,
            governance: governance_from_wire(&payload)?,
            pending_rail: Some(rail_id.clone()),
            pending_redirect,
            scope_since: now,
        };
        if !self.stands(&record).await? {
            return Err(ServiceError::Malformed("the scope names no context"));
        }
        // A community instrument is enrolled by one of the administrators
        // who will govern it, and by nobody else.
        if record.governance.is_some()
            && !self
                .governors(&record)
                .await
                .iter()
                .any(|did| did == caller.did)
        {
            return Err(self.refused(caller, actions::INSTRUMENT_ENROL, "-").await);
        }
        self.audit(
            caller,
            actions::INSTRUMENT_ENROL,
            &record.instrument.id,
            "success",
            json!({"rail": rail_id.as_str(), "scope": record.instrument.scope}),
        )
        .await?;
        // Stored pending before the provider is asked, so a provider that
        // answers and a VTA that then stops still agree there is one.
        self.stores.put_instrument(&record).await?;
        let owner_action = self.settle_enrolment(caller, &mut record).await?;
        let mut response = json!({ "instrument": self.shown(&record, caller.did).await });
        if let Some(url) = owner_action {
            response["ownerActionUrl"] = json!(url);
        }
        to_wire(response)
    }

    /// `payments/instruments/list`.
    pub async fn list_instruments(
        &self,
        caller: &Caller<'_>,
        payload: &wire::instruments::list::v0_1::Payload,
    ) -> Result<wire::instruments::list::v0_1::Response, ServiceError> {
        if !caller.capabilities.instrument_read {
            return Err(ServiceError::PermissionDenied);
        }
        let payload = from_wire(payload)?;
        let context = payload.get("context").and_then(Value::as_str);
        let instruments: Vec<InstrumentRecord> = self
            .stores
            .instruments()
            .await?
            .iter()
            .filter(|record| Self::sees(caller, &record.instrument, context))
            .filter(|record| context.is_none_or(|context| record.instrument.scope.covers(context)))
            .take(256)
            .cloned()
            .collect();
        let mut shown = Vec::with_capacity(instruments.len());
        for record in &instruments {
            shown.push(self.shown(record, caller.did).await);
        }
        to_wire(json!({ "instruments": shown }))
    }

    /// `payments/instruments/get`. For a pending instrument, asks the rail
    /// whether enrolment has finished; if not, a party that may finish it
    /// (one that decides for the instrument and may enrol) is given the
    /// provider's page again. Any other reader is not told there is one.
    pub async fn get_instrument(
        &self,
        caller: &Caller<'_>,
        payload: &wire::instruments::get::v0_1::Payload,
    ) -> Result<wire::instruments::get::v0_1::Response, ServiceError> {
        if !caller.capabilities.instrument_read {
            return Err(ServiceError::PermissionDenied);
        }
        let payload = from_wire(payload)?;
        let mut record = self
            .visible(caller, text(&payload, "instrumentId")?, None)
            .await?;
        let mut owner_action = None;
        if record.instrument.status == InstrumentStatus::Pending {
            owner_action = self.settle_enrolment(caller, &mut record).await?;
        }
        let mut response = json!({
            "instrument": self.shown(&record, caller.did).await,
            "policy": policy_to_wire(&record.policy),
            "approval": approval_to_wire(&record.approval),
        });
        if let Some(url) = owner_action
            && caller.capabilities.instrument_manage
            && self.decides(&record, caller.did).await
        {
            response["ownerActionUrl"] = json!(url);
        }
        to_wire(response)
    }

    /// `payments/instruments/authorize`. The owner hands in what the rail's
    /// provider returned after they linked an account there; the rail
    /// exchanges it, and the enrolment is settled as `get` settles it.
    pub async fn authorize(
        &self,
        caller: &Caller<'_>,
        payload: &wire::instruments::authorize::v0_1::Payload,
    ) -> Result<wire::instruments::authorize::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        let id = text(&payload, "instrumentId")?;
        let action = actions::INSTRUMENT_AUTHORIZE;
        // Linking an account is what lets the instrument start paying.
        let mut record = self
            .owned(
                caller,
                id,
                caller.capabilities.instrument_manage,
                action,
                Change::Widens,
            )
            .await?;
        if guard::check_json(&payload).is_err() {
            return Err(ServiceError::Declared(codes::CARD_DATA_REFUSED));
        }
        let rail = match (record.instrument.status, record.pending_rail.clone()) {
            (InstrumentStatus::Pending, Some(rail_id)) => self
                .rail(&rail_id)
                .cloned()
                .ok_or(ServiceError::Declared(codes::RAIL_UNAVAILABLE))?,
            // Not waiting for a link: answered as it stands.
            _ => {
                return to_wire(json!({ "instrument": self.shown(&record, caller.did).await }));
            }
        };
        // The code is not in the row: it is a credential while it lives.
        self.audit(caller, action, id, "success", json!({})).await?;
        let returned = EnrolReturn {
            owner: record.instrument.owner.clone(),
            idempotency_key: record.instrument.id.clone(),
            state: text(&payload, "state")?.to_owned(),
            code: zeroize::Zeroizing::new(text(&payload, "code")?.to_owned()),
        };
        match rail.finish_enrolment(returned).await {
            Ok(()) => {}
            Err(RailError::Unavailable) => {
                return Err(ServiceError::Declared(codes::RAIL_UNAVAILABLE));
            }
            Err(error) => {
                tracing::info!(%error, instrument = id, "an account link was refused");
                return Err(ServiceError::Declared(codes::AUTHORIZATION_REFUSED));
            }
        }
        let owner_action = self.settle_enrolment(caller, &mut record).await?;
        let mut response = json!({ "instrument": self.shown(&record, caller.did).await });
        if let Some(url) = owner_action {
            response["ownerActionUrl"] = json!(url);
        }
        to_wire(response)
    }

    async fn set_status(
        &self,
        caller: &Caller<'_>,
        id: &str,
        action: &str,
        from: InstrumentStatus,
        to: InstrumentStatus,
    ) -> Result<Value, ServiceError> {
        let mut record = self
            .owned(
                caller,
                id,
                caller.capabilities.instrument_manage,
                action,
                if to == InstrumentStatus::Suspended {
                    Change::Stops
                } else {
                    Change::Widens
                },
            )
            .await?;
        if record.instrument.status == from {
            self.audit_stop(caller, action, id, json!({})).await?;
            record.instrument.status = to;
            self.stores.put_instrument(&record).await?;
        } else if record.instrument.status != to {
            // Not the owner's to change this way: frozen, pending or removed.
            return Err(self.refused(caller, action, id).await);
        }
        Ok(json!({ "instrument": self.shown(&record, caller.did).await }))
    }

    /// `payments/freeze`: the stop button for a party that is not the owner.
    ///
    /// The one change to an instrument that does not go through `owned`:
    /// whoever may see it, as an administrator (`PaymentInstrumentManage`) or
    /// as an agent that may use it (`PaymentRequest`), may stop it. It can
    /// only stop spending, and only the owner undoes it. The freeze is kept
    /// apart from the owner's suspension (`InstrumentRecord::freeze`).
    pub async fn freeze(
        &self,
        caller: &Caller<'_>,
        payload: &wire::freeze::v0_1::Payload,
        now: SystemTime,
    ) -> Result<wire::freeze::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        if guard::check_json(&payload).is_err() {
            return Err(ServiceError::Declared(codes::CARD_DATA_REFUSED));
        }
        let id = text(&payload, "instrumentId")?;
        let action = actions::INSTRUMENT_FREEZE;
        let context = payload.get("context").and_then(Value::as_str);
        let mut record = self.visible(caller, id, context).await?;
        if !(caller.capabilities.instrument_manage || caller.capabilities.request) {
            return Err(self.refused(caller, action, id).await);
        }
        let stopped = match record.instrument.status {
            InstrumentStatus::Active => Some(InstrumentStatus::Frozen),
            // The owner's suspension stays; the freeze is recorded beside it
            // and holds once the owner resumes.
            InstrumentStatus::Suspended if record.freeze.is_none() => {
                Some(InstrumentStatus::Suspended)
            }
            // A freeze already stands: the first one's record is kept.
            InstrumentStatus::Frozen | InstrumentStatus::Suspended => None,
            _ => return Err(self.refused(caller, action, id).await),
        };
        if let Some(status) = stopped {
            let reason = payload
                .get("reason")
                .and_then(Value::as_str)
                .map(|reason| bounded(reason, 200));
            // A stop fails towards stopped: the audit log being down, by
            // accident or by design, never keeps a card spending. Who, when
            // and why are kept with the instrument itself.
            self.audit_stop(caller, action, id, json!({"reason": reason}))
                .await?;
            record.instrument.status = status;
            record.freeze = Some(FreezeMark {
                by: caller.did.to_owned(),
                at: now,
                reason,
            });
            self.stores.put_instrument(&record).await?;
        }
        // On every freeze, a repeated one included: the rails are asked to
        // revoke whatever is still unused.
        let revoked = self.revoke_under_stop(caller, id, now, "freeze").await;
        to_wire(json!({
            "instrument": self.shown(&record, caller.did).await,
            "credentialsRevoked": revoked,
        }))
    }

    /// `payments/unfreeze`: the owner, and nobody else, lifts a freeze. A
    /// suspended instrument that was frozen while suspended stays suspended.
    ///
    /// Lifting a freeze starts spending again, so it is held to the
    /// instrument's approval rules: unless `proven` (the host verified a
    /// proof that the owner was present on their device), an instrument
    /// whose rules ask for one is answered unchanged with
    /// `next: ownerVerification`, and the host puts it to the owner's device.
    pub async fn unfreeze(
        &self,
        caller: &Caller<'_>,
        payload: &wire::unfreeze::v0_1::Payload,
        proven: bool,
    ) -> Result<wire::unfreeze::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        let id = text(&payload, "instrumentId")?;
        let action = actions::INSTRUMENT_UNFREEZE;
        let mut record = self
            .owned(
                caller,
                id,
                caller.capabilities.instrument_manage,
                action,
                Change::Widens,
            )
            .await?;
        let lifted = match record.instrument.status {
            InstrumentStatus::Frozen => Some(InstrumentStatus::Active),
            InstrumentStatus::Suspended if record.freeze.is_some() => {
                Some(InstrumentStatus::Suspended)
            }
            InstrumentStatus::Active => None,
            // Suspended and never frozen, pending or removed.
            _ => return Err(self.refused(caller, action, id).await),
        };
        if lifted.is_some() && !proven && record.approval.unfreeze_needs_proof() {
            return to_wire(json!({
                "instrument": self.shown(&record, caller.did).await,
                "next": "ownerVerification",
            }));
        }
        if let Some(status) = lifted {
            self.audit(caller, action, id, "success", json!({"proven": proven}))
                .await?;
            record.instrument.status = status;
            record.freeze = None;
            self.stores.put_instrument(&record).await?;
        }
        to_wire(json!({ "instrument": self.shown(&record, caller.did).await }))
    }

    /// `payments/instruments/suspend`.
    pub async fn suspend(
        &self,
        caller: &Caller<'_>,
        payload: &wire::instruments::suspend::v0_1::Payload,
    ) -> Result<wire::instruments::suspend::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        let id = text(&payload, "instrumentId")?;
        let response = self
            .set_status(
                caller,
                id,
                actions::INSTRUMENT_SUSPEND,
                InstrumentStatus::Active,
                InstrumentStatus::Suspended,
            )
            .await?;
        to_wire(response)
    }

    /// `payments/instruments/resume`. The owner lifts their own suspension
    /// and nothing else: a freeze recorded while suspended then holds.
    pub async fn resume(
        &self,
        caller: &Caller<'_>,
        payload: &wire::instruments::resume::v0_1::Payload,
    ) -> Result<wire::instruments::resume::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        let id = text(&payload, "instrumentId")?;
        let action = actions::INSTRUMENT_RESUME;
        let mut record = self
            .owned(
                caller,
                id,
                caller.capabilities.instrument_manage,
                action,
                Change::Widens,
            )
            .await?;
        match record.instrument.status {
            InstrumentStatus::Suspended => {
                let frozen = record.freeze.is_some();
                self.audit(caller, action, id, "success", json!({"frozen": frozen}))
                    .await?;
                record.instrument.status = if frozen {
                    InstrumentStatus::Frozen
                } else {
                    InstrumentStatus::Active
                };
                self.stores.put_instrument(&record).await?;
            }
            InstrumentStatus::Active => {}
            // Frozen, pending or removed: not the owner's to restart this way.
            _ => return Err(self.refused(caller, action, id).await),
        }
        to_wire(json!({ "instrument": self.shown(&record, caller.did).await }))
    }

    /// `payments/instruments/delete`.
    pub async fn delete(
        &self,
        caller: &Caller<'_>,
        payload: &wire::instruments::delete::v0_1::Payload,
    ) -> Result<wire::instruments::delete::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        let id = text(&payload, "instrumentId")?;
        let action = actions::INSTRUMENT_DELETE;
        let mut record = self
            .owned(
                caller,
                id,
                caller.capabilities.instrument_manage,
                action,
                Change::Widens,
            )
            .await?;
        if record.instrument.status != InstrumentStatus::Deleted {
            let ledger = self.stores.ledger(id).await?.ledger;
            let outstanding = self.stores.payments(id).await?.iter().any(|payment| {
                is_outstanding(payment.state)
                    || matches!(
                        ledger.entry(&payment.reference).map(|entry| entry.state),
                        Some(EntryState::Held | EntryState::Submitted)
                    )
            });
            if outstanding {
                return Err(ServiceError::Declared(codes::PAYMENTS_OUTSTANDING));
            }
            self.audit(caller, action, id, "success", json!({})).await?;
            // The rails that may hold something for this enrolment.
            let mut rails: Vec<RailId> = record
                .instrument
                .rails
                .iter()
                .map(|binding| binding.rail.clone())
                .chain(record.pending_rail.clone())
                .collect();
            rails.dedup();
            // Stopped first, so nothing is authorised while its mandates go.
            record.instrument.status = InstrumentStatus::Deleted;
            record.pending_rail = None;
            record.pending_redirect = None;
            self.stores.put_instrument(&record).await?;
            for mandate in self.stores.mandates(id).await? {
                self.stores.remove_mandate(id, &mandate.id).await?;
            }
            // Ends an account link at the provider. Best effort: the
            // instrument is deleted whatever the provider says.
            for rail_id in rails {
                if let Some(rail) = self.rail(&rail_id)
                    && let Err(error) = rail.forget_enrolment(id).await
                {
                    tracing::warn!(
                        %error, instrument = id, rail = rail_id.as_str(),
                        "the provider kept what the deleted instrument's enrolment left there"
                    );
                }
            }
        }
        to_wire(json!({}))
    }

    /// `payments/policy/set`.
    pub async fn set_policy(
        &self,
        caller: &Caller<'_>,
        payload: &wire::policy::set::v0_1::Payload,
    ) -> Result<wire::policy::set::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        let id = text(&payload, "instrumentId")?;
        let action = actions::POLICY_SET;
        let mut record = self
            .owned(
                caller,
                id,
                caller.capabilities.policy_manage,
                action,
                Change::Widens,
            )
            .await?;
        if record.instrument.status == InstrumentStatus::Deleted {
            return Err(ServiceError::Declared(codes::INSTRUMENT_NOT_FOUND));
        }
        let policy = policy_from_wire(&payload["policy"])?;
        let approval = approval_from_wire(&payload)?;
        if policy != record.policy || approval != record.approval {
            self.audit(
                caller,
                action,
                id,
                "success",
                json!({
                    "before": policy_to_wire(&record.policy),
                    "after": policy_to_wire(&policy),
                    "approvalBefore": approval_to_wire(&record.approval),
                    "approvalAfter": approval_to_wire(&approval),
                }),
            )
            .await?;
            record.policy = policy;
            record.approval = approval;
            self.stores.put_instrument(&record).await?;
        }
        to_wire(json!({
            "policy": policy_to_wire(&record.policy),
            "approval": approval_to_wire(&record.approval),
        }))
    }

    /// `payments/scope/set`: the owner replaces where the instrument may be
    /// used. The scope names the context as it exists now.
    pub async fn set_scope(
        &self,
        caller: &Caller<'_>,
        payload: &wire::scope::set::v0_1::Payload,
        now: SystemTime,
    ) -> Result<wire::scope::set::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        let id = text(&payload, "instrumentId")?;
        let action = actions::SCOPE_SET;
        let mut record = self
            .owned(
                caller,
                id,
                caller.capabilities.instrument_manage,
                action,
                Change::Widens,
            )
            .await?;
        if record.instrument.status == InstrumentStatus::Deleted {
            return Err(ServiceError::Declared(codes::INSTRUMENT_NOT_FOUND));
        }
        let scope: Scope = serde_json::from_value(payload["scope"].clone())
            .map_err(|_| ServiceError::Malformed("the path does not fit the kind of scope"))?;
        // The same scope, still standing, is left as it is. One that no
        // longer stands (its context was deleted and made again) is set
        // afresh: that is how its owner takes the new context.
        if scope == record.instrument.scope && self.stands(&record).await? {
            return to_wire(json!({ "instrument": self.shown(&record, caller.did).await }));
        }
        let before = record.instrument.scope.clone();
        record.instrument.scope = scope;
        record.scope_since = now;
        if !self.stands(&record).await? {
            return Err(ServiceError::Malformed("the scope names no context"));
        }
        self.audit(
            caller,
            action,
            id,
            "success",
            json!({"before": before, "after": record.instrument.scope}),
        )
        .await?;
        self.stores.put_instrument(&record).await?;
        to_wire(json!({ "instrument": self.shown(&record, caller.did).await }))
    }

    /// `payments/governance/set`: who decides for the instrument from now on.
    /// Decided under the governance in force before the change.
    pub async fn set_governance(
        &self,
        caller: &Caller<'_>,
        payload: &wire::governance::set::v0_1::Payload,
    ) -> Result<wire::governance::set::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        let id = text(&payload, "instrumentId")?;
        let action = actions::GOVERNANCE_SET;
        let governance = match payload["governance"]["kind"].as_str() {
            Some("owner") => None,
            Some("administrators") => governance_from_wire(&payload)?,
            _ => return Err(ServiceError::Malformed("an unknown kind of governance")),
        };
        let owned = self
            .owned(
                caller,
                id,
                caller.capabilities.instrument_manage,
                action,
                Change::Widens,
            )
            .await;
        // Unchanged: the same numbers, or one person's already the issuer's.
        // Asked by one who decides for it, it is answered as it stands,
        // without collecting approvals for a change that is not made.
        let unchanged = |record: &InstrumentRecord| {
            governance == record.governance
                && (governance.is_some() || record.instrument.owner == caller.did)
        };
        let mut record = match owned {
            Err(error @ ServiceError::NeedsApprovals { .. }) => {
                let record = self.visible(caller, id, None).await?;
                if record.instrument.status != InstrumentStatus::Deleted && unchanged(&record) {
                    return to_wire(json!({ "instrument": self.shown(&record, caller.did).await }));
                }
                return Err(error);
            }
            other => other?,
        };
        if record.instrument.status == InstrumentStatus::Deleted {
            return Err(ServiceError::Declared(codes::INSTRUMENT_NOT_FOUND));
        }
        if unchanged(&record) {
            return to_wire(json!({ "instrument": self.shown(&record, caller.did).await }));
        }
        let before = governance_to_wire(record.governance.as_ref(), &record.instrument.owner);
        record.governance = governance;
        match governance {
            // Never handed to a group the issuer is not in.
            Some(_) => {
                if !self
                    .governors(&record)
                    .await
                    .iter()
                    .any(|d| d == caller.did)
                {
                    return Err(self.refused(caller, action, id).await);
                }
            }
            // One person's again: the issuer's, alone.
            None => record.instrument.owner = caller.did.to_owned(),
        }
        let after = governance_to_wire(record.governance.as_ref(), &record.instrument.owner);
        self.audit(
            caller,
            action,
            id,
            "success",
            json!({"before": before, "after": after}),
        )
        .await?;
        self.stores.put_instrument(&record).await?;
        to_wire(json!({ "instrument": self.shown(&record, caller.did).await }))
    }

    /// `payments/mandates/create`. A closed mandate is how an owner approves
    /// a payment that is waiting for them.
    pub async fn create_mandate(
        &self,
        caller: &Caller<'_>,
        payload: &wire::mandates::create::v0_1::Payload,
        now: SystemTime,
    ) -> Result<wire::mandates::create::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        let id = text(&payload, "instrumentId")?;
        let action = actions::MANDATE_CREATE;
        // Approving one waiting payment is a lesser change than an open
        // budget; which it is decides how many administrators it takes.
        let change = match payload["terms"]["kind"].as_str() {
            Some("closed") => Change::Pays,
            _ => Change::Widens,
        };
        let record = self
            .owned(caller, id, caller.capabilities.pay, action, change)
            .await?;
        if record.instrument.status == InstrumentStatus::Deleted {
            return Err(ServiceError::Declared(codes::INSTRUMENT_NOT_FOUND));
        }
        let terms = terms_from_wire(&payload["terms"])?;
        let agent = text(&payload, "agent")?;
        let not_after = match &terms {
            MandateTerms::Open { not_after, .. } | MandateTerms::Closed { not_after, .. } => {
                *not_after
            }
        };
        if not_after <= now {
            return Err(ServiceError::Malformed("the mandate has already ended"));
        }
        if let MandateTerms::Closed {
            reference,
            seller,
            amount,
            ..
        } = &terms
        {
            // Not while the instrument is stopped: the owner lifts the stop
            // first, so an approval never outlives a freeze unnoticed.
            if record.instrument.status != InstrumentStatus::Active {
                return Err(ServiceError::Declared(codes::NOT_APPROVABLE));
            }
            // The owner approves what the VTA fetched from the seller, never
            // an agent's description of it.
            let waiting = self.stores.payment(id, reference).await?;
            let matches = waiting.is_some_and(|payment| {
                payment.state == PaymentState::AwaitingApproval
                    && payment.agent == agent
                    && payment
                        .quote
                        .is_some_and(|quote| &quote.seller.id == seller && &quote.amount == amount)
            });
            if !matches {
                return Err(ServiceError::Declared(codes::NOT_APPROVABLE));
            }
        }
        let mandate = Mandate {
            id: (self.ids)(),
            instrument: id.to_owned(),
            owner: caller.did.to_owned(),
            agent: agent.to_owned(),
            issued_at: now,
            bound_at: None,
            terms,
        };
        self.audit(
            caller,
            action,
            id,
            "success",
            json!({"mandate": mandate.id, "agent": agent, "terms": terms_to_wire(&mandate.terms)}),
        )
        .await?;
        self.stores.put_mandate(&mandate).await?;
        to_wire(json!({ "mandate": mandate_to_wire(&mandate) }))
    }

    /// `payments/mandates/list`.
    pub async fn list_mandates(
        &self,
        caller: &Caller<'_>,
        payload: &wire::mandates::list::v0_1::Payload,
    ) -> Result<wire::mandates::list::v0_1::Response, ServiceError> {
        if !caller.capabilities.instrument_read {
            return Err(ServiceError::PermissionDenied);
        }
        let payload = from_wire(payload)?;
        let id = text(&payload, "instrumentId")?;
        let record = self.visible(caller, id, None).await?;
        let owner = self.decides(&record, caller.did).await;
        let mandates: Vec<Value> = self
            .stores
            .mandates(id)
            .await?
            .iter()
            .filter(|mandate| owner || mandate.agent == caller.did)
            .take(1024)
            .map(mandate_to_wire)
            .collect();
        to_wire(json!({ "mandates": mandates }))
    }

    /// `payments/mandates/revoke`.
    pub async fn revoke_mandate(
        &self,
        caller: &Caller<'_>,
        payload: &wire::mandates::revoke::v0_1::Payload,
    ) -> Result<wire::mandates::revoke::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        let id = text(&payload, "instrumentId")?;
        let mandate = text(&payload, "mandateId")?;
        let action = actions::MANDATE_REVOKE;
        self.owned(caller, id, caller.capabilities.pay, action, Change::Stops)
            .await?;
        self.audit_stop(caller, action, id, json!({"mandate": mandate}))
            .await?;
        self.stores.remove_mandate(id, mandate).await?;
        to_wire(json!({}))
    }

    /// `payments/pay`: carries the payment forward until it is paid, has
    /// ended, or needs somebody.
    pub async fn pay(
        &self,
        caller: &Caller<'_>,
        payload: &wire::pay::v0_1::Payload,
        now: SystemTime,
    ) -> Result<wire::pay::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        let (id, context, target) = (
            text(&payload, "instrumentId")?,
            text(&payload, "context")?,
            text(&payload, "target")?,
        );
        if !caller.capabilities.request || !(caller.acts_in)(context) {
            return Err(self.refused(caller, actions::PAYMENT_STEP, id).await);
        }
        if guard::check_json(&payload).is_err() {
            return Err(ServiceError::Declared(codes::CARD_DATA_REFUSED));
        }
        let reference = PaymentReference::new(text(&payload, "reference")?)
            .map_err(|_| ServiceError::Malformed("not a payment reference"))?;
        let under = payload
            .get("mandateId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let max_amount = payload
            .get("maxAmount")
            .map(|v| serde_json::from_value::<crate::money::Money>(v.clone()))
            .transpose()
            .map_err(|_| ServiceError::Malformed("not an amount"))?;
        // Visible means usable in this context by this caller.
        self.visible(caller, id, Some(context)).await?;

        let rails: Vec<&dyn Rail> = self.rails.iter().map(AsRef::as_ref).collect();
        let env = Env {
            checkout: self.checkout.as_ref(),
            rails: &rails,
            mode: self.mode,
            config: self.config,
        };
        let (mut contention, mut steps) = (0, 0);
        let (record, step) = loop {
            // Everything is read fresh for each step: the instrument may
            // have been suspended, a mandate given or withdrawn.
            let instrument = self.visible(caller, id, Some(context)).await?;
            // A new payment needs the owner and the scope to stand still; one
            // already begun runs its course.
            if self.stores.payment(id, &reference).await?.is_none()
                && !self.stands(&instrument).await?
            {
                return Err(ServiceError::Declared(codes::INSTRUMENT_NOT_FOUND));
            }
            // A mandate was given to the agent's entry as it stood then. One
            // deleted and granted again is not that entry.
            let agent_since = self
                .directory
                .entry_made_at(caller.did)
                .await
                .map_err(|_| ServiceError::Internal("the directory could not be read".into()))?;
            let mut mandates = self.stores.mandates(id).await?;
            mandates.retain(|mandate| {
                mandate.agent != caller.did
                    || agent_since.is_some_and(|since| mandate.binds_entry_made(since))
            });
            let read = self.stores.ledger(id).await?;
            let mut record = match self.stores.payment(id, &reference).await? {
                Some(record) => {
                    if record.context != context
                        || record.target != target
                        || record.agent != caller.did
                        || record.under != under
                        || record.max_amount != max_amount
                    {
                        return Err(ServiceError::Declared(codes::REFERENCE_REUSED));
                    }
                    record
                }
                None => {
                    // A named mandate is an open one of this caller's here.
                    if let Some(under) = &under {
                        let held = mandates.iter().any(|mandate| {
                            &mandate.id == under
                                && mandate.agent == caller.did
                                && mandate.instrument == id
                                && matches!(mandate.terms, MandateTerms::Open { .. })
                        });
                        if !held {
                            return Err(ServiceError::Declared(codes::MANDATE_NOT_FOUND));
                        }
                    }
                    let mut record =
                        PaymentRecord::new(reference.clone(), id, context, caller.did, target, now);
                    record.under = under.clone();
                    record.max_amount = max_amount.clone();
                    record
                }
            };
            let before = record.history.len();
            let mut ledger = read.ledger.clone();
            let authority = Authority {
                instrument: &instrument.instrument,
                policy: &instrument.policy,
                mandates: &mandates,
            };
            let step = advance(&mut record, &mut ledger, &authority, &env, now).await;
            let moved = record.history.len() > before;
            let is_new = before == 1 && record.history.len() == 1 && read_is_new(&record, now);
            if moved || is_new {
                let states: Vec<&str> = record.history[before.saturating_sub(1)..]
                    .iter()
                    .map(|(_, state)| state_to_wire(*state))
                    .collect();
                self.audit(
                    caller,
                    actions::PAYMENT_STEP,
                    id,
                    "success",
                    json!({
                        "reference": reference,
                        "states": states,
                        "amount": record.quote.as_ref().map(|quote| &quote.amount),
                        "seller": record.quote.as_ref().map(|quote| bounded(&quote.seller.id, 256)),
                        "mandate": record.mandate,
                        "reason": record.denial.as_ref().map(|denial| denial_to_wire(denial).0),
                    }),
                )
                .await?;
            }
            if !self.stores.commit(&read, &ledger, &record).await? {
                // Another request wrote this ledger first. Nothing of this
                // step was stored; run it again on what is there now.
                contention += 1;
                if contention > MAX_CONTENTION {
                    return Err(ServiceError::Declared(codes::BUSY));
                }
                continue;
            }
            steps += 1;
            if step != Step::Continue || steps >= MAX_STEPS {
                break (record, step);
            }
        };

        let mut response = json!({ "payment": payment_to_wire(&record) });
        match step {
            Step::Paid => {
                response["next"] = json!("paid");
                if let Some(delivery) = self.checkout.take_delivery(&reference)
                    && delivery.body.len() <= MAX_DELIVERY_BYTES
                {
                    let mut wire = json!({ "body": URL_SAFE_NO_PAD.encode(&delivery.body) });
                    if let Some(kind) = delivery.content_type {
                        wire["contentType"] = json!(bounded(&kind, 256));
                    }
                    response["delivery"] = wire;
                }
            }
            Step::NeedsApproval => response["next"] = json!("awaitingApproval"),
            Step::NeedsOwner { url } if url.starts_with("https://") => {
                response["next"] = json!("ownerAction");
                response["ownerActionUrl"] = json!(url);
            }
            Step::TryLater(wait) => {
                response["next"] = json!("tryLater");
                response["wait"] = json!(match wait {
                    Wait::RailUnavailable => "railUnavailable",
                    Wait::SellerUnavailable => "sellerUnavailable",
                    Wait::SellerReview => "sellerReview",
                    Wait::InstrumentStopped => "instrumentStopped",
                    _ => "outcomeUnknown",
                });
            }
            Step::Ended => response["next"] = json!("ended"),
            // Still more to do after the most steps one request takes, or an
            // owner action with nowhere to send the owner: ask again.
            _ => {
                response["next"] = json!("tryLater");
                response["wait"] = json!("outcomeUnknown");
            }
        }
        to_wire(response)
    }

    /// The payment, if `caller` may see it.
    async fn visible_payment(
        &self,
        caller: &Caller<'_>,
        id: &str,
        reference: &PaymentReference,
    ) -> Result<(InstrumentRecord, PaymentRecord), ServiceError> {
        let not_found = ServiceError::Declared(codes::PAYMENT_NOT_FOUND);
        let Some(payment) = self.stores.payment(id, reference).await? else {
            // An instrument the caller cannot see answers as itself.
            self.visible(caller, id, None).await?;
            return Err(not_found);
        };
        let own = payment.agent == caller.did && caller.capabilities.request;
        let instrument = match self.visible(caller, id, None).await {
            Ok(instrument) => instrument,
            // Its own payment, on an instrument it reached through a context.
            Err(_) if own => self
                .stores
                .instrument(id)
                .await?
                .ok_or(ServiceError::Declared(codes::INSTRUMENT_NOT_FOUND))?,
            Err(error) => return Err(error),
        };
        if own || caller.capabilities.history_read || self.decides(&instrument, caller.did).await {
            Ok((instrument, payment))
        } else {
            Err(not_found)
        }
    }

    /// `payments/status`.
    pub async fn status(
        &self,
        caller: &Caller<'_>,
        payload: &wire::status::v0_1::Payload,
    ) -> Result<wire::status::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        let reference = PaymentReference::new(text(&payload, "reference")?)
            .map_err(|_| ServiceError::Malformed("not a payment reference"))?;
        let (_, payment) = self
            .visible_payment(caller, text(&payload, "instrumentId")?, &reference)
            .await?;
        to_wire(json!({ "payment": payment_to_wire(&payment) }))
    }

    /// `payments/receipts/get`: the seller's receipt for one payment, as kept.
    pub async fn receipt(
        &self,
        caller: &Caller<'_>,
        payload: &wire::receipts::get::v0_1::Payload,
    ) -> Result<wire::receipts::get::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        let reference = PaymentReference::new(text(&payload, "reference")?)
            .map_err(|_| ServiceError::Malformed("not a payment reference"))?;
        let (_, payment) = self
            .visible_payment(caller, text(&payload, "instrumentId")?, &reference)
            .await?;
        let mut response = json!({
            "reference": payment.reference,
            "state": state_to_wire(payment.state),
        });
        if let Some(receipt) = &payment.receipt {
            response["receipt"] = receipt_to_wire(receipt, payment.receipt_removed_at);
        }
        to_wire(response)
    }

    /// `payments/retention/set`: the owner replaces how long receipts are
    /// kept. It binds the next pass, for receipts already held too.
    pub async fn set_retention(
        &self,
        caller: &Caller<'_>,
        payload: &wire::retention::set::v0_1::Payload,
    ) -> Result<wire::retention::set::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        let id = text(&payload, "instrumentId")?;
        let action = actions::RETENTION_SET;
        let mut record = self
            .owned(
                caller,
                id,
                caller.capabilities.policy_manage,
                action,
                Change::Widens,
            )
            .await?;
        if record.instrument.status == InstrumentStatus::Deleted {
            return Err(ServiceError::Declared(codes::INSTRUMENT_NOT_FOUND));
        }
        let retention: Retention = serde_json::from_value(payload["retention"].clone())
            .map_err(|_| ServiceError::Malformed("not a retention"))?;
        if retention != record.retention {
            let detail = json!({"before": record.retention, "after": retention});
            self.audit(caller, action, id, "success", detail).await?;
            record.retention = retention;
            self.stores.put_instrument(&record).await?;
        }
        to_wire(json!({ "retention": record.retention }))
    }

    /// Carries what `from` holds to `to`, its successor after a key rotation
    /// the host has already made: the instruments `from` owns, and the
    /// mandates given to `from` as an agent. Answers how many records moved.
    ///
    /// Called by the host only, after the rotation succeeded and with the
    /// rotated identifier as `from`; no task reaches it. A payment already
    /// begun keeps the agent identifier it began under.
    pub async fn carry_identity(
        &self,
        from: &str,
        to: &str,
        now: SystemTime,
    ) -> Result<usize, ServiceError> {
        if from == to {
            return Ok(0);
        }
        let no_context = |_: &str| false;
        let rotated = Caller {
            did: from,
            capabilities: Capabilities::default(),
            acts_in: &no_context,
            channel: "rotation",
            co_approvals: 0,
        };
        let mut moved = 0;
        for mut record in self.stores.instruments().await? {
            let id = record.instrument.id.clone();
            let owned = record.instrument.owner == from;
            let mandates: Vec<Mandate> = self
                .stores
                .mandates(&id)
                .await?
                .into_iter()
                .filter(|mandate| mandate.agent == from || mandate.owner == from)
                .collect();
            if !owned && mandates.is_empty() {
                continue;
            }
            let detail = json!({"to": to, "owner": owned, "mandates": mandates.len()});
            self.audit(&rotated, actions::IDENTITY_CARRY, &id, "success", detail)
                .await?;
            if owned {
                record.instrument.owner = to.to_owned();
                self.stores.put_instrument(&record).await?;
                moved += 1;
            }
            for mut mandate in mandates {
                if mandate.owner == from {
                    mandate.owner = to.to_owned();
                }
                if mandate.agent == from {
                    mandate.agent = to.to_owned();
                    mandate.bound_at = Some(now);
                }
                self.stores.put_mandate(&mandate).await?;
                moved += 1;
            }
        }
        Ok(moved)
    }

    /// `payments/credentials/list`: the owner's payments for which a
    /// credential may exist and whose outcome is not settled. Names
    /// payments, never a credential.
    pub async fn list_credentials(
        &self,
        caller: &Caller<'_>,
        payload: &wire::credentials::list::v0_1::Payload,
    ) -> Result<wire::credentials::list::v0_1::Response, ServiceError> {
        if !caller.capabilities.instrument_read {
            return Err(ServiceError::PermissionDenied);
        }
        let payload = from_wire(payload)?;
        let id = text(&payload, "instrumentId")?;
        let record = self.visible(caller, id, None).await?;
        if !self.decides(&record, caller.did).await {
            return Err(ServiceError::PermissionDenied);
        }
        let credentials: Vec<Value> = self
            .stores
            .payments(id)
            .await?
            .iter()
            .filter(|payment| {
                matches!(
                    payment.state,
                    PaymentState::Submitted | PaymentState::Unknown
                )
            })
            .filter_map(|payment| {
                let route = payment.route.as_ref()?;
                let mut wire = json!({
                    "reference": payment.reference,
                    "state": state_to_wire(payment.state),
                    "rail": route.rail.as_str(),
                });
                if let Some(at) = payment.credential_expires_at {
                    wire["expiresAt"] = json!(crate::time::rfc3339(at));
                }
                if let Some(quote) = &payment.quote {
                    wire["amount"] = json!(quote.amount);
                }
                Some(wire)
            })
            .take(200)
            .collect();
        to_wire(json!({ "credentials": credentials }))
    }

    /// `payments/credentials/revoke`: the owner stops the credential of a
    /// payment whose outcome is not settled. The rail decides which came
    /// first, the charge or the revocation.
    pub async fn revoke_credential(
        &self,
        caller: &Caller<'_>,
        payload: &wire::credentials::revoke::v0_1::Payload,
        now: SystemTime,
    ) -> Result<wire::credentials::revoke::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        let id = text(&payload, "instrumentId")?;
        let action = actions::CREDENTIAL_REVOKE;
        self.owned(caller, id, caller.capabilities.pay, action, Change::Stops)
            .await?;
        let reference = PaymentReference::new(text(&payload, "reference")?)
            .map_err(|_| ServiceError::Malformed("not a payment reference"))?;
        let settled = |payment: &PaymentRecord| {
            payment.state.is_final()
                || matches!(
                    payment.state,
                    PaymentState::Captured | PaymentState::Refunded
                )
        };
        let answer = |payment: &PaymentRecord| {
            to_wire(json!({
                "payment": payment_to_wire(payment),
                "settled": settled(payment),
            }))
        };
        match self
            .revoke_in_flight(caller, id, &reference, now, None)
            .await?
        {
            Revoked::Step(payment) | Revoked::Settled(payment) => answer(&payment),
            Revoked::NoCredential => Err(ServiceError::Declared(codes::NO_CREDENTIAL)),
        }
    }

    /// Asks the rail to revoke the credential of one payment in flight and
    /// commits what the rail said. With `cause` (a freeze), a missing audit
    /// row does not stop it: stopping is the safe direction.
    async fn revoke_in_flight(
        &self,
        caller: &Caller<'_>,
        id: &str,
        reference: &PaymentReference,
        now: SystemTime,
        cause: Option<&str>,
    ) -> Result<Revoked, ServiceError> {
        let action = actions::CREDENTIAL_REVOKE;
        let rails: Vec<&dyn Rail> = self.rails.iter().map(AsRef::as_ref).collect();
        let env = Env {
            checkout: self.checkout.as_ref(),
            rails: &rails,
            mode: self.mode,
            config: self.config,
        };
        let mut recorded = false;
        for _ in 0..=MAX_CONTENTION {
            let read = self.stores.ledger(id).await?;
            let Some(mut payment) = self.stores.payment(id, reference).await? else {
                return Err(ServiceError::Declared(codes::PAYMENT_NOT_FOUND));
            };
            match payment.state {
                PaymentState::Submitted | PaymentState::Unknown => {}
                PaymentState::Requested | PaymentState::AwaitingApproval | PaymentState::Held => {
                    return Ok(Revoked::NoCredential);
                }
                _ => return Ok(Revoked::Settled(payment)),
            }
            // Recorded before the rail is asked to revoke anything.
            if !recorded {
                let mut detail = json!({
                    "reference": reference,
                    "state": state_to_wire(payment.state),
                });
                match cause {
                    Some(cause) => {
                        detail["cause"] = json!(cause);
                        self.audit_stop(caller, action, id, detail).await?;
                    }
                    None => self.audit_stop(caller, action, id, detail).await?,
                }
                recorded = true;
            }
            let mut ledger = read.ledger.clone();
            engine::revoke_credential(&mut payment, &mut ledger, &env, now).await;
            if self.stores.commit(&read, &ledger, &payment).await? {
                return Ok(Revoked::Step(payment));
            }
        }
        Err(ServiceError::Declared(codes::BUSY))
    }

    /// The audit row of a stop ([`actions::STOPS`]). A stop fails towards
    /// stopped: when the row cannot be written the stop still happens, and an
    /// operator is alerted. Any other action is refused without its row, as
    /// [`Self::audit`] does: the list, not the caller, decides.
    async fn audit_stop(
        &self,
        caller: &Caller<'_>,
        action: &str,
        resource: &str,
        detail: Value,
    ) -> Result<(), ServiceError> {
        let written = self
            .audit(caller, action, resource, "success", detail)
            .await;
        if written.is_ok() || !actions::STOPS.contains(&action) {
            return written;
        }
        tracing::error!(
            action,
            resource,
            security_alert = true,
            "a stop went ahead without its audit row: the audit log could not be written"
        );
        Ok(())
    }

    /// Revokes what can still be revoked under an instrument that was
    /// stopped, for `cause`. Answers how many payments ended. Best effort: a
    /// rail that cannot be reached leaves its payments for another freeze or
    /// the owner's own revocation.
    async fn revoke_under_stop(
        &self,
        caller: &Caller<'_>,
        id: &str,
        now: SystemTime,
        cause: &str,
    ) -> u64 {
        let payments = match self.stores.payments(id).await {
            Ok(payments) => payments,
            Err(error) => {
                tracing::error!(%error, cause, security_alert = true, "payments under a stopped instrument not read");
                return 0;
            }
        };
        let mut ended = 0;
        for payment in payments {
            if !matches!(
                payment.state,
                PaymentState::Submitted | PaymentState::Unknown
            ) {
                continue;
            }
            match self
                .revoke_in_flight(caller, id, &payment.reference, now, Some(cause))
                .await
            {
                Ok(Revoked::Step(after)) if after.state == PaymentState::Failed => ended += 1,
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(%error, cause, "a credential under a stopped instrument was not revoked");
                }
            }
        }
        ended
    }

    /// The same subsystem on other rails.
    #[cfg(test)]
    pub(crate) fn with_rails(mut self, rails: Vec<Arc<dyn Rail>>) -> Self {
        self.rails = rails;
        self
    }

    /// Its stores.
    #[cfg(test)]
    pub(crate) fn stores(&self) -> &PaymentStores {
        &self.stores
    }

    /// Ends every account link ([`EnrolmentKind::AccountLink`]) at its
    /// provider for an owner whose DID this VTA has deleted: the account is
    /// theirs, and nobody is left to answer for it. Answers how many
    /// instruments lost their link and how many are still to be asked about.
    ///
    /// Called by the host only, with a DID it deleted; no task reaches it. An
    /// audit log that is down does not keep a link alive: it is ended, and
    /// recorded on a later pass. Unused credentials are revoked first, while the
    /// link still allows it. The instrument then names the rail no more and is
    /// suspended: whoever governs it reads why, and nothing pays with it until
    /// another payment method is enrolled. Safe to repeat.
    pub async fn end_links_of(
        &self,
        owner: &str,
        now: SystemTime,
    ) -> Result<EndedLinks, ServiceError> {
        let no_context = |_: &str| false;
        let host = Caller {
            did: "system:did-delete",
            capabilities: Capabilities::default(),
            acts_in: &no_context,
            channel: "did-delete",
            co_approvals: 0,
        };
        let linking: Vec<(RailId, &Arc<dyn Rail>)> = self
            .rails
            .iter()
            .map(|rail| (rail.describe(), rail))
            .filter(|(descriptor, _)| descriptor.enrolment == EnrolmentKind::AccountLink)
            .map(|(descriptor, rail)| (descriptor.id, rail))
            .collect();
        let links = |id: &RailId| linking.iter().any(|(rail, _)| rail == id);
        let mut outcome = EndedLinks::default();
        for record in self.stores.instruments().await? {
            if record.instrument.owner != owner {
                continue;
            }
            let id = record.instrument.id.clone();
            let mut named = record
                .instrument
                .rails
                .iter()
                .map(|binding| &binding.rail)
                .chain(&record.pending_rail);
            // A rail no longer configured cannot be asked, and may have left
            // a link at its provider.
            let mut waiting = named.clone().any(|rail| self.rail(rail).is_none());
            let linked = record.instrument.status != InstrumentStatus::Deleted && named.any(&links);
            if linked {
                self.revoke_under_stop(&host, &id, now, "ownerDeleted")
                    .await;
            }
            // Asked even when the record names no link: an authorization being
            // exchanged while the DID was deleted leaves one behind.
            for (rail_id, rail) in &linking {
                if let Err(error) = rail.forget_enrolment(&id).await {
                    tracing::warn!(
                        %error, instrument = id, rail = rail_id.as_str(),
                        "a deleted owner's account link was not ended"
                    );
                    waiting = true;
                }
            }
            if waiting {
                outcome.waiting += 1;
                continue;
            }
            if !linked {
                continue;
            }
            // The link has ended whether or not that can be written down;
            // without the row the instrument keeps naming it, and the next
            // pass records it.
            let detail = json!({"owner": owner});
            if self
                .audit(&host, actions::INSTRUMENT_UNLINK, &id, "success", detail)
                .await
                .is_err()
            {
                outcome.waiting += 1;
                continue;
            }
            // Read again: the providers were asked in between.
            let Some(mut record) = self.stores.instrument(&id).await? else {
                continue;
            };
            record
                .instrument
                .rails
                .retain(|binding| !links(&binding.rail));
            record.pending_rail = record.pending_rail.filter(|rail| !links(rail));
            if record.pending_rail.is_none() {
                record.pending_redirect = None;
            }
            if matches!(
                record.instrument.status,
                InstrumentStatus::Active | InstrumentStatus::Pending
            ) {
                record.instrument.status = InstrumentStatus::Suspended;
            }
            self.stores.put_instrument(&record).await?;
            outcome.ended += 1;
        }
        Ok(outcome)
    }

    /// `payments/providers/status`: the rails this VTA is set up with and
    /// whether each can be used now. Says nothing of any instrument.
    pub async fn provider_status(
        &self,
        caller: &Caller<'_>,
        _payload: &wire::providers::status::v0_1::Payload,
    ) -> Result<wire::providers::status::v0_1::Response, ServiceError> {
        if !caller.capabilities.instrument_read {
            return Err(ServiceError::PermissionDenied);
        }
        let mut rails = Vec::with_capacity(self.rails.len());
        for rail in &self.rails {
            let descriptor = rail.describe();
            let status = rail.status().await;
            let mut wire = json!({
                "rail": descriptor.id.as_str(),
                "ready": status.ready,
                "enrolment": descriptor.enrolment,
                "credentialKinds": descriptor.credential_kinds,
                "currencies": descriptor.currencies,
                "promptsOwnerEachPayment": descriptor.prompts_owner_each_payment,
            });
            if let Some(detail) = status.detail.filter(|_| !status.ready) {
                wire["detail"] = json!(bounded(detail, 200));
            }
            if let Some(test_mode) = status.test_mode {
                wire["testMode"] = json!(test_mode);
            }
            rails.push(wire);
        }
        to_wire(json!({ "rails": rails }))
    }

    /// `payments/retention/get`.
    pub async fn get_retention(
        &self,
        caller: &Caller<'_>,
        payload: &wire::retention::get::v0_1::Payload,
    ) -> Result<wire::retention::get::v0_1::Response, ServiceError> {
        if !caller.capabilities.instrument_read {
            return Err(ServiceError::PermissionDenied);
        }
        let payload = from_wire(payload)?;
        let context = payload.get("context").and_then(Value::as_str);
        let record = self
            .visible(caller, text(&payload, "instrumentId")?, context)
            .await?;
        to_wire(json!({ "retention": record.retention }))
    }

    /// One retention pass over every instrument: removes the receipt
    /// documents now past their instrument's retention. Answers how many
    /// were removed.
    ///
    /// A document goes only from a payment that is captured or can no longer
    /// change, and never from one its owner has flagged. The audit row for an
    /// instrument is written before its first removal; with no row, nothing
    /// of that instrument's is removed.
    pub async fn sweep_retention(&self, now: SystemTime) -> Result<usize, ServiceError> {
        let no_context = |_: &str| false;
        let sweeper = Caller {
            did: "system:sweeper",
            capabilities: Capabilities::default(),
            acts_in: &no_context,
            channel: "sweeper",
            co_approvals: 0,
        };
        let mut removed = 0;
        for record in self.stores.instruments().await? {
            let Some(days) = record.retention.receipt_days else {
                continue;
            };
            let id = &record.instrument.id;
            let cutoff = now - crate::time::days(u64::from(days));
            let mut due = Vec::new();
            for payment in self.stores.payments(id).await? {
                let kept = payment
                    .receipt
                    .as_ref()
                    .is_some_and(|receipt| !receipt.document.is_empty());
                let settled = payment.state.is_final() || payment.state == PaymentState::Captured;
                let old = payment.history.last().is_some_and(|(at, _)| *at <= cutoff);
                if kept
                    && settled
                    && old
                    && self
                        .stores
                        .mark(id, &payment.reference)
                        .await?
                        .flag
                        .is_none()
                {
                    due.push(payment);
                }
            }
            if due.is_empty() {
                continue;
            }
            let detail = json!({"receiptDays": days, "due": due.len()});
            self.audit(&sweeper, actions::RETENTION_SWEEP, id, "success", detail)
                .await?;
            for mut payment in due {
                if let Some(receipt) = payment.receipt.as_mut() {
                    receipt.document.clear();
                }
                payment.receipt_removed_at = Some(now);
                // Written with the ledger unchanged, as every payment write
                // is. A payment that moved meanwhile is left for the next
                // pass, which reads it again.
                let read = self.stores.ledger(id).await?;
                let current = self.stores.payment(id, &payment.reference).await?;
                if current.as_ref().map(|current| current.state) == Some(payment.state)
                    && self.stores.commit(&read, &read.ledger, &payment).await?
                {
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }

    /// The owner's payment for a note or a flag, and the mark held on it.
    async fn marked(
        &self,
        caller: &Caller<'_>,
        payload: &Value,
        action: &str,
    ) -> Result<(String, PaymentReference, OwnerMark), ServiceError> {
        let id = text(payload, "instrumentId")?;
        self.owned(caller, id, caller.capabilities.pay, action, Change::Stops)
            .await?;
        let reference = PaymentReference::new(text(payload, "reference")?)
            .map_err(|_| ServiceError::Malformed("not a payment reference"))?;
        if self.stores.payment(id, &reference).await?.is_none() {
            return Err(ServiceError::Declared(codes::PAYMENT_NOT_FOUND));
        }
        let mark = self.stores.mark(id, &reference).await?;
        Ok((id.to_owned(), reference, mark))
    }

    /// `payments/transactions/annotate`: the owner's own note on a payment.
    pub async fn annotate(
        &self,
        caller: &Caller<'_>,
        payload: &wire::transactions::annotate::v0_1::Payload,
    ) -> Result<wire::transactions::annotate::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        if guard::check_json(&payload).is_err() {
            return Err(ServiceError::Declared(codes::CARD_DATA_REFUSED));
        }
        let action = actions::PAYMENT_ANNOTATE;
        let (id, reference, mut mark) = self.marked(caller, &payload, action).await?;
        let note = Some(bounded(text(&payload, "note")?, 500)).filter(|note| !note.is_empty());
        if note != mark.note {
            // The audit trail says a note was set, never what it says.
            let detail = json!({"reference": reference, "set": note.is_some()});
            self.audit(caller, action, &id, "success", detail).await?;
            mark.note = note;
            self.stores.put_mark(&id, &reference, &mark).await?;
        }
        to_wire(mark_to_wire(&reference, &mark))
    }

    /// `payments/transactions/flag`: the owner questions a payment. Their
    /// own record; it moves no money and stops nothing.
    pub async fn flag(
        &self,
        caller: &Caller<'_>,
        payload: &wire::transactions::flag::v0_1::Payload,
    ) -> Result<wire::transactions::flag::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        let action = actions::PAYMENT_FLAG;
        let (id, reference, mut mark) = self.marked(caller, &payload, action).await?;
        let flag = Some(text(&payload, "flag")?)
            .filter(|flag| *flag != "none")
            .map(str::to_owned);
        if flag != mark.flag {
            let detail = json!({"reference": reference, "before": mark.flag, "after": flag});
            self.audit(caller, action, &id, "success", detail).await?;
            mark.flag = flag;
            self.stores.put_mark(&id, &reference, &mark).await?;
        }
        to_wire(mark_to_wire(&reference, &mark))
    }

    /// `payments/transactions/export`: a copy of an instrument's payments,
    /// with their histories and receipts. Recorded before it is answered.
    pub async fn export_payments(
        &self,
        caller: &Caller<'_>,
        payload: &wire::transactions::export::v0_1::Payload,
    ) -> Result<wire::transactions::export::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        let id = text(&payload, "instrumentId")?;
        let action = actions::HISTORY_EXPORT;
        let record = self.visible(caller, id, None).await?;
        let may = caller.capabilities.history_export
            && (caller.capabilities.history_read || self.decides(&record, caller.did).await);
        if !may {
            return Err(self.refused(caller, action, id).await);
        }
        let instant = |name: &str| -> Result<Option<SystemTime>, ServiceError> {
            match payload.get(name).and_then(Value::as_str) {
                None => Ok(None),
                Some(text) => crate::time::parse(text)
                    .map(Some)
                    .ok_or(ServiceError::Malformed("not an instant")),
            }
        };
        let (from, to) = (instant("from")?, instant("to")?);
        if let (Some(from), Some(to)) = (from, to)
            && to <= from
        {
            return Err(ServiceError::Malformed("the period ends before it starts"));
        }
        let limit = payload
            .get("limit")
            .and_then(Value::as_u64)
            .map_or(DEFAULT_PAGE, |limit| limit.min(200) as usize);
        // A cursor is the period it was issued for and the last reference.
        let period = format!(
            "{}~{}",
            from.map(crate::time::unix_secs).unwrap_or(i64::MIN),
            to.map(crate::time::unix_secs).unwrap_or(i64::MAX)
        );
        let after = match payload.get("cursor").and_then(Value::as_str) {
            None => None,
            Some(cursor) => Some(
                cursor
                    .strip_prefix(period.as_str())
                    .and_then(|rest| rest.strip_prefix('|'))
                    .ok_or(ServiceError::Malformed("the cursor is for another export"))?,
            ),
        };
        self.audit(
            caller,
            action,
            id,
            "success",
            json!({"from": from, "to": to, "continued": after.is_some()}),
        )
        .await?;
        let mut matching = self
            .stores
            .payments(id)
            .await?
            .into_iter()
            .filter(|payment| {
                payment.history.first().is_some_and(|(asked, _)| {
                    from.is_none_or(|from| *asked >= from) && to.is_none_or(|to| *asked < to)
                })
            })
            .filter(|payment| after.is_none_or(|after| payment.reference.as_str() > after));
        let page: Vec<PaymentRecord> = matching.by_ref().take(limit).collect();
        let mut marks = Vec::with_capacity(page.len());
        for payment in &page {
            marks.push(self.stores.mark(id, &payment.reference).await?);
        }
        let exported: Vec<Value> = page
            .iter()
            .zip(&marks)
            .map(|(payment, mark)| {
                let history: Vec<Value> = payment
                    .history
                    .iter()
                    .rev()
                    .take(64)
                    .rev()
                    .map(|(at, state)| json!({"at": crate::time::rfc3339(*at), "state": state_to_wire(*state)}))
                    .collect();
                let mut entry = json!({"payment": payment_to_wire(payment), "history": history});
                if let Some(receipt) = &payment.receipt {
                    entry["receipt"] = receipt_to_wire(receipt, payment.receipt_removed_at);
                }
                if let Some(note) = &mark.note {
                    entry["note"] = json!(note);
                }
                if let Some(flag) = &mark.flag {
                    entry["flag"] = json!(flag);
                }
                entry
            })
            .collect();
        let mut response = json!({ "payments": exported });
        if let (Some(last), Some(_)) = (page.last(), matching.next()) {
            response["nextCursor"] = json!(format!("{period}|{}", last.reference.as_str()));
        }
        to_wire(response)
    }

    /// `payments/cancel`: the owner denies, or the agent withdraws, a payment
    /// nothing has been sent for.
    pub async fn cancel(
        &self,
        caller: &Caller<'_>,
        payload: &wire::cancel::v0_1::Payload,
        now: SystemTime,
    ) -> Result<wire::cancel::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        let id = text(&payload, "instrumentId")?;
        let reference = PaymentReference::new(text(&payload, "reference")?)
            .map_err(|_| ServiceError::Malformed("not a payment reference"))?;
        let action = actions::PAYMENT_CANCEL;
        for _ in 0..=MAX_CONTENTION {
            let (instrument, mut payment) = self.visible_payment(caller, id, &reference).await?;
            let as_owner = caller.capabilities.pay && self.decides(&instrument, caller.did).await;
            let as_agent = payment.agent == caller.did && caller.capabilities.request;
            if !as_owner && !as_agent {
                return Err(self.refused(caller, action, id).await);
            }
            match payment.state {
                PaymentState::Denied
                | PaymentState::Expired
                | PaymentState::Released
                | PaymentState::Failed => {
                    return to_wire(json!({ "payment": payment_to_wire(&payment) }));
                }
                PaymentState::Requested | PaymentState::AwaitingApproval | PaymentState::Held => {}
                _ => return Err(ServiceError::Declared(codes::NOT_CANCELLABLE)),
            }
            let read = self.stores.ledger(id).await?;
            let mut ledger = read.ledger.clone();
            if as_owner && payment.state == PaymentState::AwaitingApproval {
                engine::owner_denied(&mut payment, now);
            } else if !engine::cancel(&mut payment, &mut ledger, now) {
                return Err(ServiceError::Declared(codes::NOT_CANCELLABLE));
            }
            self.audit_stop(
                caller,
                action,
                id,
                json!({"reference": reference, "state": state_to_wire(payment.state)}),
            )
            .await?;
            if self.stores.commit(&read, &ledger, &payment).await? {
                return to_wire(json!({ "payment": payment_to_wire(&payment) }));
            }
        }
        Err(ServiceError::Declared(codes::BUSY))
    }

    /// `payments/budget/usage`.
    pub async fn usage(
        &self,
        caller: &Caller<'_>,
        payload: &wire::budget::usage::v0_1::Payload,
        now: SystemTime,
    ) -> Result<wire::budget::usage::v0_1::Response, ServiceError> {
        if !caller.capabilities.instrument_read {
            return Err(ServiceError::PermissionDenied);
        }
        let payload = from_wire(payload)?;
        let id = text(&payload, "instrumentId")?;
        let record = self.visible(caller, id, None).await?;
        let currency = Currency::new(text(&payload, "currency")?)
            .map_err(|_| ServiceError::Malformed("not a currency"))?;
        let ledger = self.stores.ledger(id).await?.ledger;
        let limits = record.policy.limits_for(&currency).copied();
        let window = |window: Window| {
            let limit = limits.map(|limits| limits.window(window));
            let used = ledger.usage(&record.policy, &currency, window, now);
            json!({
                "amountUsed": used.map_or(0, |used| used.used),
                "amountLimit": limit.map_or(0, |limit| limit.amount),
                "countUsed": used.map_or(0, |used| used.payments),
                "countLimit": limit.map_or(0, |limit| limit.count),
            })
        };
        to_wire(json!({
            "currency": currency.as_str(),
            "perPayment": limits.map_or(0, |limits| limits.per_payment),
            "day": window(Window::Day),
            "week": window(Window::Week),
            "month": window(Window::Month),
        }))
    }

    /// `payments/transactions/list`.
    pub async fn list_payments(
        &self,
        caller: &Caller<'_>,
        payload: &wire::transactions::list::v0_1::Payload,
    ) -> Result<wire::transactions::list::v0_1::Response, ServiceError> {
        let payload = from_wire(payload)?;
        let id = text(&payload, "instrumentId")?;
        let record = self.visible(caller, id, None).await?;
        let all = caller.capabilities.history_read || self.decides(&record, caller.did).await;
        if !all && !caller.capabilities.request {
            return Err(ServiceError::PermissionDenied);
        }
        let state = payload.get("state").and_then(Value::as_str);
        let limit = payload
            .get("limit")
            .and_then(Value::as_u64)
            .map_or(DEFAULT_PAGE, |limit| limit.min(200) as usize);
        // A cursor is the filter it was issued for and the last reference.
        let filter = state.unwrap_or("");
        let after = match payload.get("cursor").and_then(Value::as_str) {
            None => None,
            Some(cursor) => Some(
                cursor
                    .strip_prefix(filter)
                    .and_then(|rest| rest.strip_prefix('|'))
                    .ok_or(ServiceError::Malformed("the cursor is for another list"))?,
            ),
        };
        let mut matching = self
            .stores
            .payments(id)
            .await?
            .into_iter()
            .filter(|payment| all || payment.agent == caller.did)
            .filter(|payment| state.is_none_or(|state| state_to_wire(payment.state) == state))
            .filter(|payment| after.is_none_or(|after| payment.reference.as_str() > after));
        let page: Vec<PaymentRecord> = matching.by_ref().take(limit).collect();
        let mut response = json!({
            "payments": page.iter().map(payment_to_wire).collect::<Vec<_>>(),
        });
        if let (Some(last), Some(_)) = (page.last(), matching.next()) {
            response["nextCursor"] = json!(format!("{filter}|{}", last.reference.as_str()));
        }
        to_wire(response)
    }
}

/// Whether a record was created by this request and not read from the store.
fn read_is_new(record: &PaymentRecord, now: SystemTime) -> bool {
    record.state == PaymentState::Requested
        && record.history.first().is_some_and(|(at, _)| *at == now)
}
