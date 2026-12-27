//! The payments stores: instruments, mandates, ledgers and payments.
//!
//! Two keyspaces, named by `vta_keyspaces`:
//!
//! - `payments_instruments`: an instrument with its limits, and its mandates;
//! - `payments_ledger`: an instrument's ledger and its payments, together so
//!   that [`PaymentStores::commit`] writes a payment's step — the ledger and
//!   the payment's record — in one batch, and only if nobody else has written
//!   that ledger since it was read.
//!
//! That compare-and-set is what makes one instrument one writer: two steps
//! racing for the same budget cannot both place a hold, because the second
//! finds the ledger changed, reads it again and decides again.
//!
//! Nothing here can hold a card number: the stored types have no field for
//! one, and every record is run through [`guard`] before it is written.

use serde::{Deserialize, Serialize};
use std::time::SystemTime;
use vti_common::error::AppError;
use vti_common::store::{Batch, KeyspaceHandle, Store};

use crate::engine::PaymentRecord;
use crate::guard;
use crate::ledger::Ledger;
use crate::limits::Policy;
use crate::mandate::Mandate;
use crate::model::{Instrument, PaymentReference, RailId};

/// A store call failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The store itself failed.
    #[error("store: {0}")]
    Store(#[from] AppError),
    /// A row could not be read back.
    #[error("corrupt {0} row")]
    Corrupt(&'static str),
    /// An identifier cannot be part of a key.
    #[error("invalid identifier")]
    InvalidId,
    /// A record carries a card number and was not written.
    #[error("card data in a {0} record")]
    CardData(&'static str),
}

/// An instrument as stored: the instrument and its own limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstrumentRecord {
    /// The instrument.
    pub instrument: Instrument,
    /// Its limits, before any context or mandate narrows them.
    pub policy: Policy,
    /// When its owner's approval needs a proof of user verification. A record
    /// written before this existed reads as "always".
    #[serde(default)]
    pub approval: crate::limits::ApprovalPolicy,
    /// How long what need not be kept is kept. Absent members mean kept for
    /// as long as the instrument is.
    #[serde(default)]
    pub retention: Retention,
    /// The freeze that stands on it, kept apart from the owner's own
    /// suspension so that lifting one never lifts the other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze: Option<FreezeMark>,
    /// Set on a community instrument: the administrators of its scope decide
    /// in place of a single owner. Absent, the owner decides alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governance: Option<Governance>,
    /// The rail an enrolment was started on and has not finished at. Present
    /// only while the instrument is pending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_rail: Option<RailId>,
    /// The redirect address that enrolment was started with, for a rail that
    /// links an account. Kept so that a link given again goes to the same
    /// application. Present only beside `pending_rail`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_redirect: Option<String>,
    /// When the instrument was given its scope. A scope names a context as
    /// it existed then: one created later at the same path is not it.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub scope_since: SystemTime,
}

/// How a community instrument is governed: by the administrators of the
/// context its scope names, read from the host at each request and never
/// kept here. One administrator decides alone; two or more need these many.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Governance {
    /// Distinct administrators a change that starts or widens spending
    /// needs, the one asking included. Two at least.
    pub approvals: u32,
    /// Distinct administrators a waiting payment needs. One at least.
    pub payment_approvals: u32,
}

impl Governance {
    /// The fewest administrators a change may ask for when there are several.
    pub const MIN_APPROVALS: u32 = 2;
    /// The most either number may be.
    pub const MAX_APPROVALS: u32 = 16;
}

/// Who froze an instrument, when, and the reason they gave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FreezeMark {
    /// The party that froze it.
    pub by: String,
    /// When.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub at: SystemTime,
    /// The reason given, already bounded and checked for card data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// A ledger as read, with what a later [`PaymentStores::commit`] compares.
#[derive(Debug, Clone)]
pub struct LedgerRead {
    /// The ledger. Empty for an instrument that has never paid.
    pub ledger: Ledger,
    raw: Option<Vec<u8>>,
}

/// Whether an identifier can be a key segment: non-empty, bounded, and free
/// of control characters, so the `\0` after it always ends it.
fn is_key_segment(id: &str) -> bool {
    !id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control)
}

fn segment(id: &str) -> Result<&str, StoreError> {
    if is_key_segment(id) {
        Ok(id)
    } else {
        Err(StoreError::InvalidId)
    }
}

fn instrument_key(id: &str) -> Result<String, StoreError> {
    Ok(format!("inst:{}", segment(id)?))
}

fn mandate_prefix(instrument: &str) -> Result<String, StoreError> {
    Ok(format!("mandate:{}\0", segment(instrument)?))
}

fn mark_prefix(instrument: &str) -> Result<String, StoreError> {
    Ok(format!("mark:{}\0", segment(instrument)?))
}

fn ledger_key(instrument: &str) -> Result<String, StoreError> {
    Ok(format!("ledger:{}", segment(instrument)?))
}

fn payment_prefix(instrument: &str) -> Result<String, StoreError> {
    Ok(format!("pay:{}\0", segment(instrument)?))
}

fn checked<T: Serialize>(what: &'static str, value: &T) -> Result<(), StoreError> {
    let json = serde_json::to_value(value).map_err(|_| StoreError::Corrupt(what))?;
    guard::check_json(&json).map_err(|_| StoreError::CardData(what))
}

async fn scan<T: serde::de::DeserializeOwned>(
    keyspace: &KeyspaceHandle,
    prefix: String,
    what: &'static str,
) -> Result<Vec<T>, StoreError> {
    keyspace
        .prefix_iter_raw(prefix)
        .await?
        .into_iter()
        .map(|(_, value)| serde_json::from_slice(&value).map_err(|_| StoreError::Corrupt(what)))
        .collect()
}

/// How long an instrument's owner has the VTA keep what it need not keep.
/// It never removes a payment, an amount, a state or a time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Retention {
    /// Days a seller's receipt document is kept after its payment last
    /// changed state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_days: Option<u16>,
}

/// What an owner keeps with one payment for their own records. Never sent
/// to a seller, a provider or an agent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OwnerMark {
    /// The owner's note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Why the owner questions the payment, as the flag task names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flag: Option<String>,
}

/// The payments keyspaces.
#[derive(Clone)]
pub struct PaymentStores {
    instruments: KeyspaceHandle,
    ledger: KeyspaceHandle,
}

impl PaymentStores {
    /// Opens the payments keyspaces of `store`.
    pub fn open(store: &Store) -> Result<Self, StoreError> {
        Self::open_with(|name| store.keyspace(name))
    }

    /// Opens the payments keyspaces through `open`: how `vta-service` hands
    /// out its sealed handles.
    pub fn open_with<F>(open: F) -> Result<Self, StoreError>
    where
        F: Fn(&str) -> Result<KeyspaceHandle, AppError>,
    {
        Ok(Self {
            instruments: open(vta_keyspaces::PAYMENTS_INSTRUMENTS)?,
            ledger: open(vta_keyspaces::PAYMENTS_LEDGER)?,
        })
    }

    /// Stores an instrument and its limits, replacing any stored under its id.
    pub async fn put_instrument(&self, record: &InstrumentRecord) -> Result<(), StoreError> {
        checked("instrument", record)?;
        let key = instrument_key(&record.instrument.id)?;
        Ok(self.instruments.insert(key, record).await?)
    }

    /// The instrument stored under `id`.
    pub async fn instrument(&self, id: &str) -> Result<Option<InstrumentRecord>, StoreError> {
        Ok(self.instruments.get(instrument_key(id)?).await?)
    }

    /// Every instrument.
    pub async fn instruments(&self) -> Result<Vec<InstrumentRecord>, StoreError> {
        scan(&self.instruments, "inst:".to_owned(), "instrument").await
    }

    /// Stores a mandate on its instrument.
    pub async fn put_mandate(&self, mandate: &Mandate) -> Result<(), StoreError> {
        checked("mandate", mandate)?;
        let key = mandate_prefix(&mandate.instrument)? + segment(&mandate.id)?;
        Ok(self.instruments.insert(key, mandate).await?)
    }

    /// The mandates on an instrument, lapsed ones included.
    pub async fn mandates(&self, instrument: &str) -> Result<Vec<Mandate>, StoreError> {
        scan(&self.instruments, mandate_prefix(instrument)?, "mandate").await
    }

    /// Withdraws a mandate. Withdrawing one that is not there is not an
    /// error.
    pub async fn remove_mandate(&self, instrument: &str, id: &str) -> Result<(), StoreError> {
        let key = mandate_prefix(instrument)? + segment(id)?;
        Ok(self.instruments.remove(key).await?)
    }

    /// The owner's note and flag on one payment. An empty mark is removed.
    pub async fn put_mark(
        &self,
        instrument: &str,
        reference: &PaymentReference,
        mark: &OwnerMark,
    ) -> Result<(), StoreError> {
        checked("mark", mark)?;
        let key = mark_prefix(instrument)? + reference.as_str();
        if mark.note.is_none() && mark.flag.is_none() {
            return Ok(self.instruments.remove(key).await?);
        }
        Ok(self.instruments.insert(key, mark).await?)
    }

    /// The owner's note and flag on one payment; empty when there is none.
    pub async fn mark(
        &self,
        instrument: &str,
        reference: &PaymentReference,
    ) -> Result<OwnerMark, StoreError> {
        let key = mark_prefix(instrument)? + reference.as_str();
        Ok(self.instruments.get(key).await?.unwrap_or_default())
    }

    /// An instrument's ledger, read for a [`commit`](Self::commit).
    pub async fn ledger(&self, instrument: &str) -> Result<LedgerRead, StoreError> {
        let Some(raw) = self.ledger.get_raw(ledger_key(instrument)?).await? else {
            return Ok(LedgerRead {
                ledger: Ledger::new(),
                raw: None,
            });
        };
        let ledger = serde_json::from_slice(&raw).map_err(|_| StoreError::Corrupt("ledger"))?;
        Ok(LedgerRead {
            ledger,
            raw: Some(raw),
        })
    }

    /// One payment on an instrument.
    pub async fn payment(
        &self,
        instrument: &str,
        reference: &PaymentReference,
    ) -> Result<Option<PaymentRecord>, StoreError> {
        let key = payment_prefix(instrument)? + reference.as_str();
        Ok(self.ledger.get(key).await?)
    }

    /// Every payment on an instrument, in reference order.
    pub async fn payments(&self, instrument: &str) -> Result<Vec<PaymentRecord>, StoreError> {
        scan(&self.ledger, payment_prefix(instrument)?, "payment").await
    }

    /// Writes one step of a payment: the ledger as it now stands and the
    /// payment's record, together.
    ///
    /// `read` is the ledger as it was read before the step. Answers `false`,
    /// having written nothing, when another writer has changed that ledger
    /// since: read it again, decide again and commit again. A step that
    /// already called a provider is safe to run again, because the provider
    /// and the seller both treat the payment's reference as the same payment.
    pub async fn commit(
        &self,
        read: &LedgerRead,
        ledger: &Ledger,
        record: &PaymentRecord,
    ) -> Result<bool, StoreError> {
        checked("payment", record)?;
        let ledger_key = ledger_key(&record.instrument)?;
        let payment_key = payment_prefix(&record.instrument)? + record.reference.as_str();
        let mut batch = Batch::new();
        match &read.raw {
            Some(raw) => batch.require_unchanged(ledger_key.clone(), raw.clone()),
            None => batch.require_absent(ledger_key.clone()),
        };
        batch
            .insert(ledger_key, ledger)?
            .insert(payment_key, record)?;
        Ok(self.ledger.apply_batch(batch).await?.is_applied())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::HoldRequest;
    use crate::limits::{Limits, WindowLimit};
    use crate::mandate::{MandateTerms, SellerRule};
    use crate::model::{InstrumentKind, InstrumentStatus, PaymentState, Scope};
    use crate::money::{Currency, Money};
    use std::collections::BTreeMap;
    use std::time::SystemTime;

    fn now() -> SystemTime {
        crate::time::parse("2026-12-16T12:00:00Z").unwrap()
    }

    fn usd(amount: u64) -> Money {
        Money::new(amount, Currency::new("USD").unwrap())
    }

    fn policy() -> Policy {
        let window = WindowLimit {
            amount: 10_000,
            count: 10,
        };
        Policy {
            lines: BTreeMap::from([(
                Currency::new("USD").unwrap(),
                Limits {
                    per_payment: 5_000,
                    day: window,
                    week: window,
                    month: window,
                },
            )]),
        }
    }

    fn instrument(id: &str) -> InstrumentRecord {
        InstrumentRecord {
            instrument: Instrument {
                id: id.to_owned(),
                kind: InstrumentKind::OwnerCard,
                owner: "did:example:owner".to_owned(),
                label: "Everyday".to_owned(),
                brand: Some("visa".to_owned()),
                last_four: None,
                scope: Scope::Vta,
                status: InstrumentStatus::Active,
                rails: Vec::new(),
            },
            policy: policy(),
            approval: Default::default(),
            retention: Default::default(),
            freeze: None,
            governance: None,
            pending_rail: None,
            pending_redirect: None,
            scope_since: now(),
        }
    }

    fn mandate(instrument: &str, id: &str) -> Mandate {
        Mandate {
            id: id.to_owned(),
            instrument: instrument.to_owned(),
            owner: "did:example:owner".to_owned(),
            agent: "did:example:agent".to_owned(),
            issued_at: now(),
            bound_at: None,
            terms: MandateTerms::Open {
                policy: policy(),
                sellers: SellerRule::AnyVerified,
                not_after: now() + crate::time::days(1),
            },
        }
    }

    fn record(instrument: &str, reference: &str) -> PaymentRecord {
        PaymentRecord::new(
            PaymentReference::new(reference).unwrap(),
            instrument,
            "home",
            "did:example:agent",
            "https://seller.example/x",
            now(),
        )
    }

    fn hold(ledger: &mut Ledger, reference: &str, amount: u64) {
        let request = HoldRequest {
            reference: PaymentReference::new(reference).unwrap(),
            amount: usd(amount),
            seller: "seller".to_owned(),
            expires_at: now() + crate::time::minutes(15),
            mandate: None,
        };
        ledger.authorize(&policy(), &request, now()).unwrap();
    }

    fn stores() -> (tempfile::TempDir, PaymentStores) {
        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::test_fixture::open_with_keyspaces(
            dir.path(),
            vta_keyspaces::PAYMENTS,
        )
        .unwrap()
        // In debug builds every key and scan prefix is checked against the
        // declared layouts.
        .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        let stores = PaymentStores::open(&store).unwrap();
        (dir, stores)
    }

    #[tokio::test]
    async fn an_instrument_and_its_mandates_are_stored_and_listed_per_instrument() {
        let (_dir, stores) = stores();
        stores.put_instrument(&instrument("i1")).await.unwrap();
        stores.put_instrument(&instrument("i10")).await.unwrap();
        stores.put_mandate(&mandate("i1", "m1")).await.unwrap();
        stores.put_mandate(&mandate("i1", "m2")).await.unwrap();
        stores.put_mandate(&mandate("i10", "m3")).await.unwrap();

        assert_eq!(
            stores.instrument("i1").await.unwrap(),
            Some(instrument("i1"))
        );
        assert_eq!(stores.instrument("i2").await.unwrap(), None);
        assert_eq!(stores.instruments().await.unwrap().len(), 2);
        // `i1`'s scan does not reach into `i10`.
        let ids: Vec<String> = stores
            .mandates("i1")
            .await
            .unwrap()
            .into_iter()
            .map(|mandate| mandate.id)
            .collect();
        assert_eq!(ids, ["m1", "m2"]);

        stores.remove_mandate("i1", "m1").await.unwrap();
        stores.remove_mandate("i1", "never-there").await.unwrap();
        assert_eq!(stores.mandates("i1").await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_step_writes_the_ledger_and_the_payment_together() {
        let (_dir, stores) = stores();
        let read = stores.ledger("i1").await.unwrap();
        assert_eq!(read.ledger, Ledger::new());

        let mut ledger = read.ledger.clone();
        hold(&mut ledger, "order-1", 1_000);
        let mut payment = record("i1", "order-1");
        payment.state = PaymentState::Held;
        assert!(stores.commit(&read, &ledger, &payment).await.unwrap());

        assert_eq!(stores.ledger("i1").await.unwrap().ledger, ledger);
        let reference = PaymentReference::new("order-1").unwrap();
        assert_eq!(
            stores.payment("i1", &reference).await.unwrap(),
            Some(payment)
        );
        assert_eq!(stores.payment("i2", &reference).await.unwrap(), None);
        assert_eq!(stores.payments("i1").await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn two_steps_racing_for_one_ledger_cannot_both_commit() {
        let (_dir, stores) = stores();
        // Both read the empty ledger.
        let first = stores.ledger("i1").await.unwrap();
        let second = stores.ledger("i1").await.unwrap();

        let mut ledger = first.ledger.clone();
        hold(&mut ledger, "order-1", 1_000);
        assert!(
            stores
                .commit(&first, &ledger, &record("i1", "order-1"))
                .await
                .unwrap()
        );

        let mut stale = second.ledger.clone();
        hold(&mut stale, "order-2", 1_000);
        assert!(
            !stores
                .commit(&second, &stale, &record("i1", "order-2"))
                .await
                .unwrap()
        );
        // Nothing of the refused step was written.
        let reference = PaymentReference::new("order-2").unwrap();
        assert_eq!(stores.payment("i1", &reference).await.unwrap(), None);
        assert_eq!(stores.ledger("i1").await.unwrap().ledger, ledger);

        // Read again, decide again, commit.
        let again = stores.ledger("i1").await.unwrap();
        let mut ledger = again.ledger.clone();
        hold(&mut ledger, "order-2", 1_000);
        assert!(
            stores
                .commit(&again, &ledger, &record("i1", "order-2"))
                .await
                .unwrap()
        );
        // And a stale read of a ledger that now exists is refused too.
        assert!(
            !stores
                .commit(&again, &ledger, &record("i1", "order-3"))
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn an_identifier_that_could_break_out_of_its_key_is_refused() {
        let (_dir, stores) = stores();
        for bad in ["", "i1\0other", "line\nbreak"] {
            assert!(matches!(
                stores.instrument(bad).await,
                Err(StoreError::InvalidId)
            ));
            assert!(matches!(
                stores.mandates(bad).await,
                Err(StoreError::InvalidId)
            ));
            assert!(matches!(
                stores.ledger(bad).await,
                Err(StoreError::InvalidId)
            ));
            assert!(matches!(
                stores.put_instrument(&instrument(bad)).await,
                Err(StoreError::InvalidId)
            ));
        }
    }

    #[tokio::test]
    async fn a_record_carrying_a_card_number_is_not_written() {
        let (_dir, stores) = stores();
        let mut with_card = instrument("i1");
        with_card.instrument.label = "card 4242 4242 4242 4242".to_owned();
        assert!(matches!(
            stores.put_instrument(&with_card).await,
            Err(StoreError::CardData("instrument"))
        ));
        assert_eq!(stores.instrument("i1").await.unwrap(), None);

        let read = stores.ledger("i1").await.unwrap();
        let mut payment = record("i1", "order-1");
        payment.target = "https://seller.example/?card=4242424242424242".to_owned();
        assert!(matches!(
            stores.commit(&read, &read.ledger, &payment).await,
            Err(StoreError::CardData("payment"))
        ));
        assert_eq!(stores.payments("i1").await.unwrap(), Vec::new());
    }
}
