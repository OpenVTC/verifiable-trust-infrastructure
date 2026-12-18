//! A rail with no provider behind it.
//!
//! The reference implementation of [`Rail`], and what lets every flow run
//! with no provider account. It keeps its "provider" in memory and takes
//! scripted faults, so the awkward cases (an outage, a lost answer, a
//! decline) can be produced on demand.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;

use crate::conformance::FaultInjection;
use crate::model::{DeploymentMode, LastFour, PaymentReference, RailId};
use crate::money::Currency;
use crate::rail::{
    Credential, CredentialKind, CredentialRef, CredentialSecret, Cursor, EnrolOutcome,
    EnrolRequest, EnrolmentKind, EventPage, MintOutcome, MintRequest, ProviderEnforcement,
    ProviderRecord, ProviderState, Rail, RailDescriptor, RailError, RailEvent, Reporting,
    RevokeOutcome,
};

/// The simulated rail's identifier.
pub const SIMULATED_RAIL_ID: &str = "org.openvtc.payments.simulated";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// The provider cannot be reached: nothing happens.
    Outage,
    /// The provider acts and its answer is lost.
    LostAnswer,
    /// The provider declines.
    Decline,
}

#[derive(Debug, Clone)]
struct Minted {
    request: MintRequest,
    credential: CredentialRef,
    state: ProviderState,
}

#[derive(Debug, Default)]
struct State {
    minted: BTreeMap<PaymentReference, Minted>,
    events: Vec<RailEvent>,
    next_fault: Option<Fault>,
    serial: u64,
}

/// A rail that mints pretend credentials and remembers them.
#[derive(Debug, Default)]
pub struct SimulatedRail {
    state: Mutex<State>,
}

impl SimulatedRail {
    /// A rail with nothing minted.
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes the next mint be declined.
    pub fn decline_next(&self) {
        self.state().next_fault = Some(Fault::Decline);
    }

    /// Plays the seller: charges the credential minted under `key`, and
    /// records the event. Answers whether there was an unused credential to
    /// charge.
    pub fn charge(&self, key: &PaymentReference) -> bool {
        let mut state = self.state();
        let Some(minted) = state.minted.get_mut(key) else {
            return false;
        };
        if minted.state != ProviderState::Active {
            return false;
        }
        let charge = format!("sim_charge_{}", key.as_str());
        minted.state = ProviderState::Used {
            charge: charge.clone(),
        };
        let amount = minted.request.amount.clone();
        state.events.push(RailEvent::Charged {
            key: key.clone(),
            charge,
            amount,
        });
        true
    }

    // The lock is never held across an await: every method below takes it,
    // works and drops it before returning.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl FaultInjection for SimulatedRail {
    fn outage_next(&self) {
        self.state().next_fault = Some(Fault::Outage);
    }

    fn lose_next_answer(&self) {
        self.state().next_fault = Some(Fault::LostAnswer);
    }
}

fn credential_for(minted: &Minted) -> Credential {
    Credential {
        reference: minted.credential.clone(),
        kind: CredentialKind::SharedPaymentToken,
        // Derived from the reference, so a repeat returns the same secret.
        secret: CredentialSecret::new(format!("sim_secret_{}", minted.credential.0)),
        expires_at: minted.request.expires_at,
    }
}

#[async_trait]
impl Rail for SimulatedRail {
    fn describe(&self) -> RailDescriptor {
        // The two fallbacks below cannot be reached: both literals are valid.
        let id = RailId::new(SIMULATED_RAIL_ID).unwrap_or_else(|_| unreachable!());
        let currencies = ["USD", "EUR", "GBP"]
            .into_iter()
            .filter_map(|code| Currency::new(code).ok())
            .collect();
        RailDescriptor {
            id,
            api_version: "simulated-1".to_owned(),
            enrolment: EnrolmentKind::HostedPage,
            credential_kinds: vec![CredentialKind::SharedPaymentToken],
            enforces: ProviderEnforcement {
                amount: true,
                seller: true,
                expiry: true,
            },
            prompts_owner_each_payment: false,
            reporting: Reporting::Polling,
            currencies,
            modes: vec![
                DeploymentMode::Personal,
                DeploymentMode::Community,
                DeploymentMode::RegisteredBusiness,
            ],
            hosts: Vec::new(),
        }
    }

    async fn enrol(&self, request: EnrolRequest) -> Result<EnrolOutcome, RailError> {
        if self.state().next_fault.take() == Some(Fault::Outage) {
            return Err(RailError::Unavailable);
        }
        Ok(EnrolOutcome::Enrolled {
            provider_reference: format!("sim_pm_{}", request.idempotency_key),
            brand: Some("simulated".to_owned()),
            last_four: LastFour::new("0000").ok(),
        })
    }

    async fn mint(&self, request: MintRequest) -> Result<MintOutcome, RailError> {
        let mut state = self.state();
        let fault = state.next_fault.take();
        if fault == Some(Fault::Outage) {
            return Err(RailError::Unavailable);
        }
        if let Some(existing) = state.minted.get(&request.key) {
            return if existing.request == request {
                Ok(MintOutcome::Minted(credential_for(existing)))
            } else {
                Err(RailError::KeyReused)
            };
        }
        if fault == Some(Fault::Decline) {
            return Ok(MintOutcome::Declined {
                reason: "simulated decline".to_owned(),
            });
        }
        state.serial += 1;
        let minted = Minted {
            credential: CredentialRef(format!("sim_cred_{}", state.serial)),
            request: request.clone(),
            state: ProviderState::Active,
        };
        let credential = credential_for(&minted);
        state.minted.insert(request.key, minted);
        if fault == Some(Fault::LostAnswer) {
            return Ok(MintOutcome::Unknown);
        }
        Ok(MintOutcome::Minted(credential))
    }

    async fn revoke(&self, credential: &CredentialRef) -> Result<RevokeOutcome, RailError> {
        let mut state = self.state();
        if state.next_fault.take() == Some(Fault::Outage) {
            return Err(RailError::Unavailable);
        }
        let Some(minted) = state
            .minted
            .values_mut()
            .find(|minted| &minted.credential == credential)
        else {
            return Err(RailError::Rejected("no such credential".to_owned()));
        };
        if minted.state == ProviderState::Active {
            minted.state = ProviderState::Revoked;
            Ok(RevokeOutcome::Revoked)
        } else {
            Ok(RevokeOutcome::AlreadyGone)
        }
    }

    async fn lookup(&self, key: &PaymentReference) -> Result<Option<ProviderRecord>, RailError> {
        let mut state = self.state();
        if state.next_fault.take() == Some(Fault::Outage) {
            return Err(RailError::Unavailable);
        }
        Ok(state.minted.get(key).map(|minted| ProviderRecord {
            credential: minted.credential.clone(),
            state: minted.state.clone(),
        }))
    }

    async fn events(&self, since: Cursor) -> Result<EventPage, RailError> {
        let mut state = self.state();
        if state.next_fault.take() == Some(Fault::Outage) {
            return Err(RailError::Unavailable);
        }
        let from = if since.0.is_empty() {
            0
        } else {
            since
                .0
                .parse::<usize>()
                .map_err(|_| RailError::Rejected("not a cursor".to_owned()))?
        };
        let events = state.events.iter().skip(from).cloned().collect();
        Ok(EventPage {
            events,
            next: Cursor(state.events.len().to_string()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::money::Money;

    fn request(key: &str) -> MintRequest {
        MintRequest {
            key: PaymentReference::new(key).unwrap(),
            provider_reference: "sim_pm_1".to_owned(),
            amount: Money::new(1_250, Currency::new("USD").unwrap()),
            seller: "seller-1".to_owned(),
            expires_at: crate::time::parse("2026-12-16T12:05:00Z").unwrap(),
        }
    }

    #[tokio::test]
    async fn a_charge_is_reported_once_and_the_cursor_moves_past_it() {
        let rail = SimulatedRail::new();
        rail.mint(request("a")).await.unwrap();
        let key = PaymentReference::new("a").unwrap();
        assert!(rail.charge(&key));
        // A credential is single use.
        assert!(!rail.charge(&key));

        let page = rail.events(Cursor::default()).await.unwrap();
        assert_eq!(page.events.len(), 1);
        assert!(matches!(&page.events[0], RailEvent::Charged { key: k, .. } if k == &key));
        let next = rail.events(page.next).await.unwrap();
        assert!(next.events.is_empty());

        let record = rail.lookup(&key).await.unwrap().unwrap();
        assert!(matches!(record.state, ProviderState::Used { .. }));
    }

    #[tokio::test]
    async fn a_decline_mints_nothing() {
        let rail = SimulatedRail::new();
        rail.decline_next();
        let outcome = rail.mint(request("a")).await.unwrap();
        assert!(matches!(outcome, MintOutcome::Declined { .. }));
        let key = PaymentReference::new("a").unwrap();
        assert_eq!(rail.lookup(&key).await.unwrap(), None);
    }
}
