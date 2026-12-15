//! Choosing a rail for a payment.
//!
//! The router reads rail descriptors and an instrument's enrolments and
//! nothing else: no provider is named here (payments.md §3). It answers with
//! every rail that can make the payment, best first, or with each rail's
//! reason for not being one.

use crate::model::{DeploymentMode, Instrument, RailId};
use crate::money::Money;
use crate::rail::{CredentialKind, RailDescriptor};

/// What a payment needs from a rail.
#[derive(Debug, Clone)]
pub struct RouteRequest<'a> {
    /// The instrument paying.
    pub instrument: &'a Instrument,
    /// What is to be paid.
    pub amount: &'a Money,
    /// The kinds of credential the seller accepts, from its verified request.
    pub accepted: &'a [CredentialKind],
    /// Who runs this VTA.
    pub mode: DeploymentMode,
    /// Whether the payment must complete with nobody present. A rail whose
    /// provider prompts the owner on every payment cannot do that.
    pub unattended: bool,
}

/// Why a rail cannot make a payment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Rejection {
    /// The instrument is not enrolled on it.
    NotEnrolled,
    /// It mints nothing the seller accepts.
    CredentialNotAccepted,
    /// It does not pay in the currency.
    CurrencyNotSupported,
    /// This VTA's deployment mode may not use it.
    ModeNotAllowed,
    /// Its provider asks the owner every time, and nobody is present.
    PromptsOwner,
}

/// A rail that can make the payment.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Route {
    /// The rail.
    pub rail: RailId,
    /// The instrument's reference at that rail's provider.
    pub provider_reference: String,
    /// The kind of credential to ask it for.
    pub credential: CredentialKind,
}

/// No rail can make the payment.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no rail can make this payment")]
pub struct NoRoute {
    /// Each rail considered, and why not.
    pub rejected: Vec<(RailId, Rejection)>,
}

/// Every rail that can make the payment, best first.
///
/// A rail whose provider enforces more of a credential's limits itself comes
/// first; ties keep the order the rails were given in. The caller tries the
/// first and moves on only when a rail is unavailable before anything was
/// minted, never after an unknown outcome.
pub fn route(request: &RouteRequest<'_>, rails: &[RailDescriptor]) -> Result<Vec<Route>, NoRoute> {
    let mut usable: Vec<(u8, Route)> = Vec::new();
    let mut rejected = Vec::new();
    for rail in rails {
        match consider(request, rail) {
            Ok(route) => usable.push((strength(rail), route)),
            Err(rejection) => rejected.push((rail.id.clone(), rejection)),
        }
    }
    if usable.is_empty() {
        return Err(NoRoute { rejected });
    }
    // Stable, so ties keep the given order.
    usable.sort_by_key(|(strength, _)| std::cmp::Reverse(*strength));
    Ok(usable.into_iter().map(|(_, route)| route).collect())
}

fn consider(request: &RouteRequest<'_>, rail: &RailDescriptor) -> Result<Route, Rejection> {
    let binding = request
        .instrument
        .rails
        .iter()
        .find(|binding| binding.rail == rail.id)
        .ok_or(Rejection::NotEnrolled)?;
    if !rail.modes.contains(&request.mode) {
        return Err(Rejection::ModeNotAllowed);
    }
    if !rail.currencies.contains(&request.amount.currency) {
        return Err(Rejection::CurrencyNotSupported);
    }
    let credential = rail
        .credential_kinds
        .iter()
        .copied()
        .find(|kind| request.accepted.contains(kind))
        .ok_or(Rejection::CredentialNotAccepted)?;
    if request.unattended && rail.prompts_owner_each_payment {
        return Err(Rejection::PromptsOwner);
    }
    Ok(Route {
        rail: rail.id.clone(),
        provider_reference: binding.provider_reference.clone(),
        credential,
    })
}

/// How many of a credential's limits the provider enforces itself.
fn strength(rail: &RailDescriptor) -> u8 {
    u8::from(rail.enforces.amount) + u8::from(rail.enforces.seller) + u8::from(rail.enforces.expiry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{InstrumentKind, InstrumentStatus, RailBinding, Scope};
    use crate::money::Currency;
    use crate::rail::{EnrolmentKind, ProviderEnforcement, Reporting};

    fn rail(id: &str) -> RailDescriptor {
        RailDescriptor {
            id: RailId::new(id).unwrap(),
            api_version: "1".to_owned(),
            enrolment: EnrolmentKind::HostedPage,
            credential_kinds: vec![CredentialKind::SharedPaymentToken],
            enforces: ProviderEnforcement::default(),
            prompts_owner_each_payment: false,
            reporting: Reporting::Polling,
            currencies: vec![Currency::new("USD").unwrap()],
            modes: vec![DeploymentMode::Personal, DeploymentMode::RegisteredBusiness],
            hosts: vec![],
        }
    }

    fn instrument(rails: &[&str]) -> Instrument {
        Instrument {
            id: "i1".to_owned(),
            kind: InstrumentKind::OwnerCard,
            owner: "did:example:owner".to_owned(),
            label: "Everyday".to_owned(),
            brand: None,
            last_four: None,
            scope: Scope::Vta,
            status: InstrumentStatus::Active,
            rails: rails
                .iter()
                .map(|id| RailBinding {
                    rail: RailId::new(id).unwrap(),
                    provider_reference: format!("ref-at-{id}"),
                })
                .collect(),
        }
    }

    fn ids(routes: &[Route]) -> Vec<&str> {
        routes.iter().map(|route| route.rail.as_str()).collect()
    }

    #[test]
    fn a_rail_is_chosen_only_where_the_instrument_is_enrolled() {
        let instrument = instrument(&["test.b"]);
        let amount = Money::new(100, Currency::new("USD").unwrap());
        let request = RouteRequest {
            instrument: &instrument,
            amount: &amount,
            accepted: &[CredentialKind::SharedPaymentToken],
            mode: DeploymentMode::Personal,
            unattended: false,
        };
        let routes = route(&request, &[rail("test.a"), rail("test.b")]).unwrap();
        assert_eq!(ids(&routes), ["test.b"]);
        assert_eq!(routes[0].provider_reference, "ref-at-test.b");
    }

    #[test]
    fn each_unusable_rail_says_why() {
        let instrument = instrument(&["test.mode", "test.currency", "test.kind", "test.prompts"]);
        let amount = Money::new(100, Currency::new("USD").unwrap());
        let request = RouteRequest {
            instrument: &instrument,
            amount: &amount,
            accepted: &[CredentialKind::SharedPaymentToken],
            mode: DeploymentMode::Personal,
            unattended: true,
        };
        let mut mode = rail("test.mode");
        mode.modes = vec![DeploymentMode::RegisteredBusiness];
        let mut currency = rail("test.currency");
        currency.currencies = vec![Currency::new("EUR").unwrap()];
        let mut kind = rail("test.kind");
        kind.credential_kinds = vec![CredentialKind::NetworkToken];
        let mut prompts = rail("test.prompts");
        prompts.prompts_owner_each_payment = true;

        let error = route(
            &request,
            &[rail("test.absent"), mode, currency, kind, prompts],
        )
        .unwrap_err();
        let reasons: Vec<Rejection> = error.rejected.iter().map(|(_, why)| *why).collect();
        assert_eq!(
            reasons,
            [
                Rejection::NotEnrolled,
                Rejection::ModeNotAllowed,
                Rejection::CurrencyNotSupported,
                Rejection::CredentialNotAccepted,
                Rejection::PromptsOwner,
            ]
        );
    }

    #[test]
    fn a_rail_that_prompts_the_owner_serves_only_an_attended_payment() {
        let instrument = instrument(&["test.prompts"]);
        let amount = Money::new(100, Currency::new("USD").unwrap());
        let mut prompts = rail("test.prompts");
        prompts.prompts_owner_each_payment = true;
        let mut request = RouteRequest {
            instrument: &instrument,
            amount: &amount,
            accepted: &[CredentialKind::SharedPaymentToken],
            mode: DeploymentMode::Personal,
            unattended: false,
        };
        assert_eq!(
            ids(&route(&request, &[prompts.clone()]).unwrap()),
            ["test.prompts"]
        );
        request.unattended = true;
        assert!(route(&request, &[prompts]).is_err());
    }

    #[test]
    fn the_rail_whose_provider_enforces_more_comes_first_and_ties_keep_their_order() {
        let instrument = instrument(&["test.weak", "test.strong", "test.also-weak"]);
        let amount = Money::new(100, Currency::new("USD").unwrap());
        let request = RouteRequest {
            instrument: &instrument,
            amount: &amount,
            accepted: &[CredentialKind::SharedPaymentToken],
            mode: DeploymentMode::Personal,
            unattended: false,
        };
        let mut strong = rail("test.strong");
        strong.enforces = ProviderEnforcement {
            amount: true,
            seller: true,
            expiry: true,
        };
        let routes = route(
            &request,
            &[rail("test.weak"), strong, rail("test.also-weak")],
        )
        .unwrap();
        assert_eq!(ids(&routes), ["test.strong", "test.weak", "test.also-weak"]);
    }
}
