//! The rail interface: what a provider adapter implements.
//!
//! A rail turns an enrolled instrument into single-payment credentials at one
//! provider. The core calls it through [`Rail`] and learns what it can do
//! from [`RailDescriptor`]; nothing in the core names a provider
//! (payments.md §3).

use std::fmt;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::time::SystemTime;
use zeroize::Zeroizing;

use crate::model::{DeploymentMode, LastFour, PaymentReference, RailId};
use crate::money::{Currency, Money};

/// How an owner enrols a payment method on a rail.
///
/// A small fixed set, so the owner's app renders any rail without a release.
/// In every case the card goes from the owner's device to the provider and
/// never through the VTA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum EnrolmentKind {
    /// A page the provider hosts.
    HostedPage,
    /// Linking an account the owner already has at the provider.
    AccountLink,
    /// A grant made on chain from the owner's wallet.
    OnChainGrant,
}

/// What a rail mints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum CredentialKind {
    /// A provider token granted to one seller for one amount.
    SharedPaymentToken,
    /// A card network's token with a single-use cryptogram.
    NetworkToken,
    /// A signed single-use stablecoin transfer authorisation.
    StablecoinAuthorization,
}

/// The limits a provider enforces on a credential itself, beyond the VTA's
/// own ledger.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProviderEnforcement {
    /// The credential cannot charge more than its amount.
    pub amount: bool,
    /// The credential works at one seller only.
    pub seller: bool,
    /// The credential stops working at its expiry.
    pub expiry: bool,
}

/// How a rail learns what happened to a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum Reporting {
    /// The VTA asks.
    Polling,
    /// The provider calls back.
    Callbacks,
    /// Both.
    Both,
}

/// A rail's description of itself. The router and the owner's app read this;
/// nothing else says what a rail can do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RailDescriptor {
    /// The rail's identifier.
    pub id: RailId,
    /// The provider API version the adapter is pinned to.
    pub api_version: String,
    /// How an owner enrols.
    pub enrolment: EnrolmentKind,
    /// What it mints.
    pub credential_kinds: Vec<CredentialKind>,
    /// What the provider enforces on a credential itself.
    pub enforces: ProviderEnforcement,
    /// Whether the provider asks the owner to approve every payment. A rail
    /// that does is never offered for unattended spending.
    pub prompts_owner_each_payment: bool,
    /// How outcomes are learned.
    pub reporting: Reporting,
    /// The currencies it can pay in.
    pub currencies: Vec<Currency>,
    /// The deployment modes that may use it.
    pub modes: Vec<DeploymentMode>,
    /// Every host the adapter calls. Its HTTP client reaches no other.
    pub hosts: Vec<String>,
}

/// A rail could not do what was asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RailError {
    /// The provider could not be reached or answered with a failure of its
    /// own. Nothing was done; the same request may be sent again.
    #[error("the provider is unavailable")]
    Unavailable,
    /// The idempotency key was used before for a different request.
    #[error("the key was used for a different request")]
    KeyReused,
    /// The provider refused the request as malformed or not permitted. The
    /// message has been through [`crate::guard`].
    #[error("the provider refused: {0}")]
    Rejected(String),
    /// The rail does not offer the operation.
    #[error("the rail does not support this")]
    Unsupported,
    /// The address asked for is not one the operator lists for the rail.
    #[error("the redirect address is not one listed for the rail")]
    RedirectNotAllowed,
    /// No address was asked for, and the operator lists several.
    #[error("several redirect addresses are listed for the rail; name one")]
    RedirectRequired,
}

/// A request to start enrolling a payment method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolRequest {
    /// The owner's DID.
    pub owner: String,
    /// The key that makes a repeat the same enrolment.
    pub idempotency_key: String,
    /// Where an account link sends the owner's device back to, as
    /// [`Rail::enrolment_redirect`] chose it when the enrolment began. The
    /// rail checks it again.
    pub redirect_uri: Option<String>,
}

/// What a provider returned to the owner's device after they linked an
/// account there ([`EnrolmentKind::AccountLink`]), handed to the Wallet by
/// the owner (`payments/instruments/authorize`).
pub struct EnrolReturn {
    /// The owner's DID.
    pub owner: String,
    /// The enrolment's key: the same as its [`EnrolRequest`]'s.
    pub idempotency_key: String,
    /// The `state` the provider returned.
    pub state: String,
    /// The authorization code the provider returned. Single use; never
    /// stored, logged or sent anywhere but the provider.
    pub code: Zeroizing<String>,
}

impl fmt::Debug for EnrolReturn {
    /// Withholds the code.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrolReturn")
            .field("owner", &self.owner)
            .field("idempotency_key", &self.idempotency_key)
            .finish_non_exhaustive()
    }
}

/// What enrolling came to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum EnrolOutcome {
    /// The owner must finish on their own device at this address.
    Continue {
        /// Where the owner's device goes.
        url: String,
    },
    /// The payment method is enrolled.
    Enrolled {
        /// The provider's reference for it. Never a card number.
        provider_reference: String,
        /// The card brand, for display.
        brand: Option<String>,
        /// The last four digits, for display.
        last_four: Option<LastFour>,
    },
}

/// A request for one credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintRequest {
    /// The payment's reference. The rail passes it to the provider as the
    /// idempotency key, so a repeat mints nothing new.
    pub key: PaymentReference,
    /// The provider's reference for the enrolled payment method.
    pub provider_reference: String,
    /// The most the credential may charge.
    pub amount: Money,
    /// The seller it is for, in the provider's own terms.
    pub seller: String,
    /// When it stops working.
    pub expires_at: SystemTime,
}

/// A provider's name for a credential. Safe to store and log.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CredentialRef(pub String);

/// The part of a credential that pays. It goes to the seller and nowhere
/// else: never to an agent, a log, a record or a reply.
///
/// `Debug` and `Serialize` print a placeholder, there is no `Clone` or
/// `Display`, and the bytes are wiped on drop.
pub struct CredentialSecret(Zeroizing<String>);

impl CredentialSecret {
    /// Wraps a secret a provider returned.
    pub fn new(secret: String) -> Self {
        Self(Zeroizing::new(secret))
    }

    /// The secret, for the one place that sends it to the seller.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for CredentialSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredentialSecret([redacted])")
    }
}

impl Serialize for CredentialSecret {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str("[redacted]")
    }
}

/// A credential for one payment.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Credential {
    /// The provider's name for it.
    pub reference: CredentialRef,
    /// What it is.
    pub kind: CredentialKind,
    /// The part that pays.
    pub secret: CredentialSecret,
    /// When it stops working.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub expires_at: SystemTime,
}

/// What minting came to.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum MintOutcome {
    /// A credential.
    Minted(Credential),
    /// The provider said no. The reason has been through [`crate::guard`].
    Declined {
        /// The provider's reason.
        reason: String,
    },
    /// The owner must act at the provider first.
    NeedsOwner {
        /// Where the owner's device goes.
        url: String,
    },
    /// The request was sent and no answer came back. A credential may or may
    /// not exist. The caller calls [`Rail::lookup`] with the same key before
    /// anything else, and never mints under a new key.
    Unknown,
}

/// What revoking came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum RevokeOutcome {
    /// It can no longer be used.
    Revoked,
    /// It was already revoked, used or expired.
    AlreadyGone,
}

/// Where a credential stands at the provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum ProviderState {
    /// Minted and not yet used.
    Active,
    /// A seller charged it.
    Used {
        /// The provider's reference for the charge.
        charge: String,
    },
    /// Revoked.
    Revoked,
    /// Lapsed unused.
    Expired,
}

/// What the provider holds for an idempotency key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderRecord {
    /// The credential minted under the key.
    pub credential: CredentialRef,
    /// Where it stands.
    pub state: ProviderState,
}

/// Something that happened at the provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum RailEvent {
    /// A seller charged a credential.
    Charged {
        /// The payment's reference.
        key: PaymentReference,
        /// The provider's reference for the charge.
        charge: String,
        /// What was charged.
        amount: Money,
    },
    /// Money came back.
    Refunded {
        /// The payment's reference.
        key: PaymentReference,
        /// What came back.
        amount: Money,
    },
    /// The payment was contested.
    Disputed {
        /// The payment's reference.
        key: PaymentReference,
    },
}

/// A position in a rail's event stream. Opaque to the core.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor(pub String);

/// Some events and where to read from next.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventPage {
    /// The events, oldest first.
    pub events: Vec<RailEvent>,
    /// Where the next read starts.
    pub next: Cursor,
}

/// Whether a rail can be used now, for `payments/providers/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RailStatus {
    /// Whether the rail can enrol and pay now.
    pub ready: bool,
    /// Why not, for whoever runs the VTA. Never a secret.
    pub detail: Option<&'static str>,
    /// Whether the rail is set to its provider's test mode; `None` for a
    /// rail that has no such mode.
    pub test_mode: Option<bool>,
}

impl RailStatus {
    /// A rail that is ready and has no test mode.
    pub fn ready() -> Self {
        Self {
            ready: true,
            detail: None,
            test_mode: None,
        }
    }
}

/// A provider path that turns an enrolled instrument into credentials.
///
/// The core wraps every call with the idempotency key, a timeout, an audit
/// row and [`crate::guard`]. An implementation holds its own secrets and
/// calls only the hosts it declares; it never sees the ledger, a policy or a
/// VTA key. Every implementation passes [`crate::conformance::run`].
#[async_trait]
pub trait Rail: Send + Sync {
    /// What this rail is and can do.
    fn describe(&self) -> RailDescriptor;

    /// Whether the rail can be used now. A rail that needs nothing it might
    /// lack is always ready.
    async fn status(&self) -> RailStatus {
        RailStatus::ready()
    }

    /// The address an enrolment sends the owner's device back to, given the
    /// one the owner's application asked for. Asked before anything is
    /// stored, and the answer is kept with the enrolment. `None` for a rail
    /// that takes no address from its caller: naming one there is refused,
    /// never ignored. [`RailError::RedirectNotAllowed`] and
    /// [`RailError::RedirectRequired`] are the refusals.
    fn enrolment_redirect(&self, asked: Option<&str>) -> Result<Option<String>, RailError> {
        match asked {
            None => Ok(None),
            Some(_) => Err(RailError::RedirectNotAllowed),
        }
    }

    /// Starts enrolling a payment method. The card goes from the owner's
    /// device to the provider; this call never carries one.
    async fn enrol(&self, request: EnrolRequest) -> Result<EnrolOutcome, RailError>;

    /// Takes what the provider returned to the owner's device for an
    /// enrolment started with [`enrol`](Self::enrol): the state and the
    /// code of an account link. `Ok` means the link is in place (a repeat
    /// after success is `Ok` too); [`enrol`](Self::enrol), called again,
    /// then settles it. [`RailError::Rejected`] means nothing was linked. A
    /// rail that links no account answers [`RailError::Unsupported`].
    async fn finish_enrolment(&self, enrolment: EnrolReturn) -> Result<(), RailError> {
        let _ = enrolment;
        Err(RailError::Unsupported)
    }

    /// Ends what an enrolment left at the provider, when its instrument is
    /// deleted: an account link is revoked there. A rail that keeps nothing
    /// per enrolment does nothing.
    async fn forget_enrolment(&self, idempotency_key: &str) -> Result<(), RailError> {
        let _ = idempotency_key;
        Ok(())
    }

    /// Mints one credential. A repeat of the same request under the same key
    /// returns the same credential and mints nothing new.
    async fn mint(&self, request: MintRequest) -> Result<MintOutcome, RailError>;

    /// Stops a credential from being used.
    async fn revoke(&self, credential: &CredentialRef) -> Result<RevokeOutcome, RailError>;

    /// What the provider holds for a key: the answer to an unknown outcome
    /// and to a crash between sending and recording.
    async fn lookup(&self, key: &PaymentReference) -> Result<Option<ProviderRecord>, RailError>;

    /// [`lookup`](Self::lookup), given the request the credential was minted
    /// with. A provider that cannot find a credential by its key alone
    /// answers from the request, which a caller that still holds it passes
    /// here; `None` still means that no credential exists for the key.
    async fn lookup_request(
        &self,
        request: &MintRequest,
    ) -> Result<Option<ProviderRecord>, RailError> {
        self.lookup(&request.key).await
    }

    /// What has happened at the provider since `since`.
    async fn events(&self, since: Cursor) -> Result<EventPage, RailError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_credential_secret_never_prints_or_serialises() {
        let credential = Credential {
            reference: CredentialRef("cred_1".to_owned()),
            kind: CredentialKind::SharedPaymentToken,
            secret: CredentialSecret::new("tok_very_secret".to_owned()),
            expires_at: crate::time::parse("2026-12-16T12:00:00Z").unwrap(),
        };
        let debug = format!("{credential:?}");
        let json = serde_json::to_string(&MintOutcome::Minted(credential)).unwrap();
        assert!(!debug.contains("tok_very_secret"), "{debug}");
        assert!(!json.contains("tok_very_secret"), "{json}");
        assert!(json.contains("[redacted]"));
    }
}
