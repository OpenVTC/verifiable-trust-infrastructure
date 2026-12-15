//! The Machine Payments Protocol on the wire, for card charges.
//!
//! MPP is the HTTP 402 "Payment" authentication scheme
//! (draft-httpauth-payment-01). A seller answers 402 with a challenge in
//! `WWW-Authenticate: Payment …`; the payer answers with a credential in
//! `Authorization: Payment …`; the seller confirms in `Payment-Receipt`.
//! This module reads and writes those three headers for one method and
//! intent: `method="stripe"`, `intent="charge"` (draft-stripe-charge-00),
//! where the credential is a Shared Payment Token.
//!
//! It is the wire only: no HTTP, no signing, no key. The payer never computes
//! the challenge's binding (the seller's HMAC), so a client echoes the
//! challenge's parameters exactly as received and adds its payload.
//!
//! Plain MPP carries no signed seller identity, so a quote made here is
//! [`SellerIdentity::Unverified`] and the engine refuses it unless a setting
//! allows unverified sellers. The seller gateway's signed identity
//! (payments-tasks.md, S4) is what lifts that.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::checkout::{Quote, Seller, SellerIdentity};
use crate::guard;
use crate::money::{Currency, Money};
use crate::rail::CredentialKind;

/// The scheme name.
const SCHEME: &str = "Payment";
/// The only field, other than `Authorization`, a challenge may name for the
/// credential.
pub const PAYMENT_AUTHORIZATION: &str = "Payment-Authorization";
/// How long a challenge with no `expires` is taken to live.
const DEFAULT_LIFETIME_MINUTES: i64 = 5;
/// The longest header value read. A challenge is a few hundred bytes.
const MAX_HEADER_BYTES: usize = 16 * 1024;

/// A header could not be read, or asks for something not done here.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MppError {
    /// The header is not a `Payment` challenge.
    #[error("not a Payment challenge")]
    NotPayment,
    /// The header does not follow the grammar.
    #[error("malformed header: {0}")]
    Malformed(&'static str),
    /// A required parameter or field is absent.
    #[error("missing {0}")]
    Missing(&'static str),
    /// A parameter appears twice.
    #[error("{0} appears twice")]
    Duplicate(String),
    /// A value is not what its field allows.
    #[error("invalid {0}")]
    Invalid(&'static str),
    /// The method or intent is not `stripe` and `charge`.
    #[error("only method stripe with intent charge is supported")]
    UnsupportedMethod,
    /// The challenge is for the other of live and test mode.
    #[error("the challenge is for the wrong mode")]
    WrongMode,
    /// The seller accepts no card payment.
    #[error("the seller does not accept a card")]
    NoCardAccepted,
}

/// A `Payment` challenge, with every parameter as it arrived.
///
/// The strings are kept exactly: the credential echoes them, and the seller
/// checks its binding over them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    /// The seller's identifier for the challenge.
    pub id: String,
    /// The protection space.
    pub realm: String,
    /// The payment method.
    pub method: String,
    /// The intent.
    pub intent: String,
    /// The method's request, base64url JSON, undecoded.
    pub request: String,
    /// When the challenge lapses, as sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    /// The digest the retried body must match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// Text for display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The field the credential goes in, when not `Authorization`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// The seller's own state, returned unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opaque: Option<String>,
}

impl Challenge {
    /// Reads one `WWW-Authenticate` header value.
    ///
    /// A seller offering several methods sends one header line per
    /// challenge; read each and keep the ones that parse. Unknown parameters
    /// are ignored, as the scheme requires.
    pub fn parse(header: &str) -> Result<Self, MppError> {
        if header.len() > MAX_HEADER_BYTES {
            return Err(MppError::Malformed("too long"));
        }
        let header = header.trim();
        let rest = header
            .get(..SCHEME.len())
            .filter(|scheme| scheme.eq_ignore_ascii_case(SCHEME))
            .map(|_| &header[SCHEME.len()..])
            .ok_or(MppError::NotPayment)?;
        if !rest.starts_with(' ') {
            return Err(MppError::NotPayment);
        }
        let mut params = parse_params(rest)?;
        let mut take = |name: &'static str| params.remove(name);
        let required = |value: Option<String>, name: &'static str| {
            value
                .filter(|v| !v.is_empty())
                .ok_or(MppError::Missing(name))
        };
        let challenge = Self {
            id: required(take("id"), "id")?,
            realm: required(take("realm"), "realm")?,
            method: required(take("method"), "method")?,
            intent: required(take("intent"), "intent")?,
            request: required(take("request"), "request")?,
            expires: take("expires"),
            digest: take("digest"),
            description: take("description"),
            header: take("header"),
            opaque: take("opaque"),
        };
        if let Some(header) = &challenge.header
            && header != PAYMENT_AUTHORIZATION
        {
            return Err(MppError::Invalid("header"));
        }
        Ok(challenge)
    }

    /// When the challenge lapses. One with no `expires` is given five minutes
    /// from `received`.
    pub fn expires_at(&self, received: DateTime<Utc>) -> Result<DateTime<Utc>, MppError> {
        match &self.expires {
            Some(expires) => DateTime::parse_from_rfc3339(expires)
                .map(|at| at.with_timezone(&Utc))
                .map_err(|_| MppError::Invalid("expires")),
            None => Ok(received + Duration::minutes(DEFAULT_LIFETIME_MINUTES)),
        }
    }

    /// The HTTP field the credential goes in.
    pub fn credential_field(&self) -> &'static str {
        if self.header.is_some() {
            PAYMENT_AUTHORIZATION
        } else {
            "Authorization"
        }
    }
}

/// Reads `name=value` pairs separated by commas; a value is a token or a
/// quoted string.
fn parse_params(input: &str) -> Result<std::collections::BTreeMap<String, String>, MppError> {
    let mut params = std::collections::BTreeMap::new();
    let mut chars = input.chars().peekable();
    loop {
        while chars
            .peek()
            .is_some_and(|c| *c == ' ' || *c == '\t' || *c == ',')
        {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        let mut name = String::new();
        while let Some(c) = chars.peek().copied() {
            if c == '=' || c == ' ' || c == '\t' {
                break;
            }
            if !is_token_char(c) {
                return Err(MppError::Malformed("parameter name"));
            }
            name.push(c.to_ascii_lowercase());
            chars.next();
        }
        while chars.peek().is_some_and(|c| *c == ' ' || *c == '\t') {
            chars.next();
        }
        if name.is_empty() || chars.next() != Some('=') {
            return Err(MppError::Malformed("expected name=value"));
        }
        while chars.peek().is_some_and(|c| *c == ' ' || *c == '\t') {
            chars.next();
        }
        let mut value = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            loop {
                match chars.next() {
                    Some('"') => break,
                    Some('\\') => value.push(chars.next().ok_or(MppError::Malformed("escape"))?),
                    Some(c) if c.is_control() => return Err(MppError::Malformed("control")),
                    Some(c) => value.push(c),
                    None => return Err(MppError::Malformed("unterminated string")),
                }
            }
        } else {
            while let Some(c) = chars.peek().copied() {
                if c == ',' || c == ' ' || c == '\t' {
                    break;
                }
                // A bare value is a token; base64url also uses nothing
                // outside it.
                if !is_token_char(c) && c != '=' {
                    return Err(MppError::Malformed("parameter value"));
                }
                value.push(c);
                chars.next();
            }
        }
        if params.insert(name.clone(), value).is_some() {
            return Err(MppError::Duplicate(name));
        }
    }
    Ok(params)
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c)
}

fn decode_json(encoded: &str, what: &'static str) -> Result<Map<String, Value>, MppError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| MppError::Invalid(what))?;
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(fields)) => Ok(fields),
        _ => Err(MppError::Invalid(what)),
    }
}

/// What a `stripe` `charge` challenge asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripeCharge {
    /// The amount.
    pub amount: Money,
    /// The seller's text. Untrusted.
    pub description: Option<String>,
    /// The seller's own reference.
    pub external_id: Option<String>,
    /// The seller's Stripe Business Network profile: what the token is
    /// minted for.
    pub network_id: String,
    /// The payment method types the seller takes.
    pub payment_method_types: Vec<String>,
    /// Whether the challenge is for live mode, when it says.
    pub livemode: Option<bool>,
}

impl StripeCharge {
    /// Reads the request of a `stripe` `charge` challenge.
    ///
    /// `livemode` is the mode this VTA's rail runs in. A challenge that names
    /// the other mode is refused; one that names none is accepted, since
    /// absence says nothing.
    pub fn read(challenge: &Challenge, livemode: bool) -> Result<Self, MppError> {
        if challenge.method != "stripe" || challenge.intent != "charge" {
            return Err(MppError::UnsupportedMethod);
        }
        let request = decode_json(&challenge.request, "request")?;
        let text = |fields: &Map<String, Value>, name: &str| {
            fields.get(name).and_then(Value::as_str).map(str::to_owned)
        };

        let amount = text(&request, "amount").ok_or(MppError::Missing("amount"))?;
        if amount.is_empty() || !amount.bytes().all(|b| b.is_ascii_digit()) {
            return Err(MppError::Invalid("amount"));
        }
        let amount: u64 = amount.parse().map_err(|_| MppError::Invalid("amount"))?;
        let currency = text(&request, "currency").ok_or(MppError::Missing("currency"))?;
        let currency = Currency::new(&currency.to_ascii_uppercase())
            .map_err(|_| MppError::Invalid("currency"))?;

        let details = match request.get("methodDetails") {
            Some(Value::Object(details)) => details,
            Some(_) => return Err(MppError::Invalid("methodDetails")),
            None => return Err(MppError::Missing("methodDetails")),
        };
        let network_id = text(details, "networkId")
            .filter(|id| !id.is_empty())
            .ok_or(MppError::Missing("methodDetails.networkId"))?;
        let payment_method_types: Vec<String> = match details.get("paymentMethodTypes") {
            Some(Value::Array(types)) => types
                .iter()
                .map(|kind| kind.as_str().map(str::to_owned))
                .collect::<Option<_>>()
                .ok_or(MppError::Invalid("methodDetails.paymentMethodTypes"))?,
            Some(_) => return Err(MppError::Invalid("methodDetails.paymentMethodTypes")),
            None => return Err(MppError::Missing("methodDetails.paymentMethodTypes")),
        };
        if !payment_method_types.iter().any(|kind| kind == "card") {
            return Err(MppError::NoCardAccepted);
        }
        let challenge_mode = match details.get("livemode") {
            Some(Value::Bool(mode)) => Some(*mode),
            Some(_) => return Err(MppError::Invalid("methodDetails.livemode")),
            None => None,
        };
        if challenge_mode.is_some_and(|mode| mode != livemode) {
            return Err(MppError::WrongMode);
        }

        Ok(Self {
            amount: Money::new(amount, currency),
            description: text(&request, "description"),
            external_id: text(&request, "externalId"),
            network_id,
            payment_method_types,
            livemode: challenge_mode,
        })
    }

    /// The quote the owner approves and the engine pays.
    ///
    /// The seller is named by its Stripe profile: a token minted for that
    /// profile can pay nobody else. Its identity is unverified, because plain
    /// MPP signs nothing a payer can check. The challenge travels in the
    /// quote's state, to be echoed on completion.
    pub fn quote(&self, challenge: &Challenge, received: DateTime<Utc>) -> Result<Quote, MppError> {
        let description = self
            .description
            .clone()
            .or_else(|| challenge.description.clone())
            .unwrap_or_default();
        // The seller's text is shown to the owner; refuse it whole if it
        // carries a card number.
        let description = if guard::check_text(&description).is_ok() {
            description
        } else {
            String::new()
        };
        Ok(Quote {
            seller: Seller {
                id: self.network_id.clone(),
                display_name: challenge.realm.clone(),
                identity: SellerIdentity::Unverified,
                provider_account: self.network_id.clone(),
            },
            amount: self.amount.clone(),
            description,
            accepted: vec![CredentialKind::SharedPaymentToken],
            expires_at: challenge.expires_at(received)?,
            state: serde_json::to_string(challenge).map_err(|_| MppError::Invalid("challenge"))?,
        })
    }
}

/// Reads back the challenge a quote carries in its state.
pub fn challenge_of(quote: &Quote) -> Result<Challenge, MppError> {
    serde_json::from_str(&quote.state).map_err(|_| MppError::Invalid("quote state"))
}

/// The credential for a `stripe` `charge` challenge: the field it goes in and
/// the field's value.
///
/// `token` is the Shared Payment Token. `external_id` is the payment's own
/// reference, which the seller takes as the idempotency key. The value holds
/// the token: it goes to the seller over HTTPS and nowhere else.
pub fn credential(
    challenge: &Challenge,
    token: &str,
    external_id: Option<&str>,
) -> Result<(&'static str, String), MppError> {
    if !token.starts_with("spt_") {
        return Err(MppError::Invalid("token"));
    }
    let mut payload = Map::new();
    payload.insert("spt".to_owned(), Value::String(token.to_owned()));
    if let Some(external_id) = external_id {
        payload.insert(
            "externalId".to_owned(),
            Value::String(external_id.to_owned()),
        );
    }
    let body = serde_json::json!({
        // The parameters exactly as they arrived; `Challenge` serialises
        // only those that were present.
        "challenge": challenge,
        "payload": payload,
    });
    let encoded = URL_SAFE_NO_PAD.encode(body.to_string());
    Ok((challenge.credential_field(), format!("{SCHEME} {encoded}")))
}

/// A seller's `Payment-Receipt` for a card charge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MppReceipt {
    /// The Stripe PaymentIntent that charged.
    pub reference: String,
    /// When the seller confirmed it.
    pub timestamp: DateTime<Utc>,
    /// The payment's reference, echoed.
    pub external_id: Option<String>,
}

impl MppReceipt {
    /// Reads a `Payment-Receipt` header value. Anything but a successful
    /// `stripe` receipt is refused.
    pub fn parse(header: &str) -> Result<Self, MppError> {
        if header.len() > MAX_HEADER_BYTES {
            return Err(MppError::Malformed("too long"));
        }
        let receipt = decode_json(header.trim(), "receipt")?;
        let text = |name: &str| receipt.get(name).and_then(Value::as_str);
        if text("method") != Some("stripe") {
            return Err(MppError::Invalid("receipt method"));
        }
        if text("status") != Some("success") {
            return Err(MppError::Invalid("receipt status"));
        }
        let reference = text("reference")
            .filter(|reference| !reference.is_empty())
            .ok_or(MppError::Missing("receipt reference"))?;
        guard::check_text(reference).map_err(|_| MppError::Invalid("receipt reference"))?;
        let timestamp = text("timestamp")
            .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
            .map(|at| at.with_timezone(&Utc))
            .ok_or(MppError::Invalid("receipt timestamp"))?;
        Ok(Self {
            reference: reference.to_owned(),
            timestamp,
            external_id: text("externalId").map(str::to_owned),
        })
    }
}

/// What a seller's problem document says went wrong
/// (`https://paymentauth.org/problems/…`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Problem {
    /// The challenge is unknown, expired or already used.
    InvalidChallenge,
    /// The credential could not be read.
    MalformedCredential,
    /// The method is not offered.
    MethodUnsupported,
    /// The challenge or the authorisation lapsed.
    PaymentExpired,
    /// The amount is too low.
    PaymentInsufficient,
    /// Payment is required: the plain first answer.
    PaymentRequired,
    /// The token did not verify or could not be charged.
    VerificationFailed,
    /// The owner must act (a bank's own check).
    PaymentActionRequired,
    /// A type this adapter does not know.
    Other,
}

impl Problem {
    /// Reads a problem document's `type`.
    pub fn from_type(uri: &str) -> Self {
        match uri.strip_prefix("https://paymentauth.org/problems/") {
            Some("invalid-challenge") => Self::InvalidChallenge,
            Some("malformed-credential") => Self::MalformedCredential,
            Some("method-unsupported") => Self::MethodUnsupported,
            Some("payment-expired") => Self::PaymentExpired,
            Some("payment-insufficient") => Self::PaymentInsufficient,
            Some("payment-required") => Self::PaymentRequired,
            Some("verification-failed") => Self::VerificationFailed,
            Some("payment-action-required") => Self::PaymentActionRequired,
            _ => Self::Other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // draft-stripe-charge-00, Appendix B.1.
    const B1_REQUEST: &str =
        "eyJhbW91bnQiOiI1MDAwIiwiY3VycmVuY3kiOiJ1c2QiLCJkZXNjcmlwdGlvbiI6IkFJIGdlbmVyYXRpb24ifQ";

    fn encode(json: Value) -> String {
        URL_SAFE_NO_PAD.encode(json.to_string())
    }

    fn charge_request() -> String {
        encode(serde_json::json!({
            "amount": "5000",
            "currency": "usd",
            "description": "AI generation",
            "externalId": "order_12345",
            "methodDetails": {
                "networkId": "profile_1",
                "paymentMethodTypes": ["card", "link"]
            }
        }))
    }

    fn header(request: &str) -> String {
        format!(
            "Payment id=\"ch_1a2b3c4d5e\", realm=\"api.example.com\", method=\"stripe\", \
             intent=\"charge\", expires=\"2025-01-15T12:05:00Z\", request=\"{request}\""
        )
    }

    fn at(text: &str) -> DateTime<Utc> {
        text.parse().unwrap()
    }

    #[test]
    fn a_challenge_is_read_with_every_parameter_kept_as_sent() {
        let challenge = Challenge::parse(&header(B1_REQUEST)).unwrap();
        assert_eq!(challenge.id, "ch_1a2b3c4d5e");
        assert_eq!(challenge.realm, "api.example.com");
        assert_eq!(challenge.method, "stripe");
        assert_eq!(challenge.intent, "charge");
        assert_eq!(challenge.request, B1_REQUEST);
        assert_eq!(challenge.expires.as_deref(), Some("2025-01-15T12:05:00Z"));
        assert_eq!(challenge.credential_field(), "Authorization");
    }

    #[test]
    fn bare_values_unknown_parameters_and_loose_spacing_are_accepted() {
        let text = format!(
            "payment  id=abc ,realm = \"a \\\"quoted\\\" realm\",method=stripe,intent=charge,\
             future=\"ignored\", request={B1_REQUEST}"
        );
        let challenge = Challenge::parse(&text).unwrap();
        assert_eq!(challenge.id, "abc");
        assert_eq!(challenge.realm, "a \"quoted\" realm");
        assert_eq!(challenge.request, B1_REQUEST);
        assert_eq!(challenge.expires, None);
    }

    #[test]
    fn a_header_that_is_not_a_well_formed_payment_challenge_is_refused() {
        assert_eq!(
            Challenge::parse("Bearer realm=\"x\""),
            Err(MppError::NotPayment)
        );
        assert_eq!(
            Challenge::parse("Paymentid=\"x\""),
            Err(MppError::NotPayment)
        );
        assert_eq!(
            Challenge::parse("Payment id=\"a\", realm=\"r\", method=\"stripe\", intent=\"charge\""),
            Err(MppError::Missing("request"))
        );
        assert_eq!(
            Challenge::parse("Payment id=\"a\", id=\"b\""),
            Err(MppError::Duplicate("id".to_owned()))
        );
        assert!(matches!(
            Challenge::parse("Payment id=\"unterminated"),
            Err(MppError::Malformed(_))
        ));
        assert!(matches!(
            Challenge::parse(&format!("Payment id=\"{}\"", "a".repeat(MAX_HEADER_BYTES))),
            Err(MppError::Malformed(_))
        ));
        // The credential may go in one other field only.
        let other_field = format!("{}, header=\"Cookie\"", header(B1_REQUEST));
        assert_eq!(
            Challenge::parse(&other_field),
            Err(MppError::Invalid("header"))
        );
    }

    #[test]
    fn a_challenge_with_no_expiry_is_given_five_minutes() {
        let mut challenge = Challenge::parse(&header(B1_REQUEST)).unwrap();
        let received = at("2026-12-16T12:00:00Z");
        assert_eq!(
            challenge.expires_at(received),
            Ok(at("2025-01-15T12:05:00Z"))
        );
        challenge.expires = None;
        assert_eq!(
            challenge.expires_at(received),
            Ok(at("2026-12-16T12:05:00Z"))
        );
        challenge.expires = Some("soon".to_owned());
        assert_eq!(
            challenge.expires_at(received),
            Err(MppError::Invalid("expires"))
        );
    }

    #[test]
    fn a_stripe_charge_request_is_read() {
        let challenge = Challenge::parse(&header(&charge_request())).unwrap();
        let charge = StripeCharge::read(&challenge, true).unwrap();
        assert_eq!(
            charge.amount,
            Money::new(5_000, Currency::new("USD").unwrap())
        );
        assert_eq!(charge.network_id, "profile_1");
        assert_eq!(charge.external_id.as_deref(), Some("order_12345"));
        assert_eq!(charge.livemode, None);
    }

    #[test]
    fn the_drafts_own_example_lacks_the_seller_profile_and_is_refused() {
        // B.1's request has no methodDetails: there is nobody to mint a
        // token for.
        let challenge = Challenge::parse(&header(B1_REQUEST)).unwrap();
        assert_eq!(
            StripeCharge::read(&challenge, true),
            Err(MppError::Missing("methodDetails"))
        );
    }

    #[test]
    fn another_method_or_intent_is_not_supported() {
        let mut challenge = Challenge::parse(&header(&charge_request())).unwrap();
        challenge.method = "tempo".to_owned();
        assert_eq!(
            StripeCharge::read(&challenge, true),
            Err(MppError::UnsupportedMethod)
        );
        challenge.method = "stripe".to_owned();
        challenge.intent = "session".to_owned();
        assert_eq!(
            StripeCharge::read(&challenge, true),
            Err(MppError::UnsupportedMethod)
        );
    }

    fn read_with(change: impl FnOnce(&mut Value)) -> Result<StripeCharge, MppError> {
        let mut request = serde_json::json!({
            "amount": "5000",
            "currency": "usd",
            "methodDetails": {"networkId": "profile_1", "paymentMethodTypes": ["card"]}
        });
        change(&mut request);
        let challenge = Challenge::parse(&header(&encode(request))).unwrap();
        StripeCharge::read(&challenge, true)
    }

    #[test]
    fn an_amount_is_a_string_of_digits_and_nothing_else() {
        assert!(read_with(|_| {}).is_ok());
        for bad in [
            "",
            "50.00",
            "-5",
            "+5",
            "5e3",
            " 5000",
            "99999999999999999999999",
        ] {
            assert_eq!(
                read_with(|request| request["amount"] = Value::String(bad.to_owned())),
                Err(MppError::Invalid("amount")),
                "{bad}"
            );
        }
        // A JSON number is not the string the method requires.
        assert_eq!(
            read_with(|request| request["amount"] = serde_json::json!(5000)),
            Err(MppError::Missing("amount"))
        );
    }

    #[test]
    fn a_request_missing_who_or_how_is_refused() {
        assert_eq!(
            read_with(|request| request["currency"] = Value::String("dollars!".to_owned())),
            Err(MppError::Invalid("currency"))
        );
        assert_eq!(
            read_with(
                |request| request["methodDetails"]["networkId"] = Value::String(String::new())
            ),
            Err(MppError::Missing("methodDetails.networkId"))
        );
        assert_eq!(
            read_with(|request| {
                request["methodDetails"]["paymentMethodTypes"] = serde_json::json!(["link"]);
            }),
            Err(MppError::NoCardAccepted)
        );
        assert_eq!(
            read_with(|request| {
                request["methodDetails"]
                    .as_object_mut()
                    .unwrap()
                    .remove("paymentMethodTypes");
            }),
            Err(MppError::Missing("methodDetails.paymentMethodTypes"))
        );
    }

    #[test]
    fn a_challenge_for_the_other_mode_is_refused_and_an_unstated_mode_is_not() {
        assert_eq!(
            read_with(|request| request["methodDetails"]["livemode"] = Value::Bool(false)),
            Err(MppError::WrongMode)
        );
        assert!(
            read_with(|request| request["methodDetails"]["livemode"] = Value::Bool(true)).is_ok()
        );
        assert!(read_with(|_| {}).is_ok());
    }

    #[test]
    fn a_request_that_is_not_base64url_json_is_refused() {
        for request in ["not base64!", "bm90IGpzb24", "WzFd"] {
            let challenge = Challenge::parse(&header(request)).unwrap();
            assert_eq!(
                StripeCharge::read(&challenge, true),
                Err(MppError::Invalid("request")),
                "{request}"
            );
        }
    }

    #[test]
    fn the_quote_names_the_seller_by_its_profile_and_is_unverified() {
        let challenge = Challenge::parse(&header(&charge_request())).unwrap();
        let charge = StripeCharge::read(&challenge, true).unwrap();
        let quote = charge
            .quote(&challenge, at("2025-01-15T12:00:00Z"))
            .unwrap();
        assert_eq!(quote.seller.id, "profile_1");
        assert_eq!(quote.seller.provider_account, "profile_1");
        assert_eq!(quote.seller.display_name, "api.example.com");
        assert_eq!(quote.seller.identity, SellerIdentity::Unverified);
        assert_eq!(quote.expires_at, at("2025-01-15T12:05:00Z"));
        assert_eq!(quote.description, "AI generation");
        // The challenge comes back out of the quote unchanged.
        assert_eq!(challenge_of(&quote), Ok(challenge));
    }

    #[test]
    fn a_description_carrying_a_card_number_is_dropped_from_the_quote() {
        let request = encode(serde_json::json!({
            "amount": "5000", "currency": "usd",
            "description": "pay with 4242 4242 4242 4242",
            "methodDetails": {"networkId": "profile_1", "paymentMethodTypes": ["card"]}
        }));
        let challenge = Challenge::parse(&header(&request)).unwrap();
        let charge = StripeCharge::read(&challenge, true).unwrap();
        let quote = charge
            .quote(&challenge, at("2025-01-15T12:00:00Z"))
            .unwrap();
        assert_eq!(quote.description, "");
    }

    #[test]
    fn the_credential_echoes_the_challenge_exactly_and_adds_the_token() {
        let challenge = Challenge::parse(&header(&charge_request())).unwrap();
        let (field, value) =
            credential(&challenge, "spt_1N4Zv32eZvKYlo2CPhVPkJlW", Some("order-1")).unwrap();
        assert_eq!(field, "Authorization");
        let token = value.strip_prefix("Payment ").unwrap();
        assert!(!token.contains('='), "padded: {token}");
        let body: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(token).unwrap()).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "challenge": {
                    "id": "ch_1a2b3c4d5e",
                    "realm": "api.example.com",
                    "method": "stripe",
                    "intent": "charge",
                    "request": charge_request(),
                    "expires": "2025-01-15T12:05:00Z"
                },
                "payload": {"spt": "spt_1N4Zv32eZvKYlo2CPhVPkJlW", "externalId": "order-1"}
            })
        );
    }

    #[test]
    fn the_credential_goes_in_the_field_the_challenge_names_and_echoes_it() {
        let text = format!(
            "{}, header=\"Payment-Authorization\", opaque=\"eyJyb3V0ZSI6Ii92MS9zZWFyY2gifQ\"",
            header(&charge_request())
        );
        let challenge = Challenge::parse(&text).unwrap();
        let (field, value) = credential(&challenge, "spt_x", None).unwrap();
        assert_eq!(field, "Payment-Authorization");
        let token = value.strip_prefix("Payment ").unwrap();
        let body: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(token).unwrap()).unwrap();
        assert_eq!(body["challenge"]["header"], "Payment-Authorization");
        assert_eq!(
            body["challenge"]["opaque"],
            "eyJyb3V0ZSI6Ii92MS9zZWFyY2gifQ"
        );
        assert_eq!(body["payload"], serde_json::json!({"spt": "spt_x"}));
    }

    #[test]
    fn only_a_shared_payment_token_is_sent_as_a_credential() {
        let challenge = Challenge::parse(&header(&charge_request())).unwrap();
        for not_a_token in ["4242424242424242", "tok_visa", "pm_card_visa", ""] {
            assert_eq!(
                credential(&challenge, not_a_token, None),
                Err(MppError::Invalid("token")),
                "{not_a_token}"
            );
        }
    }

    #[test]
    fn a_successful_stripe_receipt_is_read_and_any_other_is_refused() {
        let receipt = |json: Value| MppReceipt::parse(&encode(json));
        let good = serde_json::json!({
            "method": "stripe", "reference": "pi_1N4Zv32eZvKYlo2CPhVPkJlW",
            "status": "success", "timestamp": "2025-01-15T12:04:32Z", "externalId": "order-1"
        });
        assert_eq!(
            receipt(good.clone()),
            Ok(MppReceipt {
                reference: "pi_1N4Zv32eZvKYlo2CPhVPkJlW".to_owned(),
                timestamp: at("2025-01-15T12:04:32Z"),
                external_id: Some("order-1".to_owned()),
            })
        );
        let with = |name: &str, value: Value| {
            let mut json = good.clone();
            json[name] = value;
            json
        };
        assert_eq!(
            receipt(with("status", Value::String("pending".to_owned()))),
            Err(MppError::Invalid("receipt status"))
        );
        assert_eq!(
            receipt(with("method", Value::String("tempo".to_owned()))),
            Err(MppError::Invalid("receipt method"))
        );
        assert_eq!(
            receipt(with(
                "reference",
                Value::String("4242424242424242".to_owned())
            )),
            Err(MppError::Invalid("receipt reference"))
        );
        assert_eq!(
            receipt(with("timestamp", Value::String("yesterday".to_owned()))),
            Err(MppError::Invalid("receipt timestamp"))
        );
        assert_eq!(MppReceipt::parse("%%%"), Err(MppError::Invalid("receipt")));
    }

    #[test]
    fn a_problem_type_is_read_from_its_uri() {
        assert_eq!(
            Problem::from_type("https://paymentauth.org/problems/payment-expired"),
            Problem::PaymentExpired
        );
        assert_eq!(
            Problem::from_type("https://paymentauth.org/problems/verification-failed"),
            Problem::VerificationFailed
        );
        assert_eq!(
            Problem::from_type("https://example.com/problems/payment-expired"),
            Problem::Other
        );
        assert_eq!(Problem::from_type("about:blank"), Problem::Other);
    }
}
