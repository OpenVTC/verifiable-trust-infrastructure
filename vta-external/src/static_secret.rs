//! `static-secret`: a provider secret the custodian uses itself.
//!
//! The specification's model for a provider that has only a long-lived secret:
//! it is set with `external/accounts/secret/set` and "used only inside the
//! custodian by `driver`". Nothing is issued to a consumer, so the model is
//! not brokered: `external/credentials/issue` never serves it. A custodian
//! refuses a `driver` it does not implement.
//!
//! One driver is implemented:
//!
//! - [`STRIPE_DRIVER`]: a Stripe **restricted** key, used by the payments
//!   subsystem (`vta-service`, feature `payments`) to issue Shared Payment
//!   Tokens. `baseUrl` must be Stripe's API.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use crate::driver::{DriverError, ExternalAuthDriver, IssueRequest, Issued, SettingsError};
use crate::model::{AccountRecord, rfc3339};

/// The driver name for a Stripe restricted key.
pub const STRIPE_DRIVER: &str = "stripe-shared-payment-token";
/// The only `baseUrl` the Stripe driver accepts.
pub const STRIPE_BASE_URL: &str = "https://api.stripe.com";

/// The `static-secret` model.
pub struct StaticSecret;

/// The `driver` named by `settings`.
#[must_use]
pub fn driver_of(settings: &Value) -> &str {
    settings.get("driver").and_then(Value::as_str).unwrap_or("")
}

/// Whether `secret` is a Stripe restricted key. A secret key (`sk_…`) can do
/// everything its account can and is never accepted.
#[must_use]
pub fn is_stripe_restricted_key(secret: &str) -> bool {
    secret.starts_with("rk_live_") || secret.starts_with("rk_test_")
}

#[async_trait]
impl ExternalAuthDriver for StaticSecret {
    fn model(&self) -> &'static str {
        "static-secret"
    }

    fn brokered(&self) -> bool {
        false
    }

    fn holds_secret(&self) -> bool {
        true
    }

    fn validate_settings(&self, settings: &Value) -> Result<(), SettingsError> {
        match driver_of(settings) {
            STRIPE_DRIVER => {
                let base = settings.get("baseUrl").and_then(Value::as_str);
                if base.map(|url| url.trim_end_matches('/')) != Some(STRIPE_BASE_URL) {
                    return Err(SettingsError::new(
                        "baseUrl",
                        format!("the {STRIPE_DRIVER} driver reaches only {STRIPE_BASE_URL}"),
                    ));
                }
                Ok(())
            }
            other => Err(SettingsError::new(
                "driver",
                format!("this custodian implements no `{other}` driver; it has {STRIPE_DRIVER}"),
            )),
        }
    }

    fn egress_hosts(&self, settings: &Value) -> Vec<String> {
        settings
            .get("baseUrl")
            .and_then(Value::as_str)
            .and_then(|url| reqwest::Url::parse(url).ok())
            .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
            .into_iter()
            .collect()
    }

    fn setup(&self, _account: &AccountRecord) -> Value {
        json!({
            "model": "static-secret",
            "artifacts": [],
            "steps": [
                { "description": "In the Stripe Dashboard, create a restricted API key \
                                  (Developers, API keys, Create restricted key). Grant it write \
                                  access to Shared Payment Tokens and Checkout Sessions, and read \
                                  access to Payment Methods; grant nothing else." },
                { "description": "Hand the key to this agent with external/accounts/secret/set. \
                                  A secret key (sk_...) is refused when it is used." },
            ],
        })
    }

    async fn issue(&self, _req: IssueRequest<'_>) -> Result<Issued, DriverError> {
        Err(DriverError::Internal(
            "a static-secret account issues nothing to a consumer".into(),
        ))
    }

    /// Checks what can be checked without spending anything at the provider:
    /// that a secret is set and is of the kind the driver accepts. Never
    /// `complete`, because the provider was not asked.
    async fn probe(
        &self,
        account: &AccountRecord,
        secret: Option<&str>,
        _http: &reqwest::Client,
        now: DateTime<Utc>,
    ) -> Value {
        let fault = match (driver_of(&account.settings), secret) {
            (_, None) => Some("the account's secret has not been set"),
            (STRIPE_DRIVER, Some(secret)) if !is_stripe_restricted_key(secret) => {
                Some("the secret is not a Stripe restricted key (rk_live_ or rk_test_)")
            }
            (STRIPE_DRIVER, Some(_)) => None,
            _ => Some("no such driver"),
        };
        let step = match fault {
            None => json!({ "step": "sign", "ok": true }),
            Some(why) => json!({ "step": "sign", "ok": false, "providerError": why }),
        };
        json!({
            "probedAt": rfc3339(now),
            "ok": fault.is_none(),
            "complete": false,
            "steps": [step],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(driver: &str, base: &str) -> Value {
        json!({ "model": "static-secret", "driver": driver, "baseUrl": base })
    }

    #[test]
    fn only_the_stripe_driver_at_stripes_api_is_accepted() {
        let model = StaticSecret;
        assert!(
            model
                .validate_settings(&settings(STRIPE_DRIVER, STRIPE_BASE_URL))
                .is_ok()
        );
        let wrong_host = model
            .validate_settings(&settings(STRIPE_DRIVER, "https://api.stripe.example"))
            .unwrap_err();
        assert_eq!(wrong_host.member, "baseUrl");
        let unknown = model
            .validate_settings(&settings("some-login", STRIPE_BASE_URL))
            .unwrap_err();
        assert_eq!(unknown.member, "driver");
        assert_eq!(
            model.egress_hosts(&settings(STRIPE_DRIVER, STRIPE_BASE_URL)),
            ["api.stripe.com"]
        );
        assert!(!model.brokered());
    }

    #[test]
    fn a_secret_key_is_not_a_restricted_key() {
        assert!(is_stripe_restricted_key("rk_test_abc"));
        assert!(is_stripe_restricted_key("rk_live_abc"));
        for other in ["sk_live_abc", "sk_test_abc", "pk_live_abc", "", "rk_abc"] {
            assert!(!is_stripe_restricted_key(other), "{other}");
        }
    }

    #[test]
    fn the_setup_answer_fits_the_published_schema() {
        use vti_specs::external::accounts::setup::v0_1::Response;
        let account: AccountRecord = serde_json::from_value(json!({
            "id": "stripe", "label": "Stripe", "context": "home",
            "settings": settings(STRIPE_DRIVER, STRIPE_BASE_URL), "state": "active",
            "providerSetupRequired": true,
            "createdAt": "2026-12-15T00:00:00Z", "updatedAt": "2026-12-15T00:00:00Z",
        }))
        .unwrap();
        let setup = json!({ "setup": StaticSecret.setup(&account) });
        serde_json::from_value::<Response>(setup).expect("the setup artefacts fit the schema");
    }
}
