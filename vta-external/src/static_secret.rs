//! `static-secret`: a provider secret the custodian uses itself.
//!
//! The specification's model for a provider that has only a long-lived secret:
//! it is set with `external/accounts/secret/set` and "used only inside the
//! custodian by `driver`". Nothing is issued to a consumer, so the model is
//! not brokered: `external/credentials/issue` never serves it. A custodian
//! refuses a `driver` it does not implement.
//!
//! Two drivers are implemented, both used by the payments subsystem
//! (`vta-service`, feature `payments`):
//!
//! - [`STRIPE_DRIVER`]: a Stripe **restricted** key, to issue Shared Payment
//!   Tokens. `baseUrl` must be Stripe's API.
//! - [`LINK_DRIVER`]: the client secret of the operator's own Stripe Link
//!   OAuth client, to link owners' Link wallets. `baseUrl` must be Link's
//!   authorization server.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use crate::driver::{DriverError, ExternalAuthDriver, IssueRequest, Issued, SettingsError};
use crate::model::{AccountRecord, rfc3339};

/// The driver name for a Stripe restricted key.
pub const STRIPE_DRIVER: &str = "stripe-shared-payment-token";
/// The only `baseUrl` the Stripe driver accepts.
pub const STRIPE_BASE_URL: &str = "https://api.stripe.com";
/// The driver name for a Stripe Link OAuth client secret.
pub const LINK_DRIVER: &str = "stripe-link-oauth-client";
/// The only `baseUrl` the Link driver accepts.
pub const LINK_BASE_URL: &str = "https://login.link.com";
/// The hosts the Link driver reaches: the authorization server and the API.
const LINK_HOSTS: [&str; 2] = ["login.link.com", "api.link.com"];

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
            LINK_DRIVER => {
                let base = settings.get("baseUrl").and_then(Value::as_str);
                if base.map(|url| url.trim_end_matches('/')) != Some(LINK_BASE_URL) {
                    return Err(SettingsError::new(
                        "baseUrl",
                        format!("the {LINK_DRIVER} driver reaches only {LINK_BASE_URL}"),
                    ));
                }
                Ok(())
            }
            other => Err(SettingsError::new(
                "driver",
                format!(
                    "this custodian implements no `{other}` driver; it has {STRIPE_DRIVER} \
                     and {LINK_DRIVER}"
                ),
            )),
        }
    }

    fn egress_hosts(&self, settings: &Value) -> Vec<String> {
        if driver_of(settings) == LINK_DRIVER {
            return LINK_HOSTS.iter().map(|host| (*host).to_owned()).collect();
        }
        settings
            .get("baseUrl")
            .and_then(Value::as_str)
            .and_then(|url| reqwest::Url::parse(url).ok())
            .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
            .into_iter()
            .collect()
    }

    fn setup(&self, account: &AccountRecord) -> Value {
        if driver_of(&account.settings) == LINK_DRIVER {
            return json!({
                "model": "static-secret",
                "artifacts": [],
                "steps": [
                    { "description": "In the Stripe Dashboard (live mode), open the Link settings \
                                      and register an OAuth confidential client for agent \
                                      payments. Register exactly one HTTPS redirect URI: the page \
                                      of the owner's application that hands the returned state \
                                      and code to this agent with payments/instruments/authorize. \
                                      Ask for the scopes payment_methods.agentic and \
                                      userinfo:read. Stripe reviews the client before it works." },
                    { "description": "Put the client id, the publishable key and that redirect URI \
                                      in [payments.link], and hand the client secret to this \
                                      agent with external/accounts/secret/set." },
                ],
            });
        }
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
            (LINK_DRIVER, Some(secret)) if secret.trim().is_empty() => Some("the secret is empty"),
            (LINK_DRIVER, Some(_)) => None,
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

    #[test]
    fn the_link_driver_reaches_only_links_hosts_and_its_setup_fits_the_schema() {
        use vti_specs::external::accounts::setup::v0_1::Response;
        let model = StaticSecret;
        assert!(
            model
                .validate_settings(&settings(LINK_DRIVER, LINK_BASE_URL))
                .is_ok()
        );
        let wrong_host = model
            .validate_settings(&settings(LINK_DRIVER, STRIPE_BASE_URL))
            .unwrap_err();
        assert_eq!(wrong_host.member, "baseUrl");
        assert_eq!(
            model.egress_hosts(&settings(LINK_DRIVER, LINK_BASE_URL)),
            ["login.link.com", "api.link.com"]
        );
        let account: AccountRecord = serde_json::from_value(json!({
            "id": "link", "label": "Link", "context": "home",
            "settings": settings(LINK_DRIVER, LINK_BASE_URL), "state": "active",
            "providerSetupRequired": true,
            "createdAt": "2026-12-18T00:00:00Z", "updatedAt": "2026-12-18T00:00:00Z",
        }))
        .unwrap();
        let setup = json!({ "setup": StaticSecret.setup(&account) });
        serde_json::from_value::<Response>(setup).expect("the setup artefacts fit the schema");
    }
}
