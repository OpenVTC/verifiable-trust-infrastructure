//! Agent payments as `AppState` holds them (feature `payments`).
//!
//! `vta-payments` is the subsystem; this module opens its keyspaces, gives it
//! the VTA's audit sink and an outbound HTTP client on the foreign-fetch
//! profile, and chooses its rails from `[payments]`.
//!
//! No real rail is configured here yet: the Stripe rail needs a restricted
//! key, and where the VTA keeps that key is not decided. With
//! `simulated = false` the tasks are served and nothing can be enrolled.

use std::sync::Arc;

use async_trait::async_trait;
use vta_payments::checkout::CheckoutProtocol;
use vta_payments::engine::EngineConfig;
use vta_payments::http::{HttpError, HttpFetch, HttpRequest, HttpResponse};
use vta_payments::model::DeploymentMode;
use vta_payments::mpp_checkout::MppCheckout;
use vta_payments::rail::Rail;
use vta_payments::service::Payments;
use vta_payments::simulated::SimulatedRail;
use vta_payments::simulated_seller::SimulatedSeller;
use vta_payments::store::PaymentStores;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

/// The largest answer read from a seller or a provider.
const MAX_BODY: usize = 1024 * 1024;

/// The payments subsystem of this VTA.
#[derive(Clone)]
pub struct PaymentsState {
    /// The `payments/*` tasks.
    pub service: Payments,
    /// The simulated seller, when `[payments] simulated = true`: a test
    /// prices an address through it.
    pub simulated_seller: Option<Arc<SimulatedSeller>>,
}

impl PaymentsState {
    /// Open the payments keyspaces through `open` (which applies the VTA's
    /// at-rest encryption) and assemble the subsystem from `[payments]`.
    pub fn build<F>(
        open: F,
        audit: vta_audit::SharedAuditSink,
        config: &crate::config::PaymentsConfig,
    ) -> Result<Self, AppError>
    where
        F: Fn(&str) -> Result<KeyspaceHandle, AppError>,
    {
        let stores = PaymentStores::open_with(open)
            .map_err(|e| AppError::Internal(format!("payments keyspaces: {e}")))?;
        let mut simulated_seller = None;
        let (rails, checkout): (Vec<Arc<dyn Rail>>, Arc<dyn CheckoutProtocol>) = if config.simulated
        {
            tracing::warn!(
                "[payments] simulated = true: the simulated rail and seller are in use. \
                     No money moves and nothing recorded is evidence of a payment. \
                     Development only."
            );
            let rail = Arc::new(SimulatedRail::new());
            let seller = Arc::new(SimulatedSeller::new(rail.clone(), chrono::Utc::now()));
            simulated_seller = Some(seller.clone());
            (vec![rail as Arc<dyn Rail>], seller)
        } else {
            // Plain MPP over HTTPS; livemode, since no test rail exists.
            (
                Vec::new(),
                Arc::new(MppCheckout::new(ForeignFetch, chrono::Utc::now, true)),
            )
        };
        let engine = EngineConfig {
            allow_unverified_sellers: config.allow_unverified_sellers,
            ..EngineConfig::default()
        };
        Ok(Self {
            simulated_seller,
            service: Payments::new(
                stores,
                rails,
                checkout,
                audit,
                Arc::new(|| uuid::Uuid::new_v4().simple().to_string()),
                DeploymentMode::Personal,
                engine,
            ),
        })
    }
}

/// Outbound HTTP for payments, on the workspace's foreign-fetch profile:
/// HTTPS to public addresses only, no redirects, no proxy, bounded time and a
/// capped body (workspace rule R1.2).
struct ForeignFetch;

#[async_trait]
impl HttpFetch for ForeignFetch {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let policy = vta_sdk::http::EndpointPolicy::public_only();
        vta_sdk::http::guard_foreign_url(&request.url, policy).map_err(|_| HttpError::Refused)?;
        let method = reqwest::Method::from_bytes(request.method.as_bytes())
            .map_err(|_| HttpError::Refused)?;
        let mut builder =
            vta_sdk::http::foreign_fetch_client_for(policy).request(method, &request.url);
        for (name, value) in &request.headers {
            builder = builder.header(name, value);
        }
        if !request.body.is_empty() {
            builder = builder.body(request.body);
        }
        // The cause can name the seller's address and is not the caller's to
        // see; the engine treats no answer as "not known".
        let response = builder.send().await.map_err(|_| HttpError::NoAnswer)?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .filter_map(|(name, value)| Some((name.to_string(), value.to_str().ok()?.to_owned())))
            .collect();
        let body = vta_sdk::http::read_body_capped(response, MAX_BODY)
            .await
            .map_err(|e| match e {
                vta_sdk::http::ForeignFetchError::BodyTooLarge { .. } => HttpError::TooLarge,
                _ => HttpError::NoAnswer,
            })?;
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}
