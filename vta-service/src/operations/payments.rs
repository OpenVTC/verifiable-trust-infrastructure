//! Agent payments as `AppState` holds them (feature `payments`).
//!
//! `vta-payments` is the subsystem; this module opens its keyspaces, gives it
//! the VTA's audit sink and an outbound HTTP client on the foreign-fetch
//! profile, and chooses its rails from `[payments]`.
//!
//! The Stripe rail runs when `[payments.stripe]` names the external account
//! holding its restricted key ([`StripeAccountRail`]), and the Link rail when
//! `[payments.link]` names the one holding its OAuth client secret
//! ([`LinkAccountRail`]). Each secret is read from its account each time the
//! rail is used and never kept in config. With no rail configured the tasks
//! are served and nothing can be enrolled.
//!
//! A seller named by its DID is paid over the `payments/seller/*` Trust Tasks
//! ([`vta_payments::trust_task_checkout`]); this module carries them
//! ([`ChannelMessenger`], answered by [`seller_loop`]), end to end only, since
//! `pay` carries a payment token. Any other target is plain MPP over HTTPS.

use std::sync::Arc;

use async_trait::async_trait;
use vta_payments::checkout::CheckoutProtocol;
use vta_payments::engine::EngineConfig;
use vta_payments::http::{HttpError, HttpFetch, HttpRequest, HttpResponse};
use vta_payments::link::{GrantRecord, LinkConfig, LinkGrants, LinkRail, PendingGrant};
use vta_payments::model::{DeploymentMode, PaymentReference};
use vta_payments::money::Currency;
use vta_payments::mpp_checkout::MppCheckout;
use vta_payments::rail::{
    CredentialRef, Cursor, EnrolOutcome, EnrolRequest, EnrolReturn, EventPage, MintOutcome,
    MintRequest, ProviderRecord, Rail, RailDescriptor, RailError, RevokeOutcome,
};
use vta_payments::service::Payments;
use vta_payments::simulated::SimulatedRail;
use vta_payments::simulated_seller::SimulatedSeller;
use vta_payments::store::PaymentStores;
use vta_payments::stripe::{StripeConfig, StripeRail};
use vta_payments::trust_task_checkout::{
    ByTarget, SellerMessageError, SellerMessenger, TrustTaskCheckout,
};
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
    /// `payments_link_grants`: where a deletion records a DID that owned
    /// instruments ([`owner_deleted`]).
    pub(crate) link_grants_ks: KeyspaceHandle,
    /// How the Link rail reaches its provider.
    #[cfg_attr(not(any(test, feature = "test-support")), allow(dead_code))]
    link_fetch: LinkFetch,
    /// The requests to sellers waiting for [`seller_loop`], taken by it once.
    seller_asks: Arc<std::sync::Mutex<Option<tokio::sync::mpsc::Receiver<SellerAsk>>>>,
}

/// How many requests to sellers may wait for [`seller_loop`]. A full queue is
/// "not sent", never a wait.
const SELLER_QUEUE: usize = 64;

/// How long one request to a seller may take, end to end. A payment makes up
/// to four (describe, quote, pay, status) while the agent's request is open,
/// so each is bounded well under a client's own timeout. Past it the answer
/// counts as lost, which after `pay` is "unknown", never a decline.
const SELLER_ASK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// One request to a seller and where its answer goes.
pub struct SellerAsk {
    seller: String,
    type_uri: String,
    payload: serde_json::Value,
    answer: tokio::sync::oneshot::Sender<Result<serde_json::Value, SellerMessageError>>,
}

/// The payments subsystem's way to a seller: requests handed to
/// [`seller_loop`], which holds the VTA's keys and transports.
#[derive(Clone)]
pub struct ChannelMessenger {
    asks: tokio::sync::mpsc::Sender<SellerAsk>,
}

#[async_trait]
impl SellerMessenger for ChannelMessenger {
    async fn ask(
        &self,
        seller: &str,
        type_uri: &str,
        payload: serde_json::Value,
    ) -> Result<serde_json::Value, SellerMessageError> {
        let (answer, answered) = tokio::sync::oneshot::channel();
        self.asks
            .try_send(SellerAsk {
                seller: seller.to_owned(),
                type_uri: type_uri.to_owned(),
                payload,
                answer,
            })
            .map_err(|_| SellerMessageError::NotSent)?;
        // Taken and dropped unanswered, or not answered in time: it may have
        // been sent.
        match tokio::time::timeout(SELLER_ASK_TIMEOUT, answered).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(_)) | Err(_) => Err(SellerMessageError::NoAnswer),
        }
    }
}

impl PaymentsState {
    /// Open the payments keyspaces through `open` (which applies the VTA's
    /// at-rest encryption) and assemble the subsystem from `[payments]`.
    pub fn build<F>(
        open: F,
        audit: vta_audit::SharedAuditSink,
        config: &crate::config::PaymentsConfig,
        keys: StripeKeySource,
    ) -> Result<Self, AppError>
    where
        F: Fn(&str) -> Result<KeyspaceHandle, AppError>,
    {
        let directory = Arc::new(VtaDirectory {
            contexts: open(crate::keyspaces::CONTEXTS)?,
            acl: open(crate::keyspaces::ACL)?,
        });
        // Opened even with no Link rail, so the keyspace exists for the
        // backup census and a restore.
        let link_grants = open(crate::keyspaces::PAYMENTS_LINK_GRANTS)?;
        let stores = PaymentStores::open_with(open)
            .map_err(|e| AppError::Internal(format!("payments keyspaces: {e}")))?;
        let mut simulated_seller = None;
        let link_fetch = LinkFetch::default();
        let (asks, seller_asks) = tokio::sync::mpsc::channel(SELLER_QUEUE);
        let (rails, checkout): (Vec<Arc<dyn Rail>>, Arc<dyn CheckoutProtocol>) = if config.simulated
        {
            tracing::warn!(
                "[payments] simulated = true: the simulated rail and seller are in use. \
                     No money moves and nothing recorded is evidence of a payment. \
                     Development only."
            );
            let rail = Arc::new(SimulatedRail::new());
            let seller = Arc::new(SimulatedSeller::new(rail.clone(), crate::clock::now()));
            simulated_seller = Some(seller.clone());
            // A seller's DID still goes over the seller Trust Tasks.
            let checkout = ByTarget::new(
                Arc::new(TrustTaskCheckout::new(ChannelMessenger { asks })),
                seller,
            );
            (
                vec![rail as Arc<dyn Rail>],
                Arc::new(checkout) as Arc<dyn CheckoutProtocol>,
            )
        } else {
            let mut rails: Vec<Arc<dyn Rail>> = Vec::new();
            if let Some(stripe) = &config.stripe {
                rails.push(Arc::new(StripeAccountRail::new(stripe, keys.clone())?));
            }
            if let Some(link) = &config.link {
                let grants = KeyspaceLinkGrants {
                    ks: link_grants.clone(),
                };
                rails.push(Arc::new(LinkAccountRail::new(
                    link,
                    keys,
                    link_fetch.clone(),
                    grants,
                )?));
            }
            // Plain MPP over HTTPS, in the mode the rails run in: a seller's
            // challenge for the other mode is refused. Live unless the rails'
            // `test_mode` says otherwise, and every rail must say the same.
            let modes: Vec<bool> = config
                .stripe
                .iter()
                .map(|stripe| stripe.test_mode)
                .chain(config.link.iter().map(|link| link.test_mode))
                .collect();
            if modes.windows(2).any(|pair| pair[0] != pair[1]) {
                return Err(AppError::Config(
                    "[payments.stripe] test_mode and [payments.link] test_mode must agree".into(),
                ));
            }
            let test_mode = modes.first().copied().unwrap_or(false);
            if test_mode {
                tracing::warn!(
                    "[payments] test_mode = true: only provider test modes and \
                     sellers in test mode are used. No money moves."
                );
            }
            // A seller's DID: the seller Trust Tasks; anything else: MPP.
            let checkout = ByTarget::new(
                Arc::new(TrustTaskCheckout::new(ChannelMessenger { asks })),
                Arc::new(MppCheckout::new(
                    ForeignFetch,
                    crate::clock::now,
                    !test_mode,
                )),
            );
            (rails, Arc::new(checkout) as Arc<dyn CheckoutProtocol>)
        };
        let engine = EngineConfig {
            allow_unverified_sellers: config.allow_unverified_sellers,
            ..EngineConfig::default()
        };
        Ok(Self {
            simulated_seller,
            link_grants_ks: link_grants,
            link_fetch,
            seller_asks: Arc::new(std::sync::Mutex::new(Some(seller_asks))),
            service: Payments::new(
                stores,
                rails,
                checkout,
                audit,
                Arc::new(|| uuid::Uuid::new_v4().simple().to_string()),
                DeploymentMode::Personal,
                engine,
                directory,
            ),
        })
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PaymentsState {
    /// Answer every request of the Link rail with `provider` from now on: a
    /// test never reaches the real one.
    pub fn stand_in_for_link(&self, provider: Arc<dyn HttpFetch>) {
        self.link_fetch.stand_in(provider);
    }

    /// Age every authorization still waiting past its lifetime, as time would.
    pub async fn lapse_links_for_test(&self) -> Result<(), RailError> {
        let rows = self
            .link_grants_ks
            .prefix_iter_raw(b"state:".to_vec())
            .await
            .map_err(unavailable)?;
        for (key, raw) in rows {
            let mut row = LinkStateRow::from_bytes(&raw)?;
            row.started_at = crate::clock::sub(crate::clock::now(), LINK_AUTHORIZATION_TTL);
            self.link_grants_ks
                .insert_raw(key, std::mem::take(&mut *row.to_bytes()?))
                .await
                .map_err(unavailable)?;
        }
        Ok(())
    }
}

/// The VTA's contexts and access list, as the payments subsystem asks about
/// them before an instrument pays.
struct VtaDirectory {
    contexts: KeyspaceHandle,
    acl: KeyspaceHandle,
}

#[async_trait]
impl vta_payments::service::Directory for VtaDirectory {
    async fn context_created_at(
        &self,
        path: &str,
    ) -> Result<Option<std::time::SystemTime>, vta_payments::service::DirectoryError> {
        let context = vta_support::contexts::get_context(&self.contexts, path)
            .await
            .map_err(|_| vta_payments::service::DirectoryError)?;
        Ok(context.map(|context| context.created_at))
    }

    async fn entry_made_at(
        &self,
        did: &str,
    ) -> Result<Option<std::time::SystemTime>, vta_payments::service::DirectoryError> {
        // An entry that is live: one that has expired holds nothing.
        let entry = vti_common::acl::get_acl_entry(&self.acl, did)
            .await
            .map_err(|_| vta_payments::service::DirectoryError)?;
        let now = crate::clock::now_secs_u64();
        Ok(entry
            .filter(|entry| !entry.is_expired(now))
            .and_then(|entry| crate::clock::from_unix_secs(i64::try_from(entry.created_at).ok()?)))
    }

    async fn administrators_of(
        &self,
        context: Option<&str>,
    ) -> Result<Vec<String>, vta_payments::service::DirectoryError> {
        let entries = vti_common::acl::list_acl_entries(&self.acl)
            .await
            .map_err(|_| vta_payments::service::DirectoryError)?;
        let now = crate::clock::now_secs_u64();
        Ok(entries
            .into_iter()
            .filter(|entry| entry.role == vti_common::acl::Role::Admin && !entry.is_expired(now))
            // Through the act scope, never the context list's emptiness.
            .filter(|entry| match (entry.act_scope(), context) {
                (vta_sdk::acl::ActScope::All, _) => true,
                (vta_sdk::acl::ActScope::Contexts(_), Some(context)) => entry.can_act_in(context),
                _ => false,
            })
            .map(|entry| entry.did)
            .collect())
    }
}

/// Where the Stripe rail reads its restricted key: the external-accounts
/// keyspaces and the key engine that unwraps an account's secret.
#[derive(Clone)]
pub struct StripeKeySource {
    /// `external_accounts`.
    pub accounts: KeyspaceHandle,
    /// `external_secrets`.
    pub secrets: KeyspaceHandle,
    /// `keys`.
    pub keys: KeyspaceHandle,
    /// The node's key engine.
    pub engine: Arc<crate::keys::engine::KeyEngine>,
}

/// The Stripe rail, with its key held as an external account's secret.
///
/// Each use reads the account: it must be active, of the `static-secret`
/// model with the Stripe driver, and hold a secret. Anything else is the
/// rail being unavailable, which the engine treats as "try later", never as
/// a refusal. The built rail is kept for as long as the same secret is set,
/// so it remembers the tokens it issued.
pub struct StripeAccountRail {
    source: StripeKeySource,
    context: String,
    account: String,
    enrol_return_url: String,
    currencies: Vec<Currency>,
    test_mode: bool,
    built: tokio::sync::Mutex<Option<(String, Arc<StripeRail<ForeignFetch>>)>>,
}

impl StripeAccountRail {
    fn new(
        config: &crate::config::StripePaymentsConfig,
        source: StripeKeySource,
    ) -> Result<Self, AppError> {
        let invalid = |what: &str| AppError::Config(format!("[payments.stripe] {what}"));
        if !config.enrol_return_url.starts_with("https://") {
            return Err(invalid("enrol_return_url must be an https URL"));
        }
        let currencies = config
            .currencies
            .iter()
            .map(|code| Currency::new(code))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid("currencies must be ISO 4217 codes"))?;
        if currencies.is_empty() {
            return Err(invalid("currencies must name at least one"));
        }
        Ok(Self {
            source,
            context: config.context.clone(),
            account: config.account.clone(),
            enrol_return_url: config.enrol_return_url.clone(),
            currencies,
            test_mode: config.test_mode,
            built: tokio::sync::Mutex::new(None),
        })
    }

    /// The rail under the key the account holds now.
    async fn rail(&self) -> Result<Arc<StripeRail<ForeignFetch>>, RailError> {
        self.rail_or_why().await.map_err(|why| {
            tracing::warn!(
                context = %self.context, account = %self.account, why,
                "the Stripe rail is unavailable"
            );
            RailError::Unavailable
        })
    }

    /// [`rail`](Self::rail), or why there is none. The reason never names
    /// the key or the account.
    async fn rail_or_why(&self) -> Result<Arc<StripeRail<ForeignFetch>>, &'static str> {
        use vta_external::model::AccountState;
        use vta_external::static_secret::{STRIPE_DRIVER, driver_of};

        let unavailable = |why: &'static str| why;
        let record = vta_external::store::get(&self.source.accounts, &self.context, &self.account)
            .await
            .map_err(|_| unavailable("the external account could not be read"))?
            .ok_or_else(|| unavailable("no such external account"))?;
        if record.state != AccountState::Active {
            return Err(unavailable("the external account is not active"));
        }
        if record.model() != "static-secret" || driver_of(&record.settings) != STRIPE_DRIVER {
            return Err(unavailable(
                "the external account is not a Stripe key account",
            ));
        }
        let info = record
            .secret
            .as_ref()
            .ok_or_else(|| unavailable("the external account's secret has not been set"))?;

        // Held across the unwrap so two first uses build one rail.
        let mut built = self.built.lock().await;
        if let Some((fingerprint, rail)) = built.as_ref()
            && *fingerprint == info.fingerprint
        {
            return Ok(rail.clone());
        }
        let key = vta_external::store::load_secret(
            &self.source.secrets,
            &self.source.keys,
            &self.source.engine,
            &record.context,
            &record.id,
            info.seed_id,
        )
        .await
        .map_err(|_| unavailable("the secret could not be unwrapped"))?
        .ok_or_else(|| unavailable("the external account's secret has not been set"))?;
        let rail = StripeRail::new(
            ForeignFetch,
            StripeConfig {
                restricted_key: key,
                enrol_return_url: self.enrol_return_url.clone(),
                currencies: self.currencies.clone(),
            },
        )
        // Not a restricted key. The reason never names the key.
        .map_err(|_| unavailable("the secret is not a Stripe restricted key"))?;
        // The key and the setting must agree: a test key never runs a VTA
        // set for live mode, and a live key never one set for test mode.
        if rail.livemode() == self.test_mode {
            return Err(unavailable(if self.test_mode {
                "test_mode is on and the key is a live-mode key"
            } else {
                "the key is a test-mode key and test_mode is off"
            }));
        }
        let rail = Arc::new(rail);
        *built = Some((info.fingerprint.clone(), rail.clone()));
        Ok(rail)
    }
}

#[async_trait]
impl Rail for StripeAccountRail {
    fn describe(&self) -> RailDescriptor {
        vta_payments::stripe::descriptor(&self.currencies)
    }

    async fn status(&self) -> vta_payments::rail::RailStatus {
        let why = self.rail_or_why().await.err();
        vta_payments::rail::RailStatus {
            ready: why.is_none(),
            detail: why,
            test_mode: Some(self.test_mode),
        }
    }

    async fn enrol(&self, request: EnrolRequest) -> Result<EnrolOutcome, RailError> {
        self.rail().await?.enrol(request).await
    }

    async fn mint(&self, request: MintRequest) -> Result<MintOutcome, RailError> {
        self.rail().await?.mint(request).await
    }

    async fn revoke(&self, credential: &CredentialRef) -> Result<RevokeOutcome, RailError> {
        self.rail().await?.revoke(credential).await
    }

    async fn lookup(&self, key: &PaymentReference) -> Result<Option<ProviderRecord>, RailError> {
        self.rail().await?.lookup(key).await
    }

    async fn lookup_request(
        &self,
        request: &MintRequest,
    ) -> Result<Option<ProviderRecord>, RailError> {
        self.rail().await?.lookup_request(request).await
    }

    async fn events(&self, since: Cursor) -> Result<EventPage, RailError> {
        self.rail().await?.events(since).await
    }
}

/// How long an owner has to finish a Link authorization. Link wants the code
/// exchanged within ten minutes of its issue; the owner also needs time to
/// sign in.
const LINK_AUTHORIZATION_TTL: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// An authorization started and not yet finished (`state:<state>`). Its
/// PKCE verifier is a secret, so the row derives nothing: it is written and
/// read by hand ([`LinkStateRow::to_bytes`]), in wiped buffers.
struct LinkStateRow {
    enrolment: String,
    owner: String,
    verifier: zeroize::Zeroizing<String>,
    /// The redirect address it was started with. Absent only from a row
    /// written before addresses were a list: such an authorization is not
    /// used, and the owner is given a new one.
    redirect_uri: Option<String>,
    started_at: std::time::SystemTime,
}

/// A finished link (`grant:<enrolment>`). Its refresh token is a secret, so
/// the row derives nothing, as [`LinkStateRow`].
struct LinkGrantRow {
    owner: String,
    refresh_token: zeroize::Zeroizing<String>,
}

/// The string member `name` of a stored row.
fn member(row: &serde_json::Value, name: &str) -> Result<String, RailError> {
    row.get(name)
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| unavailable(format!("a Link grants row has no `{name}`")))
}

fn to_bytes(row: serde_json::Value) -> Result<zeroize::Zeroizing<Vec<u8>>, RailError> {
    serde_json::to_vec(&row)
        .map(zeroize::Zeroizing::new)
        .map_err(unavailable)
}

impl LinkStateRow {
    fn to_bytes(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, RailError> {
        to_bytes(serde_json::json!({
            "enrolment": self.enrolment,
            "owner": self.owner,
            "verifier": self.verifier.as_str(),
            "redirectUri": self.redirect_uri,
            "startedAt": crate::clock::rfc3339(self.started_at),
        }))
    }

    fn from_bytes(raw: &[u8]) -> Result<Self, RailError> {
        let row: serde_json::Value = serde_json::from_slice(raw).map_err(unavailable)?;
        Ok(Self {
            enrolment: member(&row, "enrolment")?,
            owner: member(&row, "owner")?,
            verifier: zeroize::Zeroizing::new(member(&row, "verifier")?),
            redirect_uri: row["redirectUri"].as_str().map(str::to_owned),
            started_at: crate::clock::parse(&member(&row, "startedAt")?)
                .ok_or_else(|| unavailable("a Link authorization's start is not an instant"))?,
        })
    }

    fn into_pending(self) -> Option<PendingGrant> {
        Some(PendingGrant {
            redirect_uri: self.redirect_uri?,
            enrolment: self.enrolment,
            owner: self.owner,
            verifier: self.verifier,
        })
    }
}

impl LinkGrantRow {
    fn to_bytes(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, RailError> {
        to_bytes(serde_json::json!({
            "owner": self.owner,
            "refreshToken": self.refresh_token.as_str(),
        }))
    }

    fn from_bytes(raw: &[u8]) -> Result<Self, RailError> {
        let row: serde_json::Value = serde_json::from_slice(raw).map_err(unavailable)?;
        Ok(Self {
            owner: member(&row, "owner")?,
            refresh_token: zeroize::Zeroizing::new(member(&row, "refreshToken")?),
        })
    }
}

/// Owners' Link authorizations, in `payments_link_grants` (sealed, never
/// backed up). No row's `Debug` is printed: two hold secrets.
#[derive(Clone)]
struct KeyspaceLinkGrants {
    ks: KeyspaceHandle,
}

fn unavailable<E: std::fmt::Display>(error: E) -> RailError {
    tracing::warn!(%error, "the Link grants could not be read or written");
    RailError::Unavailable
}

impl KeyspaceLinkGrants {
    async fn state(&self, state: &str) -> Result<Option<LinkStateRow>, RailError> {
        let raw = self
            .ks
            .get_raw(format!("state:{state}"))
            .await
            .map_err(unavailable)?
            .map(zeroize::Zeroizing::new);
        let row = raw.map(|raw| LinkStateRow::from_bytes(&raw)).transpose()?;
        // A lapsed authorization is no authorization.
        Ok(row.filter(|row| {
            crate::clock::since(crate::clock::now(), row.started_at) < LINK_AUTHORIZATION_TTL
        }))
    }
}

#[async_trait]
impl LinkGrants for KeyspaceLinkGrants {
    async fn begin(&self, state: &str, pending: PendingGrant) -> Result<(), RailError> {
        // A new authorization replaces the enrolment's earlier one.
        let earlier: Option<String> = self
            .ks
            .get(format!("enrol:{}", pending.enrolment))
            .await
            .map_err(unavailable)?;
        if let Some(earlier) = earlier {
            self.ks
                .remove(format!("state:{earlier}"))
                .await
                .map_err(unavailable)?;
        }
        let row = LinkStateRow {
            enrolment: pending.enrolment.clone(),
            owner: pending.owner,
            verifier: pending.verifier,
            redirect_uri: Some(pending.redirect_uri),
            started_at: crate::clock::now(),
        };
        self.ks
            .insert_raw(
                format!("state:{state}"),
                std::mem::take(&mut *row.to_bytes()?),
            )
            .await
            .map_err(unavailable)?;
        self.ks
            .insert(format!("enrol:{}", pending.enrolment), &state.to_owned())
            .await
            .map_err(unavailable)
    }

    async fn pending_for(
        &self,
        enrolment: &str,
    ) -> Result<Option<(String, PendingGrant)>, RailError> {
        let state: Option<String> = self
            .ks
            .get(format!("enrol:{enrolment}"))
            .await
            .map_err(unavailable)?;
        let Some(state) = state else {
            return Ok(None);
        };
        Ok(self
            .state(&state)
            .await?
            .filter(|row| row.enrolment == enrolment)
            .and_then(|row| Some((state, row.into_pending()?))))
    }

    async fn take_pending(&self, state: &str) -> Result<Option<PendingGrant>, RailError> {
        // Taken in one step, so two hand-ins of one state exchange once.
        let raw = self
            .ks
            .take_raw(format!("state:{state}"))
            .await
            .map_err(unavailable)?;
        let Some(raw) = raw.map(zeroize::Zeroizing::new) else {
            return Ok(None);
        };
        let row = LinkStateRow::from_bytes(&raw)?;
        self.ks
            .remove(format!("enrol:{}", row.enrolment))
            .await
            .map_err(unavailable)?;
        if crate::clock::since(crate::clock::now(), row.started_at) >= LINK_AUTHORIZATION_TTL {
            return Ok(None);
        }
        Ok(row.into_pending())
    }

    async fn grant(&self, grant: &str) -> Result<Option<GrantRecord>, RailError> {
        let raw = self
            .ks
            .get_raw(format!("grant:{grant}"))
            .await
            .map_err(unavailable)?
            .map(zeroize::Zeroizing::new);
        let Some(raw) = raw else {
            return Ok(None);
        };
        let row = LinkGrantRow::from_bytes(&raw)?;
        Ok(Some(GrantRecord {
            owner: row.owner,
            refresh_token: row.refresh_token,
        }))
    }

    async fn put_grant(&self, grant: &str, record: GrantRecord) -> Result<(), RailError> {
        let row = LinkGrantRow {
            owner: record.owner,
            refresh_token: record.refresh_token,
        };
        self.ks
            .insert_raw(
                format!("grant:{grant}"),
                std::mem::take(&mut *row.to_bytes()?),
            )
            .await
            .map_err(unavailable)
    }

    async fn forget(&self, grant: &str) -> Result<(), RailError> {
        if let Some((state, _)) = self.pending_for(grant).await? {
            self.take_pending(&state).await?;
        }
        self.ks
            .remove(format!("grant:{grant}"))
            .await
            .map_err(unavailable)
    }
}

/// The Link rail, with the OAuth client secret held as an external
/// account's secret, read the way [`StripeAccountRail`] reads its key.
pub struct LinkAccountRail {
    source: StripeKeySource,
    fetch: LinkFetch,
    grants: KeyspaceLinkGrants,
    context: String,
    account: String,
    client_id: String,
    publishable_key: String,
    redirect_uris: Vec<String>,
    currencies: Vec<Currency>,
    owner_countries: Vec<String>,
    test_mode: bool,
    built: tokio::sync::Mutex<Option<(String, Arc<LinkRail<LinkFetch, KeyspaceLinkGrants>>)>>,
}

impl LinkAccountRail {
    fn new(
        config: &crate::config::LinkPaymentsConfig,
        source: StripeKeySource,
        fetch: LinkFetch,
        grants: KeyspaceLinkGrants,
    ) -> Result<Self, AppError> {
        let invalid = |what: &str| AppError::Config(format!("[payments.link] {what}"));
        if !vta_payments::link::redirects_ok(&config.redirect_uris) {
            return Err(invalid(
                "redirect_uris must list at least one address, each an https URL of at most 512 \
                 characters with no fragment",
            ));
        }
        if config.client_id.is_empty() {
            return Err(invalid("client_id must be set"));
        }
        if !(config.publishable_key.starts_with("pk_live_")
            || config.publishable_key.starts_with("pk_test_"))
        {
            return Err(invalid("publishable_key must be a Stripe publishable key"));
        }
        let currencies = config
            .currencies
            .iter()
            .map(|code| Currency::new(code))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid("currencies must be ISO 4217 codes"))?;
        if currencies.is_empty() {
            return Err(invalid("currencies must name at least one"));
        }
        let countries_ok = !config.owner_countries.is_empty()
            && config
                .owner_countries
                .iter()
                .all(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()));
        if !countries_ok {
            return Err(invalid(
                "owner_countries must name at least one ISO 3166-1 alpha-2 code, in capitals",
            ));
        }
        Ok(Self {
            source,
            fetch,
            grants,
            context: config.context.clone(),
            account: config.account.clone(),
            client_id: config.client_id.clone(),
            publishable_key: config.publishable_key.clone(),
            redirect_uris: config.redirect_uris.clone(),
            currencies,
            owner_countries: config.owner_countries.clone(),
            test_mode: config.test_mode,
            built: tokio::sync::Mutex::new(None),
        })
    }

    async fn rail(&self) -> Result<Arc<LinkRail<LinkFetch, KeyspaceLinkGrants>>, RailError> {
        self.rail_or_why().await.map_err(|why| {
            tracing::warn!(
                context = %self.context, account = %self.account, why,
                "the Link rail is unavailable"
            );
            RailError::Unavailable
        })
    }

    /// The rail under the client secret the account holds now, or why there
    /// is none. The reason never names the secret or the account.
    async fn rail_or_why(
        &self,
    ) -> Result<Arc<LinkRail<LinkFetch, KeyspaceLinkGrants>>, &'static str> {
        use vta_external::model::AccountState;
        use vta_external::static_secret::{LINK_DRIVER, driver_of};

        let record = vta_external::store::get(&self.source.accounts, &self.context, &self.account)
            .await
            .map_err(|_| "the external account could not be read")?
            .ok_or("no such external account")?;
        if record.state != AccountState::Active {
            return Err("the external account is not active");
        }
        if record.model() != "static-secret" || driver_of(&record.settings) != LINK_DRIVER {
            return Err("the external account is not a Link OAuth client account");
        }
        let info = record
            .secret
            .as_ref()
            .ok_or("the external account's secret has not been set")?;
        // Held across the unwrap so two first uses build one rail.
        let mut built = self.built.lock().await;
        if let Some((fingerprint, rail)) = built.as_ref()
            && *fingerprint == info.fingerprint
        {
            return Ok(rail.clone());
        }
        let secret = vta_external::store::load_secret(
            &self.source.secrets,
            &self.source.keys,
            &self.source.engine,
            &record.context,
            &record.id,
            info.seed_id,
        )
        .await
        .map_err(|_| "the secret could not be unwrapped")?
        .ok_or("the external account's secret has not been set")?;
        let rail = LinkRail::new(
            self.fetch.clone(),
            self.grants.clone(),
            LinkConfig {
                client_id: self.client_id.clone(),
                client_secret: secret,
                publishable_key: self.publishable_key.clone(),
                redirect_uris: self.redirect_uris.clone(),
                currencies: self.currencies.clone(),
                owner_countries: self.owner_countries.clone(),
                test_mode: self.test_mode,
            },
        )
        .map_err(|_| "the client secret is empty")?;
        let rail = Arc::new(rail);
        *built = Some((info.fingerprint.clone(), rail.clone()));
        Ok(rail)
    }
}

#[async_trait]
impl Rail for LinkAccountRail {
    fn describe(&self) -> RailDescriptor {
        vta_payments::link::descriptor(&self.currencies)
    }

    async fn status(&self) -> vta_payments::rail::RailStatus {
        let why = self.rail_or_why().await.err();
        vta_payments::rail::RailStatus {
            ready: why.is_none(),
            detail: why,
            test_mode: Some(self.test_mode),
        }
    }

    /// From the settings, so an address is refused whether or not the
    /// client secret is set.
    fn enrolment_redirect(&self, asked: Option<&str>) -> Result<Option<String>, RailError> {
        vta_payments::link::choose_redirect(&self.redirect_uris, asked).map(Some)
    }

    async fn enrol(&self, request: EnrolRequest) -> Result<EnrolOutcome, RailError> {
        self.rail().await?.enrol(request).await
    }

    async fn finish_enrolment(&self, enrolment: EnrolReturn) -> Result<(), RailError> {
        self.rail().await?.finish_enrolment(enrolment).await
    }

    async fn forget_enrolment(&self, idempotency_key: &str) -> Result<(), RailError> {
        self.rail().await?.forget_enrolment(idempotency_key).await
    }

    async fn mint(&self, request: MintRequest) -> Result<MintOutcome, RailError> {
        self.rail().await?.mint(request).await
    }

    async fn revoke(&self, credential: &CredentialRef) -> Result<RevokeOutcome, RailError> {
        self.rail().await?.revoke(credential).await
    }

    async fn lookup(&self, key: &PaymentReference) -> Result<Option<ProviderRecord>, RailError> {
        self.rail().await?.lookup(key).await
    }

    async fn lookup_request(
        &self,
        request: &MintRequest,
    ) -> Result<Option<ProviderRecord>, RailError> {
        self.rail().await?.lookup_request(request).await
    }

    async fn events(&self, since: Cursor) -> Result<EventPage, RailError> {
        self.rail().await?.events(since).await
    }
}

/// Outbound HTTP for payments, on the workspace's foreign-fetch profile:
/// HTTPS to public addresses only, no redirects, no proxy, bounded time and a
/// capped body (workspace rule R1.2).
struct ForeignFetch;

/// How the Link rail reaches its provider: [`ForeignFetch`]. A test (the
/// `test-support` feature, never a release build) may stand a provider in,
/// since the rail takes no address from its settings.
#[derive(Clone, Default)]
pub struct LinkFetch {
    #[cfg(any(test, feature = "test-support"))]
    stand_in: Arc<std::sync::OnceLock<Arc<dyn HttpFetch>>>,
}

impl LinkFetch {
    /// Answers every request of the Link rail with `provider`, from now on.
    #[cfg(any(test, feature = "test-support"))]
    pub fn stand_in(&self, provider: Arc<dyn HttpFetch>) {
        assert!(
            self.stand_in.set(provider).is_ok(),
            "a provider stands in already"
        );
    }
}

#[async_trait]
impl HttpFetch for LinkFetch {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(provider) = self.stand_in.get() {
            return provider.send(request).await;
        }
        ForeignFetch.send(request).await
    }
}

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

/// Carry `from`'s instruments and mandates to `to` after a key rotation or a
/// hand-off rollover the access list has already made, beside the collection
/// claims and the key namespace. Best effort like those: a failure is logged
/// with `security_alert`, since the successor then owns nothing until the
/// rotation is repeated or the owner enrols again.
pub async fn carry_identity(state: &crate::server::AppState, from: &str, to: &str) {
    match state
        .payments
        .service
        .carry_identity(from, to, crate::clock::now())
        .await
    {
        Ok(0) => {}
        Ok(moved) => tracing::info!(moved, "payments carried across a key rotation"),
        Err(error) => tracing::error!(
            %error, security_alert = true,
            "payments could not be carried across a key rotation"
        ),
    }
}

/// The head of a deleted owner's row in `payments_link_grants`.
const GONE: &str = "gone:";

/// How long a deleted owner is remembered at least, once nothing is left to
/// end. Longer than an authorization may wait ([`LINK_AUTHORIZATION_TTL`]), so
/// one being exchanged as the DID was deleted is found and ended too.
const GONE_KEPT: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// How often [`link_loop`] looks for deleted owners.
const LINK_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// How long [`link_loop`] waits after a provider did not end a link.
const LINK_SWEEP_BACKOFF: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// Records that this VTA deleted `did`, so that [`link_loop`] ends every
/// account link its owner made at a payment provider. Written to the store
/// rather than acted on, because a deletion may run where no provider can be
/// reached (the offline CLI) or while one is down.
pub(crate) async fn owner_deleted(link_grants: &KeyspaceHandle, did: &str) -> Result<(), AppError> {
    let now = crate::clock::rfc3339(crate::clock::now());
    link_grants.insert(format!("{GONE}{did}"), &now).await
}

/// One pass over the deleted owners: ends their account links at the
/// providers, and forgets an owner once none is left. Answers how many
/// instruments still wait on a provider.
pub(crate) async fn end_deleted_owners_links(
    payments: &PaymentsState,
    now: std::time::SystemTime,
) -> Result<usize, AppError> {
    let rows = payments
        .link_grants_ks
        .prefix_iter_raw(GONE.as_bytes().to_vec())
        .await?;
    let mut waiting = 0;
    for (key, _) in rows {
        let Some(did) = std::str::from_utf8(&key)
            .ok()
            .and_then(|key| key.strip_prefix(GONE))
        else {
            continue;
        };
        let ended = match payments.service.end_links_of(did, now).await {
            Ok(ended) => ended,
            Err(error) => {
                tracing::warn!(%error, did, "a deleted owner's account links were not ended");
                waiting += 1;
                continue;
            }
        };
        if ended.ended > 0 {
            tracing::info!(
                did,
                ended = ended.ended,
                "ended a deleted owner's account links"
            );
        }
        waiting += ended.waiting;
        let since: Option<String> = payments.link_grants_ks.get(key.clone()).await?;
        // A row whose time does not read is kept no longer than its work.
        let old = since
            .as_deref()
            .and_then(crate::clock::parse)
            .is_none_or(|since| crate::clock::since(now, since) >= GONE_KEPT);
        if ended.waiting == 0 && old {
            payments.link_grants_ks.remove(key).await?;
        }
    }
    Ok(waiting)
}

/// Ends deleted owners' account links for the life of the process. Spawned
/// once at startup, beside [`sweep_loop`], and ended at shutdown. Its first
/// pass takes up what an offline deletion or an earlier process left.
pub async fn link_loop(state: crate::server::AppState) {
    loop {
        let wait = match end_deleted_owners_links(&state.payments, crate::clock::now()).await {
            Ok(0) => LINK_SWEEP_INTERVAL,
            Ok(waiting) => {
                tracing::warn!(
                    waiting,
                    "account links of deleted owners are still live at their provider"
                );
                LINK_SWEEP_BACKOFF
            }
            Err(error) => {
                tracing::warn!(%error, "deleted owners' account links could not be read");
                LINK_SWEEP_BACKOFF
            }
        };
        tokio::time::sleep(wait).await;
    }
}

/// How often [`sweep_loop`] makes a retention pass. The specification asks
/// for at least one a day.
const RETENTION_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(6 * 60 * 60);

/// Carries the payments subsystem's requests to sellers for as long as the
/// VTA runs. Started once, beside [`sweep_loop`]; a second start finds the
/// queue taken and returns.
pub async fn seller_loop(state: crate::server::AppState) {
    let taken = state
        .payments
        .seller_asks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    let Some(mut asks) = taken else {
        return;
    };
    while let Some(ask) = asks.recv().await {
        let state = state.clone();
        tokio::spawn(async move {
            let answer = ask_seller(&state, &ask.seller, &ask.type_uri, ask.payload).await;
            let _ = ask.answer.send(answer);
        });
    }
}

/// One signed request to `seller` and its answer, read only from a reply the
/// seller signed on this request's thread.
async fn ask_seller(
    state: &crate::server::AppState,
    seller: &str,
    type_uri: &str,
    payload: serde_json::Value,
) -> Result<serde_json::Value, SellerMessageError> {
    use crate::operations::outbound::{Outbound, ReplyTrust, SendFailure};
    let Some(resolver) = state.did_resolver.as_ref() else {
        return Err(SellerMessageError::NotSent);
    };
    let Some(vta_did) = state.config.read().await.vta_did.clone() else {
        return Err(SellerMessageError::NotSent);
    };
    let id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let mut doc = serde_json::json!({
        "id": id,
        "type": type_uri,
        "issuer": vta_did,
        "recipient": seller,
        "issuedAt": crate::clock::rfc3339_secs(crate::clock::now()),
        // Its own thread: a seller that echoes `threadId` and one that
        // threads to the request's `id` answer on the same value.
        "threadId": id,
        "payload": payload,
    });
    if !crate::trust_tasks::sign_outbound_request(state, &mut doc).await {
        return Err(SellerMessageError::NotSent);
    }
    #[cfg(test)]
    if let Some(reply) = test_seam::answer(seller, &doc) {
        return reply.map_or(Err(SellerMessageError::NoAnswer), |reply| {
            read_seller_reply(&reply, &id, type_uri)
        });
    }
    // `pay` carries a payment token: encrypted to the seller's DID, never TLS
    // to a host.
    let out = Outbound::from_app_state(state, resolver).end_to_end_only();
    let reply = match out
        .send_once(seller, doc, ReplyTrust::SignedByRecipient)
        .await
    {
        Ok(reply) => reply,
        Err(SendFailure::NotSent(error)) => {
            tracing::warn!(%error, seller, "a request to a seller was not sent");
            return Err(SellerMessageError::NotSent);
        }
        Err(SendFailure::MaybeSent(error)) => {
            tracing::warn!(%error, seller, "a seller's answer did not come back or did not hold");
            return Err(SellerMessageError::NoAnswer);
        }
    };
    read_seller_reply(&reply, &id, type_uri)
}

/// Stands in for a seller in tests: what would have been sent over TSP or
/// DIDComm is answered by a function, after it was built and signed.
#[cfg(test)]
pub(crate) mod test_seam {
    use serde_json::Value;
    use std::collections::HashMap;
    use std::sync::{Arc, LazyLock, Mutex};

    type Answer = Arc<dyn Fn(&Value) -> Result<Value, ()> + Send + Sync>;

    static SELLERS: LazyLock<Mutex<HashMap<String, Answer>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    /// Stand in for `seller`: `answer` answers each signed request sent to
    /// it with the reply document, or `Err` for an answer that never came.
    pub(crate) fn stand_in(
        seller: &str,
        answer: impl Fn(&Value) -> Result<Value, ()> + Send + Sync + 'static,
    ) {
        SELLERS
            .lock()
            .unwrap()
            .insert(seller.to_owned(), Arc::new(answer));
    }

    pub(super) fn answer(seller: &str, request: &Value) -> Option<Result<Value, ()>> {
        let answer = SELLERS.lock().unwrap().get(seller).cloned()?;
        Some(answer(request))
    }
}

/// The answer in a seller's verified reply to request `id` of `type_uri`.
fn read_seller_reply(
    reply: &serde_json::Value,
    id: &str,
    type_uri: &str,
) -> Result<serde_json::Value, SellerMessageError> {
    use serde_json::Value;
    if reply.get("threadId").and_then(Value::as_str) != Some(id) {
        return Err(SellerMessageError::NoAnswer);
    }
    let kind = reply
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if kind == format!("{type_uri}#response") {
        return reply
            .get("payload")
            .cloned()
            .ok_or(SellerMessageError::NoAnswer);
    }
    if kind.starts_with("https://trusttasks.org/spec/trust-task-error/") {
        // Only a code's shape is kept: it is matched, and may be shown.
        let code = reply
            .pointer("/payload/code")
            .and_then(Value::as_str)
            .filter(|code| {
                code.len() <= 128
                    && code
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b':' || b == b'-' || b == b'.')
            })
            .unwrap_or("unknown");
        return Err(SellerMessageError::Refused {
            code: code.to_owned(),
        });
    }
    Err(SellerMessageError::NoAnswer)
}

/// Make a retention pass every [`RETENTION_SWEEP_INTERVAL`] for the life of
/// the process: receipt documents past their instrument's retention are
/// removed (`payments/retention/set`). Spawned once at startup, off the
/// startup path, and ended at shutdown (`server::run`). The one owner of the
/// retry: a pass that fails is logged and the next pass tries again.
pub async fn sweep_loop(state: crate::server::AppState) {
    let mut tick = tokio::time::interval(RETENTION_SWEEP_INTERVAL);
    loop {
        tick.tick().await;
        match state
            .payments
            .service
            .sweep_retention(crate::clock::now())
            .await
        {
            Ok(0) => {}
            Ok(removed) => tracing::info!(removed, "payments retention pass removed receipts"),
            Err(error) => tracing::warn!(%error, "payments retention pass failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::build_signing_test_app_state;
    use serde_json::json;
    use vta_external::model::{AccountRecord, SecretInfo};
    use vta_external::static_secret::{STRIPE_BASE_URL, STRIPE_DRIVER};

    const QUOTE: &str = "https://trust-tasks.affinidi.com/spec/payments/seller/quote/0.1";

    #[test]
    fn a_sellers_answer_is_read_only_from_its_reply_on_the_thread() {
        let reply = |thread: &str, kind: &str, payload: serde_json::Value| json!({"threadId": thread, "type": kind, "payload": payload});
        let answer = json!({"quoteId": "q"});
        assert_eq!(
            read_seller_reply(
                &reply("urn:uuid:1", &format!("{QUOTE}#response"), answer.clone()),
                "urn:uuid:1",
                QUOTE
            ),
            Ok(answer.clone())
        );
        // Another thread, or another task's answer, is no answer.
        assert_eq!(
            read_seller_reply(
                &reply("urn:uuid:2", &format!("{QUOTE}#response"), answer.clone()),
                "urn:uuid:1",
                QUOTE
            ),
            Err(SellerMessageError::NoAnswer)
        );
        assert_eq!(
            read_seller_reply(
                &reply("urn:uuid:1", "https://x.example/other#response", answer),
                "urn:uuid:1",
                QUOTE
            ),
            Err(SellerMessageError::NoAnswer)
        );
        let error = "https://trusttasks.org/spec/trust-task-error/0.1";
        assert_eq!(
            read_seller_reply(
                &reply(
                    "urn:uuid:1",
                    error,
                    json!({"code": "payments:sellerQuoteNotUsable"})
                ),
                "urn:uuid:1",
                QUOTE
            ),
            Err(SellerMessageError::Refused {
                code: "payments:sellerQuoteNotUsable".to_owned()
            })
        );
        // A code that is not a code's shape is not repeated.
        assert_eq!(
            read_seller_reply(
                &reply("urn:uuid:1", error, json!({"code": "4111 1111 1111 1111"})),
                "urn:uuid:1",
                QUOTE
            ),
            Err(SellerMessageError::Refused {
                code: "unknown".to_owned()
            })
        );
    }

    #[tokio::test]
    async fn a_request_nobody_carries_is_not_sent_and_one_dropped_may_have_been() {
        let (asks, carried) = tokio::sync::mpsc::channel(1);
        drop(carried);
        let messenger = ChannelMessenger { asks };
        assert_eq!(
            messenger.ask("did:example:s", QUOTE, json!({})).await,
            Err(SellerMessageError::NotSent)
        );
        let (asks, mut carried) = tokio::sync::mpsc::channel::<SellerAsk>(1);
        let messenger = ChannelMessenger { asks };
        let dropper = tokio::spawn(async move { drop(carried.recv().await) });
        assert_eq!(
            messenger.ask("did:example:s", QUOTE, json!({})).await,
            Err(SellerMessageError::NoAnswer)
        );
        dropper.await.unwrap();
    }

    fn rail(state: &crate::server::AppState) -> StripeAccountRail {
        rail_in(state, true)
    }

    fn rail_in(state: &crate::server::AppState, test_mode: bool) -> StripeAccountRail {
        let config: crate::config::StripePaymentsConfig = serde_json::from_value(json!({
            "context": "home", "account": "stripe",
            "enrol_return_url": "https://wallet.example/enrolled",
            "test_mode": test_mode,
        }))
        .unwrap();
        StripeAccountRail::new(
            &config,
            StripeKeySource {
                accounts: state.external_accounts_ks.clone(),
                secrets: state.external_secrets_ks.clone(),
                keys: state.keys_ks.clone(),
                engine: state.key_engine.clone(),
            },
        )
        .unwrap()
    }

    /// Stores the account, with `secret` as its key when given.
    async fn account(state: &crate::server::AppState, status: &str, secret: Option<&str>) {
        let mut record: AccountRecord = serde_json::from_value(json!({
            "id": "stripe", "label": "Stripe", "context": "home",
            "settings": {"model": "static-secret", "driver": STRIPE_DRIVER, "baseUrl": STRIPE_BASE_URL},
            "state": status, "providerSetupRequired": true,
            "createdAt": "2026-12-15T00:00:00Z", "updatedAt": "2026-12-15T00:00:00Z",
        }))
        .unwrap();
        if let Some(secret) = secret {
            let seed_id = vta_external::store::store_secret(
                &state.external_secrets_ks,
                &state.keys_ks,
                &state.key_engine,
                "home",
                "stripe",
                secret.as_bytes(),
            )
            .await
            .unwrap();
            record.secret = Some(SecretInfo {
                // Stands for the real fingerprint: it changes with the secret.
                fingerprint: format!("test:{}", secret.len()),
                set_at: crate::clock::now(),
                seed_id,
            });
        }
        vta_external::store::put(&state.external_accounts_ks, &record)
            .await
            .unwrap();
    }

    fn link_grants(state: &crate::server::AppState) -> KeyspaceLinkGrants {
        KeyspaceLinkGrants {
            ks: state
                .store
                .keyspace(crate::keyspaces::PAYMENTS_LINK_GRANTS)
                .unwrap(),
        }
    }

    fn pending(enrolment: &str, owner: &str) -> PendingGrant {
        PendingGrant {
            enrolment: enrolment.to_owned(),
            owner: owner.to_owned(),
            verifier: zeroize::Zeroizing::new("v".repeat(43)),
            redirect_uri: "https://wallet.example/linked".to_owned(),
        }
    }

    #[tokio::test]
    async fn a_link_authorization_is_taken_once_and_a_new_one_replaces_the_old() {
        let (state, _dir) = build_signing_test_app_state().await;
        let grants = link_grants(&state);
        grants
            .begin("s1", pending("i1", "did:key:o"))
            .await
            .unwrap();
        let (state_of_i1, found) = grants.pending_for("i1").await.unwrap().unwrap();
        assert_eq!(
            (state_of_i1.as_str(), found.owner.as_str()),
            ("s1", "did:key:o")
        );

        // Starting again for the enrolment leaves only the new state usable.
        grants
            .begin("s2", pending("i1", "did:key:o"))
            .await
            .unwrap();
        assert!(grants.take_pending("s1").await.unwrap().is_none());
        assert_eq!(grants.pending_for("i1").await.unwrap().unwrap().0, "s2");

        // Taken once: the second hand-in finds nothing, and the enrolment
        // waits for nothing.
        assert!(grants.take_pending("s2").await.unwrap().is_some());
        assert!(grants.take_pending("s2").await.unwrap().is_none());
        assert!(grants.pending_for("i1").await.unwrap().is_none());

        // A lapsed authorization is absent, and cannot be taken.
        let lapsed = LinkStateRow {
            enrolment: "i2".into(),
            owner: "did:key:o".into(),
            verifier: zeroize::Zeroizing::new("v".repeat(43)),
            redirect_uri: Some("https://wallet.example/linked".into()),
            started_at: crate::clock::sub(crate::clock::now(), LINK_AUTHORIZATION_TTL),
        };
        grants
            .ks
            .insert_raw("state:s3", std::mem::take(&mut *lapsed.to_bytes().unwrap()))
            .await
            .unwrap();
        grants
            .ks
            .insert("enrol:i2", &"s3".to_owned())
            .await
            .unwrap();
        assert!(grants.pending_for("i2").await.unwrap().is_none());
        assert!(grants.take_pending("s3").await.unwrap().is_none());

        // So is one written before the address was kept with it.
        let old = LinkStateRow {
            redirect_uri: None,
            enrolment: "i3".into(),
            started_at: crate::clock::now(),
            ..lapsed
        };
        grants
            .ks
            .insert_raw("state:s4", std::mem::take(&mut *old.to_bytes().unwrap()))
            .await
            .unwrap();
        grants
            .ks
            .insert("enrol:i3", &"s4".to_owned())
            .await
            .unwrap();
        assert!(grants.pending_for("i3").await.unwrap().is_none());

        // A grant is kept, read back and forgotten.
        let record = GrantRecord {
            owner: "did:key:o".into(),
            refresh_token: zeroize::Zeroizing::new("r1".into()),
        };
        grants.put_grant("i1", record).await.unwrap();
        let kept = grants.grant("i1").await.unwrap().unwrap();
        assert_eq!(kept.refresh_token.as_str(), "r1");
        grants.forget("i1").await.unwrap();
        assert!(grants.grant("i1").await.unwrap().is_none());
    }

    /// Whether `did` is still remembered as deleted.
    async fn remembered(payments: &PaymentsState, did: &str) -> bool {
        let row: Option<String> = payments
            .link_grants_ks
            .get(format!("{GONE}{did}"))
            .await
            .unwrap();
        row.is_some()
    }

    #[tokio::test]
    async fn a_deleted_owner_is_remembered_past_any_waiting_authorization_then_forgotten() {
        let (state, _dir) = build_signing_test_app_state().await;
        let did = "did:webvh:Qm1:host.example:me";
        owner_deleted(&state.payments.link_grants_ks, did)
            .await
            .unwrap();
        let now = crate::clock::now();
        assert!(GONE_KEPT > LINK_AUTHORIZATION_TTL);
        assert_eq!(
            end_deleted_owners_links(&state.payments, now)
                .await
                .unwrap(),
            0
        );
        assert!(remembered(&state.payments, did).await);
        let later = now + GONE_KEPT + std::time::Duration::from_secs(1);
        end_deleted_owners_links(&state.payments, later)
            .await
            .unwrap();
        assert!(!remembered(&state.payments, did).await);
    }

    #[tokio::test]
    async fn a_deleted_owner_is_kept_while_link_cannot_be_asked_to_end_their_grant() {
        use crate::acl::Role;
        let (state, _dir) = build_signing_test_app_state().await;
        // Link configured, and no account holding its client secret.
        let mut config = crate::config::PaymentsConfig::simulated_for_tests();
        config.simulated = false;
        config.link = Some(link_config(true));
        let payments = PaymentsState::build(
            |name| state.store.keyspace(name),
            state.audit_sink.clone(),
            &config,
            key_source(&state),
        )
        .unwrap();
        let did = "did:key:z6MkLinkOwner";
        vti_common::acl::store_acl_entry(
            &state.acl_ks,
            &vti_common::acl::AclEntry::new(did, Role::Admin, "test"),
        )
        .await
        .unwrap();
        let everywhere = |_: &str| true;
        let owner = vta_payments::service::Caller {
            did,
            capabilities: vta_payments::service::Capabilities {
                instrument_manage: true,
                ..Default::default()
            },
            acts_in: &everywhere,
            channel: "test",
            co_approvals: 0,
        };
        let limit = json!({"amount": 1_000, "count": 1});
        let payload = serde_json::from_value(json!({
            "label": "Link", "railId": vta_payments::link::LINK_RAIL_ID,
            "scope": {"kind": "vta"},
            "policy": {"lines": [{"currency": "USD", "perPayment": 1_000,
                "day": limit, "week": limit, "month": limit}]},
        }))
        .unwrap();
        let now = crate::clock::now();
        let enrolled = payments.service.enrol(&owner, &payload, now).await.unwrap();
        let enrolled = serde_json::to_value(&enrolled).unwrap();
        let id = enrolled["instrument"]["instrumentId"].as_str().unwrap();
        let grants = link_grants(&state);
        let grant = || GrantRecord {
            owner: did.into(),
            refresh_token: zeroize::Zeroizing::new("r1".into()),
        };
        grants.put_grant(id, grant()).await.unwrap();

        owner_deleted(&payments.link_grants_ks, did).await.unwrap();
        let later = now + 2 * GONE_KEPT;
        assert_eq!(end_deleted_owners_links(&payments, later).await.unwrap(), 1);
        assert!(remembered(&payments, did).await, "to be asked again");
        assert!(
            grants.grant(id).await.unwrap().is_some(),
            "never dropped here while it may be live at Link"
        );
    }

    fn link_config(test_mode: bool) -> crate::config::LinkPaymentsConfig {
        serde_json::from_value(json!({
            "context": "home", "account": "link",
            "client_id": "client_1", "publishable_key": "pk_test_abc",
            "redirect_uri": "https://wallet.example/linked",
            "owner_countries": ["US", "CA"], "test_mode": test_mode,
        }))
        .unwrap()
    }

    fn key_source(state: &crate::server::AppState) -> StripeKeySource {
        StripeKeySource {
            accounts: state.external_accounts_ks.clone(),
            secrets: state.external_secrets_ks.clone(),
            keys: state.keys_ks.clone(),
            engine: state.key_engine.clone(),
        }
    }

    #[tokio::test]
    async fn the_link_rail_is_unavailable_until_a_link_client_account_holds_its_secret() {
        use vta_external::static_secret::{LINK_BASE_URL, LINK_DRIVER};
        let (state, _dir) = build_signing_test_app_state().await;
        let rail = LinkAccountRail::new(
            &link_config(true),
            key_source(&state),
            LinkFetch::default(),
            link_grants(&state),
        )
        .unwrap();
        assert_eq!(
            rail.describe().id.as_str(),
            vta_payments::link::LINK_RAIL_ID
        );
        assert_eq!(rail.status().await.detail, Some("no such external account"));

        let store = |driver: &'static str, base: &'static str, secret: Option<&'static str>| {
            let state = &state;
            async move {
                let mut record: AccountRecord = serde_json::from_value(json!({
                    "id": "link", "label": "Link", "context": "home",
                    "settings": {"model": "static-secret", "driver": driver, "baseUrl": base},
                    "state": "active", "providerSetupRequired": false,
                    "createdAt": "2026-12-18T00:00:00Z", "updatedAt": "2026-12-18T00:00:00Z",
                }))
                .unwrap();
                if let Some(secret) = secret {
                    let seed_id = vta_external::store::store_secret(
                        &state.external_secrets_ks,
                        &state.keys_ks,
                        &state.key_engine,
                        "home",
                        "link",
                        secret.as_bytes(),
                    )
                    .await
                    .unwrap();
                    record.secret = Some(SecretInfo {
                        fingerprint: format!("test:{}", secret.len()),
                        set_at: crate::clock::now(),
                        seed_id,
                    });
                }
                vta_external::store::put(&state.external_accounts_ks, &record)
                    .await
                    .unwrap();
            }
        };
        // A Stripe key's account is not a Link client's.
        store(STRIPE_DRIVER, STRIPE_BASE_URL, Some("rk_test_abc")).await;
        assert_eq!(
            rail.status().await.detail,
            Some("the external account is not a Link OAuth client account")
        );
        store(LINK_DRIVER, LINK_BASE_URL, None).await;
        assert!(matches!(rail.rail().await, Err(RailError::Unavailable)));
        store(LINK_DRIVER, LINK_BASE_URL, Some("client-secret")).await;
        let first = rail.rail().await.expect("a client secret builds the rail");
        assert!(Arc::ptr_eq(&first, &rail.rail().await.unwrap()));
        assert!(rail.status().await.ready);
    }

    #[tokio::test]
    async fn a_lapsed_link_is_given_afresh_for_the_same_application() {
        use vta_payments::rail::EnrolOutcome;
        let (state, _dir) = build_signing_test_app_state().await;
        let grants = link_grants(&state);
        let (plugin, keyring) = ("https://a.example/linked", "https://b.example/linked");
        let rail = LinkRail::new(
            ForeignFetch,
            grants.clone(),
            LinkConfig {
                client_id: "client_1".to_owned(),
                client_secret: zeroize::Zeroizing::new("secret".to_owned()),
                publishable_key: "pk_test_abc".to_owned(),
                redirect_uris: vec![plugin.to_owned(), keyring.to_owned()],
                currencies: vec![Currency::new("USD").unwrap()],
                owner_countries: vec!["US".to_owned()],
                test_mode: true,
            },
        )
        .unwrap();
        let page = || async {
            let request = EnrolRequest {
                owner: "did:key:o".to_owned(),
                idempotency_key: "i1".to_owned(),
                redirect_uri: Some(keyring.to_owned()),
            };
            match rail.enrol(request).await {
                Ok(EnrolOutcome::Continue { url }) => url,
                other => panic!("no page: {other:?}"),
            }
        };
        let first = page().await;
        assert_eq!(page().await, first, "the same page while it lasts");

        let (old, waiting) = grants.pending_for("i1").await.unwrap().unwrap();
        let lapsed = LinkStateRow {
            enrolment: waiting.enrolment,
            owner: waiting.owner,
            verifier: waiting.verifier,
            redirect_uri: Some(waiting.redirect_uri),
            started_at: crate::clock::sub(crate::clock::now(), LINK_AUTHORIZATION_TTL),
        };
        grants
            .ks
            .insert_raw(
                format!("state:{old}"),
                std::mem::take(&mut *lapsed.to_bytes().unwrap()),
            )
            .await
            .unwrap();
        let fresh = page().await;
        assert_ne!(fresh, first);
        let (new, waiting) = grants.pending_for("i1").await.unwrap().unwrap();
        assert_ne!(new, old);
        assert_eq!(waiting.redirect_uri, keyring);
        assert!(
            grants.take_pending(&old).await.unwrap().is_none(),
            "the lapsed one links nothing"
        );
    }

    #[tokio::test]
    async fn a_link_section_without_countries_or_with_a_plain_redirect_is_refused() {
        let (state, _dir) = build_signing_test_app_state().await;
        for (key, value) in [
            ("owner_countries", json!([])),
            ("owner_countries", json!(["us"])),
            ("redirect_uris", json!("http://wallet.example/linked")),
            ("redirect_uris", json!([])),
            (
                "redirect_uris",
                json!(["https://a.example/linked", "http://b.example/linked"]),
            ),
            ("publishable_key", json!("sk_test_abc")),
            ("currencies", json!([])),
        ] {
            let mut config = serde_json::to_value(link_config(true)).unwrap();
            config[key] = value;
            let config: crate::config::LinkPaymentsConfig = serde_json::from_value(config).unwrap();
            assert!(
                LinkAccountRail::new(
                    &config,
                    key_source(&state),
                    LinkFetch::default(),
                    link_grants(&state)
                )
                .is_err(),
                "{key}"
            );
        }
        // Several addresses, and which one an enrolment gets, with no secret set.
        let mut config = serde_json::to_value(link_config(true)).unwrap();
        config["redirect_uris"] = json!(["https://a.example/linked", "https://b.example/linked"]);
        let config: crate::config::LinkPaymentsConfig = serde_json::from_value(config).unwrap();
        let rail = LinkAccountRail::new(
            &config,
            key_source(&state),
            LinkFetch::default(),
            link_grants(&state),
        )
        .unwrap();
        let chosen = rail.enrolment_redirect(Some("https://b.example/linked"));
        assert_eq!(chosen, Ok(Some("https://b.example/linked".to_owned())));
        assert_eq!(
            rail.enrolment_redirect(None),
            Err(RailError::RedirectRequired)
        );
        assert_eq!(
            rail.enrolment_redirect(Some("https://b.example/linked/")),
            Err(RailError::RedirectNotAllowed)
        );
        // Countries are required: no default lets everyone in.
        let mut config = serde_json::to_value(link_config(true)).unwrap();
        config.as_object_mut().unwrap().remove("owner_countries");
        assert!(serde_json::from_value::<crate::config::LinkPaymentsConfig>(config).is_err());
    }

    #[tokio::test]
    async fn the_stripe_rail_is_unavailable_until_its_account_holds_a_restricted_key() {
        let (state, _dir) = build_signing_test_app_state().await;
        let rail = rail(&state);
        // Described without a key, so the router can place it.
        assert_eq!(
            rail.describe().id.as_str(),
            vta_payments::stripe::STRIPE_RAIL_ID
        );

        // No account; no secret; a secret key; a suspended account.
        assert!(matches!(rail.rail().await, Err(RailError::Unavailable)));
        let status = rail.status().await;
        assert!(!status.ready);
        assert_eq!(status.detail, Some("no such external account"));
        account(&state, "active", None).await;
        assert!(matches!(rail.rail().await, Err(RailError::Unavailable)));
        // Status says why, and never names the key or the account.
        let status = rail.status().await;
        assert!(!status.ready && status.test_mode.is_some());
        assert_eq!(
            status.detail,
            Some("the external account's secret has not been set")
        );
        account(&state, "active", Some("sk_live_not_a_restricted_key")).await;
        assert!(matches!(rail.rail().await, Err(RailError::Unavailable)));
        account(&state, "suspended", Some("rk_test_abc")).await;
        assert!(matches!(rail.rail().await, Err(RailError::Unavailable)));

        // Active with a restricted key: built once, and kept while the same
        // secret is set.
        account(&state, "active", Some("rk_test_abc")).await;
        let first = rail.rail().await.expect("a restricted key builds the rail");
        let again = rail.rail().await.unwrap();
        assert!(Arc::ptr_eq(&first, &again));
        let status = rail.status().await;
        assert!(status.ready && status.detail.is_none());
        // A new secret is a new rail.
        account(&state, "active", Some("rk_test_abcdef")).await;
        assert!(!Arc::ptr_eq(&first, &rail.rail().await.unwrap()));
    }

    #[tokio::test]
    async fn the_stripe_key_and_the_test_mode_setting_must_agree() {
        let (state, _dir) = build_signing_test_app_state().await;
        // Absent means live.
        let config: crate::config::StripePaymentsConfig = serde_json::from_value(json!({
            "context": "home", "account": "stripe",
            "enrol_return_url": "https://wallet.example/enrolled",
        }))
        .unwrap();
        assert!(!config.test_mode);

        account(&state, "active", Some("rk_test_abc")).await;
        assert!(matches!(
            rail_in(&state, false).rail().await,
            Err(RailError::Unavailable)
        ));
        assert!(rail_in(&state, true).rail().await.is_ok());

        account(&state, "active", Some("rk_live_abc")).await;
        assert!(matches!(
            rail_in(&state, true).rail().await,
            Err(RailError::Unavailable)
        ));
        assert!(rail_in(&state, false).rail().await.is_ok());
    }

    #[tokio::test]
    async fn a_stripe_section_with_a_plain_return_address_or_no_currency_is_refused() {
        let (state, _dir) = build_signing_test_app_state().await;
        let source = || StripeKeySource {
            accounts: state.external_accounts_ks.clone(),
            secrets: state.external_secrets_ks.clone(),
            keys: state.keys_ks.clone(),
            engine: state.key_engine.clone(),
        };
        for (return_url, currencies) in [
            ("http://wallet.example/", json!(["USD"])),
            ("https://wallet.example/", json!([])),
            ("https://wallet.example/", json!(["dollars"])),
        ] {
            let config: crate::config::StripePaymentsConfig = serde_json::from_value(json!({
                "context": "home", "account": "stripe",
                "enrol_return_url": return_url, "currencies": currencies,
            }))
            .unwrap();
            assert!(
                StripeAccountRail::new(&config, source()).is_err(),
                "{return_url} {currencies}"
            );
        }
    }

    /// The Stripe rail against Stripe's test mode, through `ForeignFetch`.
    /// Ignored: it needs the network and a test-mode account. Run with
    /// `STRIPE_RESTRICTED_KEY` (an `rk_test_` key), `STRIPE_TEST_PAYMENT_METHOD`
    /// (a `pm_` attached to a test customer) and `STRIPE_TEST_SELLER_PROFILE`
    /// set (payments-tasks.md, M5).
    #[tokio::test]
    #[ignore = "contacts Stripe's test mode"]
    async fn the_stripe_rail_issues_finds_and_revokes_a_token_in_test_mode() {
        use vta_payments::model::PaymentReference;
        use vta_payments::money::Money;
        use vta_payments::rail::{MintOutcome, MintRequest, ProviderState, RevokeOutcome};
        use vta_payments::stripe::{StripeConfig, StripeRail};

        let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
        let key = var("STRIPE_RESTRICTED_KEY");
        assert!(
            key.starts_with("rk_test_"),
            "a test-mode restricted key only"
        );
        let rail = || {
            StripeRail::new(
                ForeignFetch,
                StripeConfig {
                    restricted_key: zeroize::Zeroizing::new(key.clone()),
                    enrol_return_url: "https://wallet.example/enrolled".to_owned(),
                    currencies: vec![Currency::new("USD").unwrap()],
                },
            )
            .unwrap()
        };
        let now = crate::clock::from_unix_secs(crate::clock::now_secs()).unwrap();
        let request = || MintRequest {
            key: PaymentReference::new(&format!("live-{}", crate::clock::unix_secs(now))).unwrap(),
            provider_reference: var("STRIPE_TEST_PAYMENT_METHOD"),
            amount: Money::new(1250, Currency::new("USD").unwrap()),
            seller: var("STRIPE_TEST_SELLER_PROFILE"),
            expires_at: now + std::time::Duration::from_secs(600),
        };

        let first = rail();
        let credential = match first.mint(request()).await.unwrap() {
            MintOutcome::Minted(credential) => credential,
            other => panic!("not minted: {other:?}"),
        };
        // The same request again is the same token, not a second one.
        let MintOutcome::Minted(again) = first.mint(request()).await.unwrap() else {
            panic!("the repeat was not minted");
        };
        assert_eq!(again.reference, credential.reference);
        let found = first.lookup(&request().key).await.unwrap().unwrap();
        assert_eq!(found.state, ProviderState::Active);

        // A new process knows no token; the request finds it again.
        let second = rail();
        assert!(second.lookup(&request().key).await.is_err());
        let found = second.lookup_request(&request()).await.unwrap().unwrap();
        assert_eq!(found.state, ProviderState::Active);

        assert_eq!(
            second.revoke(&credential.reference).await.unwrap(),
            RevokeOutcome::Revoked
        );
        assert_eq!(
            second.revoke(&credential.reference).await.unwrap(),
            RevokeOutcome::AlreadyGone
        );
        let found = first.lookup(&request().key).await.unwrap().unwrap();
        assert_eq!(found.state, ProviderState::Revoked);

        // A payment method Stripe does not know is refused, not unknown.
        let mut unknown = request();
        unknown.key =
            PaymentReference::new(&format!("live-x-{}", crate::clock::unix_secs(now))).unwrap();
        unknown.provider_reference = "pm_doesnotexist".to_owned();
        assert!(first.mint(unknown).await.is_err());
    }
}
