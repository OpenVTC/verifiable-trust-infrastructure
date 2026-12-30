//! The OIDC endpoints (plan task 1d; note §3.2, §3.5, §3.7).
//!
//! | route | module |
//! |---|---|
//! | `GET /.well-known/openid-configuration`, `GET /jwks.json` | [`discovery`] |
//! | `GET`/`POST /authorize`, `GET`/`POST /authorize/resume` | [`authorize`] |
//! | `POST /token` | [`token`] |
//! | `GET`/`POST /userinfo` | [`userinfo`] |
//! | `GET /link`, `GET /link/link.js` | [`link`] |
//! | `clients new-secret` | [`clients`] |
//!
//! [`OpState`] is what they share: the configured clients, the store, admission,
//! the ID-token keys, the subject secret and the [`Door`] (whose per-address
//! limiter `/authorize` is charged to). [`router`] returns the routes; the
//! caller merges them with [`crate::http::router`]'s door.
//!
//! Admission is asked again at every step that issues or honours something
//! (VTI-SES-021, VTI-SES-022): the resume, every use of the provider session,
//! `/token` (code and refresh) and `/userinfo`. `Unavailable` is a refusal.

use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderMap, header};
use axum::routing::{get, post};
use serde_json::{Value, json};
use vti_common::auth::session::now_epoch;

use crate::admission::{Admission, Decision, Standing, Unavailable};
use crate::config::{ClientConfig, ProviderConfig, TokensConfig};
use crate::http::Door;
use crate::keys::SubjectSecret;
use crate::metrics::{Metrics, Refusal};
use crate::signer::TokenKeys;
use crate::store::ProviderStore;
use crate::subject::{pairwise_sub, synthetic_email};

pub mod authorize;
pub mod clients;
pub mod discovery;
pub mod errors;
pub mod link;
pub mod rows;
pub mod token;
pub mod userinfo;

/// The form-body cap of the OIDC endpoints: forms here are a few hundred bytes.
const MAX_FORM_BYTES: usize = 64 * 1024;

/// What the endpoints read from the configuration.
#[derive(Debug, Clone)]
pub struct OpSettings {
    /// The issuer: `server.public_url` exactly (no trailing slash).
    pub issuer: String,
    /// Lifetimes.
    pub tokens: TokensConfig,
    /// The registered clients.
    pub clients: Vec<ClientConfig>,
    /// The provider's `did:webvh`: the recipient of the sign-in page's documents.
    pub service_did: String,
    /// The name the sign-in page shows.
    pub service_name: String,
    /// The host of the trigger link the page's QR code carries.
    pub link_host: String,
}

impl OpSettings {
    /// The settings of a validated configuration.
    pub fn from_config(config: &ProviderConfig) -> Self {
        Self {
            issuer: config.server.public_url.trim_end_matches('/').to_string(),
            tokens: config.tokens.clone(),
            clients: config.clients.clone(),
            service_did: config.identity.service_did.clone(),
            service_name: config.identity.service_name.clone(),
            link_host: config.server.link_host.clone(),
        }
    }
}

/// What a person is, to a client: the claims that follow from an admission
/// decision (note §3.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    /// The pairwise subject for the client's sector.
    pub sub: String,
    /// The allow list's static groups.
    pub groups: Vec<String>,
    /// The synthetic email, for a client configured for it.
    pub email: Option<String>,
}

/// The shared state of the OIDC endpoints. Cheap to share: one `Arc`.
pub struct OpState {
    settings: OpSettings,
    store: ProviderStore,
    admission: Arc<dyn Admission>,
    keys: TokenKeys,
    subject: SubjectSecret,
    door: Arc<Door>,
    metrics: Arc<Metrics>,
}

impl OpState {
    /// The state of the endpoints.
    pub fn new(
        settings: OpSettings,
        store: ProviderStore,
        admission: Arc<dyn Admission>,
        keys: TokenKeys,
        subject: SubjectSecret,
        door: Arc<Door>,
    ) -> Self {
        Self {
            settings,
            store,
            admission,
            keys,
            subject,
            door,
            metrics: Arc::new(Metrics::default()),
        }
    }

    /// Count into `metrics` (the host's, so one set of counters covers both).
    pub fn with_metrics(mut self, metrics: Arc<Metrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// The counters.
    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    /// The settings the state was built from.
    pub fn settings(&self) -> &OpSettings {
        &self.settings
    }

    /// The issuer URL.
    pub fn issuer(&self) -> &str {
        &self.settings.issuer
    }

    /// The configured lifetimes.
    pub fn tokens(&self) -> &TokensConfig {
        &self.settings.tokens
    }

    /// The provider's store.
    pub fn store(&self) -> &ProviderStore {
        &self.store
    }

    /// The door, whose limiter and client-address rule `/authorize` uses.
    pub fn door(&self) -> &Door {
        &self.door
    }

    /// The ID-token keys.
    pub fn keys(&self) -> &TokenKeys {
        &self.keys
    }

    /// The registered client `client_id`, if any.
    pub fn client(&self, client_id: &str) -> Option<&ClientConfig> {
        self.settings
            .clients
            .iter()
            .find(|c| c.client_id == client_id)
    }

    /// Every registered client.
    pub fn clients(&self) -> &[ClientConfig] {
        &self.settings.clients
    }

    /// The origin a browser's `Origin` header must equal: the issuer.
    pub fn origin(&self) -> &str {
        &self.settings.issuer
    }

    /// Ask admission about `did`. `None` is a refusal, whether the DID is no
    /// longer admitted or admission could not answer (fail closed). Use
    /// [`Self::try_admit`] where a refusal also destroys something.
    pub async fn admit(&self, did: &str) -> Option<(Vec<String>, String)> {
        self.try_admit(did).await.ok().flatten()
    }

    /// Ask admission about `did`, keeping the two refusals apart: `Ok(None)`
    /// is the source's answer that the DID is not admitted, `Err` that it could
    /// not answer. Both admit nobody (VTI-SES-021); only the first may revoke
    /// or delete anything, since an outage says nothing about the person.
    pub async fn try_admit(&self, did: &str) -> Result<Option<(Vec<String>, String)>, Unavailable> {
        match self.admission.decide(did).await {
            Ok(Decision::Admit {
                groups,
                subject_key,
            }) => Ok(Some((groups, subject_key))),
            Ok(Decision::Refuse) => {
                self.metrics.sign_in_refused(Refusal::NotAllowed);
                Ok(None)
            }
            Err(unavailable) => {
                self.metrics.sign_in_refused(Refusal::AdmissionUnavailable);
                tracing::warn!(why = %unavailable.0, "admission unavailable; refusing");
                Err(unavailable)
            }
        }
    }

    /// What admission can say about `did` without I/O (back-channel logout).
    pub fn standing(&self, did: &str) -> Standing {
        self.admission.standing(did)
    }

    /// The claims a person has for `client` (note §3.5, §3.6).
    pub fn person(&self, client: &ClientConfig, groups: &[String], subject_key: &str) -> Person {
        let sector = client.sector().unwrap_or_default();
        let sub = pairwise_sub(&self.subject, &sector, subject_key);
        let email = (client.email == "synthetic")
            .then(|| {
                client
                    .synthetic_email_domain
                    .as_deref()
                    .map(|domain| synthetic_email(&sub, domain))
            })
            .flatten();
        Person {
            sub,
            groups: if client.groups {
                groups.to_vec()
            } else {
                Vec::new()
            },
            email,
        }
    }

    /// The pairwise `sub` of the person with `subject_key` for the client
    /// `client_id` (an `id_token_hint`'s own audience).
    pub fn sub_for(&self, client_id: &str, subject_key: &str) -> Option<String> {
        let sector = self.client(client_id)?.sector()?;
        Some(pairwise_sub(&self.subject, &sector, subject_key))
    }

    /// The ID-token claims for `person` at `now`. `nonce` only when the
    /// authorization request carried one (never on a refreshed token);
    /// `auth_time` is always sent (OIDC Core §2). `email_verified` is never
    /// sent. `exp` is never past `not_after`, the end of the wallet's grant.
    pub fn id_token_claims(
        &self,
        client: &ClientConfig,
        person: &Person,
        auth_time: u64,
        nonce: Option<&str>,
        now: u64,
        not_after: u64,
    ) -> Value {
        let mut claims = json!({
            "iss": self.settings.issuer,
            "sub": person.sub,
            "aud": client.client_id,
            "exp": now.saturating_add(self.settings.tokens.id_token_ttl_secs).min(not_after),
            "iat": now,
            "auth_time": auth_time,
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = json!(nonce);
        }
        add_profile_claims(&mut claims, person);
        claims
    }

    /// Sweep expired rows (called every 60 s by `serve`).
    pub async fn sweep(&self) -> Result<usize, vti_common::error::AppError> {
        rows::sweep(&self.store, now_epoch()).await
    }
}

/// `groups` and `email`, which the ID token and userinfo carry identically.
pub fn add_profile_claims(claims: &mut Value, person: &Person) {
    if !person.groups.is_empty() {
        claims["groups"] = json!(person.groups);
    }
    if let Some(email) = &person.email {
        claims["email"] = json!(email);
    }
}

/// The values of the cookie `name` in a request's `Cookie` headers.
pub fn cookie_values(headers: &HeaderMap, name: &str) -> Vec<String> {
    let mut found = Vec::new();
    for header in headers.get_all(header::COOKIE) {
        let Ok(header) = header.to_str() else {
            continue;
        };
        for pair in header.split(';') {
            if let Some((n, v)) = pair.trim().split_once('=')
                && n == name
            {
                found.push(v.to_string());
            }
        }
    }
    found
}

/// The one value of the cookie `name`, or `None` when absent or sent twice (two
/// cookies of one name: refuse to guess).
pub fn single_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut values = cookie_values(headers, name);
    (values.len() == 1)
        .then(|| values.remove(0))
        .filter(|v| !v.is_empty())
}

/// The routes of the OIDC endpoints.
pub fn router(state: Arc<OpState>) -> Router {
    Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(discovery::discovery),
        )
        .route("/jwks.json", get(discovery::jwks))
        .route(
            "/authorize",
            get(authorize::authorize).post(authorize::authorize),
        )
        .route(
            "/authorize/resume",
            get(authorize::resume_get).post(authorize::resume_post),
        )
        .route("/link", get(link::link_page))
        .route(link::SCRIPT_PATH, get(link::link_script))
        .route("/token", post(token::token))
        .route(
            "/userinfo",
            get(userinfo::userinfo).post(userinfo::userinfo),
        )
        .layer(DefaultBodyLimit::max(MAX_FORM_BYTES))
        .with_state(state)
}

/// A parsed form or query: parameters sent without a value are treated as
/// omitted (RFC 6749 §3.1).
#[derive(Debug, Default)]
pub struct Params(Vec<(String, String)>);

impl Params {
    /// Parse `application/x-www-form-urlencoded` bytes.
    pub fn parse(raw: &[u8]) -> Self {
        Self(
            url::form_urlencoded::parse(raw)
                .into_owned()
                .filter(|(_, v)| !v.is_empty())
                .collect(),
        )
    }

    /// The first value of `name`.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Whether `name` appears more than once.
    pub fn repeated(&self, name: &str) -> bool {
        self.0.iter().filter(|(n, _)| n == name).count() > 1
    }

    /// The first parameter name that appears more than once.
    pub fn first_repeated(&self) -> Option<&str> {
        self.0
            .iter()
            .map(|(n, _)| n.as_str())
            .find(|n| self.repeated(n))
    }

    /// Whether `name` is present.
    pub fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }
}
