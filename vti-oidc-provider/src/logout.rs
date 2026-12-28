//! Back-channel logout (plan step 5; OpenID Connect Back-Channel Logout 1.0).
//!
//! When the provider withdraws access, an app that registered a
//! `backchannel_logout_uri` is sent a signed `logout_token` so it can end the
//! session it made from an ID token of ours. Two things start it:
//!
//! - **a definite removal.** The sweeper asks [`Admission::standing`] about
//!   every person a live record names, at start and then every
//!   [`SWEEP_EVERY`] (so a reloaded allow list or a refreshed VTC member list is
//!   looked at within one interval). Only [`Standing::Withdrawn`] acts:
//!   [`Standing::Unknown`] (a file that does not parse, a VTC that cannot be
//!   reached, a snapshot too old) never does, so a network fault, or someone who
//!   blocks the link, cannot cause a mass logout.
//! - **an early end of a provider session** ("Not me" on the confirmation page).
//!
//! # What is recorded
//!
//! One [`LogoutRecord`] per `(sid, client)`: the `sub` and `sid` the client was
//! given. It is written when an ID token is issued to a client with a URI and
//! kept for that client's `backchannel_logout_session_secs` (the longest session
//! the app keeps, which outlasts the provider session), counted from the last ID
//! token issued under that `sid`. A client with no URI gets no record and is
//! sent nothing.
//!
//! # What is sent
//!
//! A form `POST` of `logout_token=<JWT>` to the configured URI only, over the
//! workspace's hardened foreign-fetch client (`vta_sdk::http`: `https` only, no
//! redirects, no proxy, a resolver that refuses non-public addresses unless the
//! operator opted in with `VTA_ALLOW_PRIVATE_ENDPOINTS`). The token is signed by
//! the [`TokenSigner`](crate::signer::TokenSigner) of the client's
//! `id_token_signed_response_alg` with `typ` `logout+jwt`; claims are `iss`,
//! `aud`, `iat`, `exp`, `jti`, `sub`, `sid` and `events`, and never a `nonce`.
//! Each attempt builds a new token (a new `jti`).
//!
//! # Retry
//!
//! A failure that may pass (no connection, a timeout, `408`, `429`, `5xx`) is
//! retried after [`BACKOFF_SECS`], at most [`MAX_ATTEMPTS`] attempts in all; an
//! answer that will not change (another `4xx`, a redirect, a URI the address
//! policy refuses) is not. The pending record is kept in the store, so a restart
//! does not lose it. An unreachable app delays only its own record: each due
//! record is delivered on its own task.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::task::JoinSet;
use vti_common::auth::session::now_epoch;
use vti_common::error::AppError;

use crate::admission::Standing;
use crate::config::ClientConfig;
use crate::op::OpState;
use crate::store::ProviderStore;

/// The event member of a logout token's `events` claim.
pub const EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";
/// The `typ` header of a logout token.
pub const TYP: &str = "logout+jwt";
/// How long a logout token is valid, from `iat`.
pub const TOKEN_LIFETIME_SECS: u64 = 120;
/// Attempts in all (the first and the retries) before a record is dropped.
pub const MAX_ATTEMPTS: u32 = 5;
/// The wait after the first, second, third and fourth failed attempt.
pub const BACKOFF_SECS: [u64; 4] = [30, 120, 600, 3600];
/// How often the sweeper looks.
pub const SWEEP_EVERY: Duration = Duration::from_secs(15);

/// A fresh session id (`sid`): 128 random bits, unpadded base64url. Never the
/// session cookie's value, which is a secret.
pub fn new_sid() -> String {
    B64.encode(rand::random::<[u8; 16]>())
}

/// What one client was given for one provider session, and where delivery of
/// its logout stands (`logout_sessions`, key `<sid>:<client_id>`).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogoutRecord {
    /// The signed-in DID (asked about at every sweep).
    pub did: String,
    /// The client.
    pub client_id: String,
    /// The pairwise `sub` the client was given.
    pub sub: String,
    /// The provider session the client was given.
    pub sid: String,
    /// When the client's own session can no longer be running, in Unix seconds.
    pub expires_at: u64,
    /// When the logout was decided; `None` while the person is signed in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<u64>,
    /// Delivery attempts made.
    #[serde(default)]
    pub attempts: u32,
    /// The earliest moment of the next attempt, in Unix seconds.
    #[serde(default)]
    pub next_attempt_at: u64,
}

impl std::fmt::Debug for LogoutRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // No DID, `sub` or `sid`: a log line has no use for them.
        f.debug_struct("LogoutRecord")
            .field("client_id", &self.client_id)
            .field("ended", &self.ended_at.is_some())
            .field("attempts", &self.attempts)
            .finish_non_exhaustive()
    }
}

fn record_key(sid: &str, client_id: &str) -> String {
    format!("{sid}:{client_id}")
}

impl ProviderStore {
    /// Remember that `record.client_id` was given `record.sub` and
    /// `record.sid`. A record whose logout was already decided is left alone
    /// (the session is over; it is not revived). `true` when no record of the
    /// session and client existed before (this call made the row).
    pub async fn note_logout_target(&self, record: LogoutRecord) -> Result<bool, AppError> {
        let key = record_key(&record.sid, &record.client_id);
        let existing = self
            .logout_sessions()
            .get::<LogoutRecord>(key.as_str())
            .await?;
        if existing.as_ref().is_some_and(|e| e.ended_at.is_some()) {
            return Ok(false);
        }
        self.logout_sessions().insert(key, &record).await?;
        Ok(existing.is_none())
    }

    /// Take back a record that is still live (no logout decided), as a refresh
    /// does when it finds its family was revoked while it ran: "Not me" had
    /// already ended the session and the old record was delivered and removed,
    /// so the refresh must not leave a new live one behind. A record whose
    /// logout was decided is kept (it is still to be delivered). `true` when a
    /// record was removed.
    pub async fn forget_live_logout_target(
        &self,
        sid: &str,
        client_id: &str,
    ) -> Result<bool, AppError> {
        let key = record_key(sid, client_id);
        match self
            .logout_sessions()
            .get::<LogoutRecord>(key.as_str())
            .await?
        {
            Some(existing) if existing.ended_at.is_none() => {
                self.logout_sessions().remove(key.as_str()).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Revoke every refresh-token family issued under the provider session
    /// `sid` (Back-Channel Logout 1.0 section 2.7: refresh tokens issued
    /// without `offline_access` SHOULD be revoked at logout; this provider
    /// ignores `offline_access`). The access tokens of those families go too.
    /// Returns how many families were revoked.
    pub async fn revoke_session_families(&self, sid: &str, now: u64) -> Result<usize, AppError> {
        if sid.is_empty() {
            return Ok(0);
        }
        let mut families = std::collections::BTreeSet::new();
        for (_, value) in self
            .refresh_tokens()
            .prefix_iter_raw(Vec::<u8>::new())
            .await?
        {
            if let Ok(r) = serde_json::from_slice::<crate::store::RefreshTokenRecord>(&value)
                && r.sid == sid
            {
                families.insert(r.family_id);
            }
        }
        for family in &families {
            self.revoke_family(family, now).await?;
        }
        Ok(families.len())
    }

    /// Every record, with its key.
    pub async fn logout_records(&self) -> Result<Vec<(String, LogoutRecord)>, AppError> {
        let mut out = Vec::new();
        for (key, value) in self
            .logout_sessions()
            .prefix_iter_raw(Vec::<u8>::new())
            .await?
        {
            if let Ok(record) = serde_json::from_slice::<LogoutRecord>(&value) {
                out.push((String::from_utf8_lossy(&key).into_owned(), record));
            }
        }
        Ok(out)
    }

    /// Decide the logout of every client given the provider session `sid`.
    /// Returns how many records were marked.
    pub async fn end_logout_session(&self, sid: &str, now: u64) -> Result<usize, AppError> {
        let mut marked = 0;
        for (key, mut record) in self.logout_records().await? {
            if record.sid == sid && record.ended_at.is_none() {
                record.ended_at = Some(now);
                record.next_attempt_at = now;
                self.logout_sessions().insert(key, &record).await?;
                marked += 1;
            }
        }
        Ok(marked)
    }
}

/// What a `POST` to an app's logout URI came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// The app answered `2xx`.
    Delivered,
    /// A failure that may pass: try again later.
    Retry(String),
    /// A failure that will not change: do not try again.
    Refused(String),
}

/// Sends one logout token. The real one is [`HttpTransport`]; tests give a fake
/// app.
#[async_trait::async_trait]
pub trait LogoutTransport: Send + Sync {
    /// `POST logout_token=<token>` to `uri`.
    async fn deliver(&self, uri: &str, token: &str) -> Delivery;
}

/// The workspace's hardened outbound client (`vta_sdk::http`).
#[derive(Debug, Clone, Copy)]
pub struct HttpTransport {
    policy: vta_sdk::http::EndpointPolicy,
}

impl HttpTransport {
    /// Public hosts only, unless the process opted in to private endpoints
    /// (`VTA_ALLOW_PRIVATE_ENDPOINTS`), as every other outbound call here.
    pub fn process_default() -> Self {
        Self {
            policy: vta_sdk::http::EndpointPolicy::process_default(),
        }
    }
}

/// How a response status is treated.
pub fn classify_status(status: u16) -> Delivery {
    match status {
        200..=299 => Delivery::Delivered,
        408 | 429 | 500..=599 => Delivery::Retry(format!("the app answered {status}")),
        other => Delivery::Refused(format!("the app answered {other}")),
    }
}

#[async_trait::async_trait]
impl LogoutTransport for HttpTransport {
    async fn deliver(&self, uri: &str, token: &str) -> Delivery {
        if let Err(e) = vta_sdk::http::guard_foreign_url(uri, self.policy) {
            return Delivery::Refused(e.to_string());
        }
        let client = vta_sdk::http::foreign_fetch_client_for(self.policy);
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("logout_token", token)
            .finish();
        let sent = client
            .post(uri)
            .header("cache-control", "no-store")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await;
        match sent {
            // The body is not read: only the status counts.
            Ok(response) => classify_status(response.status().as_u16()),
            Err(e) => {
                let why = vta_sdk::http::describe_send_failure(&e);
                if why.contains("endpoint policy") {
                    Delivery::Refused(why.to_string())
                } else {
                    Delivery::Retry(why.to_string())
                }
            }
        }
    }
}

/// The signed logout token for `record` at `now` (a fresh `jti` each call).
pub async fn logout_token(
    st: &OpState,
    client: &ClientConfig,
    record: &LogoutRecord,
    now: u64,
) -> Result<String, AppError> {
    let signer = st
        .keys()
        .signer(&client.id_token_signed_response_alg)
        .ok_or_else(|| {
            AppError::Internal(format!(
                "no signer for {}",
                client.id_token_signed_response_alg
            ))
        })?;
    // No `nonce` (Back-Channel Logout 1.0 section 2.4), and no `auth_time`,
    // `groups` or `email`: the token says who and which session, nothing more.
    let claims = json!({
        "iss": st.issuer(),
        "aud": client.client_id,
        "iat": now,
        "exp": now + TOKEN_LIFETIME_SECS,
        "jti": B64.encode(rand::random::<[u8; 16]>()),
        "sub": record.sub,
        "sid": record.sid,
        "events": { EVENT: {} },
    });
    signer.sign_typed(TYP, &claims).await
}

/// What one pass did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    /// Records whose logout was decided in this pass.
    pub ended: usize,
    /// Tokens an app accepted.
    pub delivered: usize,
    /// Failures kept for another attempt.
    pub retried: usize,
    /// Records given up on (a refusal, the last attempt, a client with no URI).
    pub dropped: usize,
}

/// The sweeper: decides logouts from [`Admission::standing`] and delivers them.
///
/// [`Admission::standing`]: crate::admission::Admission::standing
pub struct LogoutSweeper {
    state: Arc<OpState>,
    transport: Arc<dyn LogoutTransport>,
}

impl LogoutSweeper {
    /// A sweeper over `state`, sending through `transport`.
    pub fn new(state: Arc<OpState>, transport: Arc<dyn LogoutTransport>) -> Self {
        Self { state, transport }
    }

    /// A sweeper that sends over the workspace's hardened HTTP client.
    pub fn with_http(state: Arc<OpState>) -> Self {
        Self::new(state, Arc::new(HttpTransport::process_default()))
    }

    /// One pass at `now`: drop records whose app session is over, decide the
    /// logout of those whose person is `Withdrawn`, and deliver what is due.
    pub async fn tick(&self, now: u64) -> Result<Report, AppError> {
        let st = &self.state;
        let store = st.store();
        let mut report = Report::default();
        let mut standing: HashMap<String, Standing> = HashMap::new();
        let mut due: Vec<(String, LogoutRecord)> = Vec::new();
        for (key, mut record) in store.logout_records().await? {
            let client = st.client(&record.client_id);
            let uri = client.and_then(|c| c.backchannel_logout_uri.as_deref());
            if now >= record.expires_at || uri.is_none() {
                store.logout_sessions().remove(key.as_str()).await?;
                if record.ended_at.is_some() {
                    report.dropped += 1;
                }
                continue;
            }
            if record.ended_at.is_none() {
                let s = *standing
                    .entry(record.did.clone())
                    .or_insert_with(|| st.standing(&record.did));
                // Only a definite answer acts: `Unknown` is never a logout.
                if s != Standing::Withdrawn {
                    continue;
                }
                record.ended_at = Some(now);
                record.next_attempt_at = now;
                store.logout_sessions().insert(key.clone(), &record).await?;
                report.ended += 1;
            }
            if record.next_attempt_at <= now {
                due.push((key, record));
            }
        }
        let mut tasks = JoinSet::new();
        for (key, record) in due {
            let Some(client) = st.client(&record.client_id).cloned() else {
                continue;
            };
            let (state, transport) = (self.state.clone(), self.transport.clone());
            tasks.spawn(async move {
                let outcome = send_one(&state, &*transport, &client, &record, now).await;
                (key, record, outcome)
            });
        }
        while let Some(joined) = tasks.join_next().await {
            let Ok((key, mut record, outcome)) = joined else {
                continue;
            };
            record.attempts += 1;
            match outcome {
                Delivery::Delivered => {
                    store.logout_sessions().remove(key.as_str()).await?;
                    report.delivered += 1;
                    tracing::info!(
                        target: "vti_oidc_provider::audit",
                        event = "logout_token_delivered",
                        client_id = %record.client_id,
                    );
                }
                Delivery::Retry(why) if record.attempts < MAX_ATTEMPTS => {
                    let wait =
                        BACKOFF_SECS[(record.attempts as usize - 1).min(BACKOFF_SECS.len() - 1)];
                    record.next_attempt_at = now + wait;
                    store.logout_sessions().insert(key, &record).await?;
                    report.retried += 1;
                    tracing::warn!(client_id = %record.client_id, %why, "logout token not delivered; will retry");
                }
                Delivery::Retry(why) | Delivery::Refused(why) => {
                    store.logout_sessions().remove(key.as_str()).await?;
                    report.dropped += 1;
                    tracing::warn!(
                        target: "vti_oidc_provider::audit",
                        event = "logout_token_dropped",
                        client_id = %record.client_id,
                        %why,
                    );
                }
            }
        }
        Ok(report)
    }

    /// Run [`Self::tick`] at start and then every [`SWEEP_EVERY`], forever.
    pub async fn run(self: Arc<Self>) {
        loop {
            if let Err(e) = self.tick(now_epoch()).await {
                tracing::warn!(error = %e, "could not sweep logout records");
            }
            tokio::time::sleep(SWEEP_EVERY).await;
        }
    }
}

async fn send_one(
    st: &OpState,
    transport: &dyn LogoutTransport,
    client: &ClientConfig,
    record: &LogoutRecord,
    now: u64,
) -> Delivery {
    let Some(uri) = client.backchannel_logout_uri.as_deref() else {
        return Delivery::Refused("the client has no logout URI".into());
    };
    match logout_token(st, client, record, now).await {
        Ok(token) => transport.deliver(uri, &token).await,
        // A signing fault may pass (a keyring reload); the attempt count bounds it.
        Err(e) => Delivery::Retry(format!("could not sign the logout token: {e}")),
    }
}

#[cfg(test)]
mod tests;
