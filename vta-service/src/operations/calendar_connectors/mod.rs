//! **Calendar connectors** (`vta/calendar/connectors/*`, VTI-CAL-100 – 118): the VTA writes
//! the principal's calendar into a calendar it creates at a provider — Google Calendar,
//! Microsoft 365 / Outlook.com (Graph), or a CalDAV server (Apple iCloud, Fastmail, Nextcloud)
//! — and reads free/busy back.
//!
//! - **Remote first** (VTI-CAL-108): the connector's own calendar is found again rather than
//!   made twice — a CalDAV calendar by its fixed address, a Google one by a marker in its
//!   description, a Microsoft one by a tag in its name — and a CalDAV connector is recorded,
//!   hidden as `provisioning`, before its calendar is made. A creation that does not finish
//!   (refused, or the process stopped) is undone by the sweeper: the calendar deleted at the
//!   server and the record forgotten.
//!
//! - **The record** (`cconn:<id>` in the calendar keyspace): settings and state, never a
//!   credential. Backed up with the calendar.
//! - **The credential** — a Google refresh token, a CalDAV app-specific password — and a
//!   pending grant's PKCE verifier live in the `external_secrets` keyspace, wrapped under the
//!   seed-derived KEK the way imported keys are, and are **left out of backups**: a restored
//!   VTA finds a connector with no credential and shows it `reauthorizationRequired`
//!   (VTI-CAL-106). Never answered, logged or audited.
//! - **Writing** is the calendar sweeper's: each minute [`settle_all`] compares what each
//!   connector should hold with what it wrote (`cconnw:<id>\0<uid>`), and writes the
//!   difference, recording each write once the provider took it. Writes are idempotent — an
//!   entry's identifier is the VTA's, derived from the connector and the event — so a resend
//!   changes nothing; the sweeper is the single retry owner, waiting longer after each failure
//!   and at least as long as the provider asks (VTI-CAL-108, 109). A task never waits on a
//!   provider (VTI-CAL-117).
//! - **Reading back** (`cconnb:<id>`): free/busy intervals only, widened to quarter hours,
//!   merged, within ninety days, read hourly; counted as `going` only in the contexts the
//!   principal named (VTI-CAL-110 – 113) — by [`busy_counted`], which the booking-page supply
//!   and the poll and find-a-time answers read.
//! - **Removing** stops at once, deletes the calendar the VTA created unless asked to keep it,
//!   revokes the grant where the provider offers it, erases the credential and discards what
//!   was read, then forgets the connector (VTI-CAL-116).

pub mod provider;

use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::auth::AuthClaims;
use crate::server::AppState;

use provider::{Fault, FaultCode, Written};

/// One request for a grant at an OAuth provider lives this long (VTI-CAL-101).
pub const AUTHORIZATION_TTL_MINUTES: i64 = 10;
/// Free/busy is read again after this long (VTI-CAL-111: at least hourly).
pub const BUSY_READ_EVERY_MINUTES: i64 = 60;
/// And never sooner than this, but once when reading is turned on (VTI-CAL-111).
pub const BUSY_READ_FLOOR_MINUTES: i64 = 15;
/// How far back and ahead the calendar is written.
const WRITE_PAST_DAYS: i64 = 7;
const WRITE_AHEAD_DAYS: i64 = 400;
/// The longest a failing connector waits between attempts.
const MAX_BACKOFF_SECONDS: i64 = 6 * 3600;

const CREDENTIAL_TYPE: &str = "calendar-connector-credential";
const AUTH_TYPE: &str = "calendar-connector-grant";

/// Minutes added to the clock, so a test can let a grant lapse.
#[cfg(test)]
pub static CLOCK_OFFSET_MINUTES: std::sync::atomic::AtomicI64 =
    std::sync::atomic::AtomicI64::new(0);

/// The time the connector tasks run at.
#[must_use]
pub fn now() -> DateTime<Utc> {
    #[cfg(test)]
    {
        Utc::now()
            + Duration::minutes(CLOCK_OFFSET_MINUTES.load(std::sync::atomic::Ordering::SeqCst))
    }
    #[cfg(not(test))]
    {
        Utc::now()
    }
}

/// Serializes every read-modify-write of a connector record.
static WRITE_LOCK: Mutex<()> = Mutex::const_new(());

/// One pass at a time per connector: the sweeper and a task's kick must not both delete a
/// calendar or write the same entry.
static PASSES: LazyLock<std::sync::Mutex<HashMap<String, std::sync::Arc<Mutex<()>>>>> =
    LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

fn pass_lock(id: &str) -> std::sync::Arc<Mutex<()>> {
    let mut m = PASSES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Forget locks nobody holds or waits on.
    m.retain(|_, l| std::sync::Arc::strong_count(l) > 1);
    m.entry(id.to_string()).or_default().clone()
}

/// Access tokens, held in memory only and never written anywhere.
static ACCESS: LazyLock<Mutex<HashMap<String, (Zeroizing<String>, DateTime<Utc>)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Drop a connector's access token held in memory, so its next pass refreshes.
#[cfg(test)]
pub(crate) async fn forget_access(connector_id: &str) {
    ACCESS.lock().await.remove(connector_id);
}

// ─── the record ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Provider {
    Google,
    Microsoft,
    Caldav,
}

impl Provider {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::Microsoft => "microsoft",
            Self::Caldav => "caldav",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "google" => Self::Google,
            "microsoft" => Self::Microsoft,
            "caldav" => Self::Caldav,
            _ => return None,
        })
    }

    #[must_use]
    pub fn oauth(self) -> bool {
        !matches!(self, Self::Caldav)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ConnectorState {
    Authorizing,
    Active,
    Failing,
    ReauthorizationRequired,
    Removing,
}

impl ConnectorState {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Authorizing => "authorizing",
            Self::Active => "active",
            Self::Failing => "failing",
            Self::ReauthorizationRequired => "reauthorizationRequired",
            Self::Removing => "removing",
        }
    }
}

/// What a community's entries are written as (VTI-CAL-103).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Mode {
    Off,
    Busy,
    Titles,
}

impl Mode {
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "off" => Self::Off,
            "busy" => Self::Busy,
            "titles" => Self::Titles,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommunityWrite {
    pub community: String,
    pub write: Mode,
}

/// What a connector writes of one trust context's calendar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Coverage {
    pub context_id: String,
    pub write: Mode,
    #[serde(default)]
    pub communities: Vec<CommunityWrite>,
}

impl Coverage {
    /// The mode for `community` in this context: its own, else the context's. Events the
    /// principal hosts and events a person invited them to take the context's.
    #[must_use]
    pub fn mode_for(&self, community: &str) -> Mode {
        self.communities
            .iter()
            .find(|c| c.community == community)
            .map_or(self.write, |c| c.write)
    }
}

/// Whether, from where and into which contexts free/busy is read back (VTI-CAL-110 – 113).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BusyChoice {
    pub enabled: bool,
    #[serde(default)]
    pub calendars: Vec<String>,
    #[serde(default)]
    pub context_ids: Vec<String>,
}

/// The last failure: a class and an instant, never the provider's message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LastFault {
    pub code: String,
    pub occurred_at: DateTime<Utc>,
}

/// A calendar connector as the VTA holds it — never a credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Connector {
    pub connector_id: String,
    pub context_id: String,
    pub provider: Provider,
    pub label: String,
    pub state: ConnectorState,
    pub coverage: Vec<Coverage>,
    pub busy: BusyChoice,
    /// CalDAV: the server and account the principal named. Kept, never answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caldav_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caldav_username: Option<String>,
    /// CalDAV: the account's calendar home.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caldav_home: Option<String>,
    /// OAuth: the redirect address the grant was asked for with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
    /// OAuth: the id of the operator's client the grant was made with, so every refresh and
    /// revocation uses that client — a provider may have several (a desktop client for a
    /// loopback redirect, a web client for a browser extension's). Absent on a connector made
    /// before clients were recorded: the client admitting its redirect is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Whether that client is one OpenVTC publishes rather than the operator's own. A built-in
    /// client the operator turns off (`builtin_clients = false`) is no longer offered, and the
    /// connector then needs connecting again through one of the operator's.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub client_builtin: bool,
    /// The scopes the provider granted.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// The connector's own calendar at the provider: Google's id, CalDAV's address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calendar: Option<String>,
    /// The seed generation the credential is wrapped under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_id: Option<u32>,
    /// The seed generation a pending grant's verifier is wrapped under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_seed_id: Option<u32>,
    /// The party that configured it, whose standing each written context needs (VTI-CAL-100).
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_write_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_read_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fault: Option<LastFault>,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_attempt_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub pending_writes: u64,
    /// `remove` asked to keep the provider calendar.
    #[serde(default)]
    pub keep_calendar: bool,
    /// A CalDAV connector recorded before its calendar is made (VTI-CAL-108): answered to no
    /// one, and undone by the sweeper if its creation does not finish.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub provisioning: bool,
}

impl Connector {
    /// Every context a party needs standing in to see this connector (VTI-CAL-100).
    #[must_use]
    pub fn contexts(&self) -> Vec<String> {
        let mut out = vec![self.context_id.clone()];
        out.extend(self.coverage.iter().map(|c| c.context_id.clone()));
        out.extend(self.busy.context_ids.iter().cloned());
        out.sort();
        out.dedup();
        out
    }

    /// The contexts what is read back counts in: those named, else the connector's own.
    #[must_use]
    pub fn counted_contexts(&self) -> Vec<String> {
        if self.busy.context_ids.is_empty() {
            vec![self.context_id.clone()]
        } else {
            self.busy.context_ids.clone()
        }
    }

    /// The connector on the wire (`VtaCalendarConnector`): never a credential, the provider
    /// account's name or address, or an authorization request (VTI-CAL-106).
    #[must_use]
    pub fn to_wire(&self) -> Value {
        let mut v = json!({
            "connectorId": self.connector_id,
            "contextId": self.context_id,
            "provider": self.provider.as_str(),
            "label": self.label,
            "state": self.state.as_str(),
            "coverage": self.coverage.iter().map(|c| {
                let mut cv = json!({ "contextId": c.context_id, "write": mode_str(c.write) });
                if !c.communities.is_empty() {
                    cv["communities"] = json!(c.communities.iter().map(|w| json!({
                        "community": w.community, "write": mode_str(w.write),
                    })).collect::<Vec<_>>());
                }
                cv
            }).collect::<Vec<_>>(),
            "busy": busy_wire(&self.busy),
            "pendingWrites": self.pending_writes,
            "createdAt": stamp(self.created_at),
            "updatedAt": stamp(self.updated_at),
        });
        if let Some(t) = self.last_write_at {
            v["lastWriteAt"] = json!(stamp(t));
        }
        if let Some(t) = self.last_read_at {
            v["lastReadAt"] = json!(stamp(t));
        }
        if let Some(f) = &self.last_fault {
            v["lastFault"] = json!({ "code": f.code, "occurredAt": stamp(f.occurred_at) });
        }
        v
    }
}

fn mode_str(m: Mode) -> &'static str {
    match m {
        Mode::Off => "off",
        Mode::Busy => "busy",
        Mode::Titles => "titles",
    }
}

fn busy_wire(b: &BusyChoice) -> Value {
    let mut v = json!({ "enabled": b.enabled });
    if !b.calendars.is_empty() {
        v["calendars"] = json!(b.calendars);
    }
    if !b.context_ids.is_empty() {
        v["contextIds"] = json!(b.context_ids);
    }
    v
}

fn stamp(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn random_token(bytes: usize) -> String {
    use base64::Engine as _;
    use rand::Rng as _;
    let mut b = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn new_connector_id() -> String {
    use rand::RngExt as _;
    const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::rng();
    let tail: String = (0..24)
        .map(|_| ALNUM[rng.random_range(0..ALNUM.len())] as char)
        .collect();
    format!("cconn_{tail}")
}

fn digest(s: &str) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(s.as_bytes()))
}

fn record_key(id: &str) -> String {
    format!("cconn:{id}")
}

fn written_prefix(id: &str) -> String {
    format!("cconnw:{id}\0")
}

fn busy_key(id: &str) -> String {
    format!("cconnb:{id}")
}

fn credential_key(id: &str) -> String {
    format!("cconn:{id}")
}

fn auth_key(id: &str) -> String {
    format!("cconn-auth:{id}")
}

/// # Errors
/// A store failure.
pub async fn get(ks: &KeyspaceHandle, id: &str) -> Result<Option<Connector>, AppError> {
    ks.get(record_key(id)).await
}

/// # Errors
/// A store failure.
pub async fn put(ks: &KeyspaceHandle, c: &Connector) -> Result<(), AppError> {
    ks.insert(record_key(&c.connector_id), c).await
}

/// Every connector the VTA holds, newest first.
///
/// # Errors
/// A store failure.
pub async fn all(ks: &KeyspaceHandle) -> Result<Vec<Connector>, AppError> {
    let mut out: Vec<Connector> = ks
        .prefix_iter_raw("cconn:")
        .await?
        .into_iter()
        .filter_map(|(_, raw)| serde_json::from_slice(&raw).ok())
        .collect();
    out.sort_by(|a, b| (b.created_at, &b.connector_id).cmp(&(a.created_at, &a.connector_id)));
    Ok(out)
}

/// Whether `auth` may see `c`: standing in every context it writes or counts busy time in
/// (VTI-CAL-100).
#[must_use]
pub fn visible(auth: &AuthClaims, c: &Connector) -> bool {
    !c.provisioning && c.contexts().iter().all(|ctx| auth.has_context_access(ctx))
}

// ─── credentials, sealed at rest ─────────────────────────────────────────

async fn seed(
    state: &AppState,
    seed_id: Option<u32>,
) -> Result<(u32, Zeroizing<Vec<u8>>), AppError> {
    let id = match seed_id {
        Some(i) => i,
        None => vta_keys::seeds::get_active_seed_id(&state.keys_ks)
            .await
            .map_err(|e| AppError::Internal(format!("active seed id: {e}")))?,
    };
    let bytes = vta_keys::seeds::load_seed_bytes(&state.keys_ks, &*state.seed_store, Some(id))
        .await
        .map_err(|e| AppError::Internal(format!("load seed: {e}")))?;
    Ok((id, bytes))
}

/// Wrap and keep `secret` under `key_id` in the `external_secrets` keyspace, under the active
/// seed generation, which is returned.
async fn wrap(state: &AppState, key_id: &str, ty: &str, secret: &[u8]) -> Result<u32, AppError> {
    let (id, seed) = seed(state, None).await?;
    vta_keys::imported::store_secret(
        &state.external_secrets_ks,
        &state.keys_ks,
        &seed,
        key_id,
        ty,
        secret,
    )
    .await?;
    Ok(id)
}

/// Unwrap what [`wrap`] kept; `None` when nothing is kept (after a restore, which carries no
/// credential).
async fn unwrap(
    state: &AppState,
    key_id: &str,
    ty: &str,
    seed_id: Option<u32>,
) -> Result<Option<Zeroizing<Vec<u8>>>, AppError> {
    if state
        .external_secrets_ks
        .get_raw(format!("secret:{key_id}"))
        .await?
        .is_none()
    {
        return Ok(None);
    }
    let (_, seed) = seed(state, seed_id).await?;
    Ok(Some(Zeroizing::new(
        vta_keys::imported::load_secret(
            &state.external_secrets_ks,
            &state.keys_ks,
            &seed,
            key_id,
            ty,
        )
        .await?,
    )))
}

async fn erase(state: &AppState, key_id: &str) -> Result<(), AppError> {
    vta_keys::imported::delete_secret(&state.external_secrets_ks, key_id).await
}

/// Keep the credential (a refresh token or a password) for `c`.
async fn keep_credential(
    state: &AppState,
    c: &mut Connector,
    secret: &str,
) -> Result<(), AppError> {
    c.seed_id = Some(
        wrap(
            state,
            &credential_key(&c.connector_id),
            CREDENTIAL_TYPE,
            secret.as_bytes(),
        )
        .await?,
    );
    Ok(())
}

async fn credential(
    state: &AppState,
    c: &Connector,
) -> Result<Option<Zeroizing<String>>, AppError> {
    let Some(raw) = unwrap(
        state,
        &credential_key(&c.connector_id),
        CREDENTIAL_TYPE,
        c.seed_id,
    )
    .await?
    else {
        return Ok(None);
    };
    std::str::from_utf8(&raw)
        .map(|s| Some(Zeroizing::new(s.to_string())))
        .map_err(|_| AppError::Internal("a connector credential is not UTF-8".into()))
}

/// A pending grant: the digest of its `state`, the PKCE verifier, the redirect address and
/// when it lapses. Kept wrapped, never answered.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PendingGrant {
    state_digest: String,
    verifier: String,
    redirect_uri: String,
    expires_at: DateTime<Utc>,
    /// The id of the operator's client the grant was asked for with: the code is redeemed
    /// with it, and it becomes the connector's client only once redeemed — an abandoned
    /// reauthorization leaves the connector on the client its credential was issued to.
    #[serde(default)]
    client_id: Option<String>,
}

impl Drop for PendingGrant {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.verifier);
    }
}

async fn pending_grant(state: &AppState, c: &Connector) -> Result<Option<PendingGrant>, AppError> {
    let Some(raw) = unwrap(state, &auth_key(&c.connector_id), AUTH_TYPE, c.auth_seed_id).await?
    else {
        return Ok(None);
    };
    serde_json::from_slice(&raw)
        .map(Some)
        .map_err(|_| AppError::Internal("a pending grant does not read".into()))
}

/// The authorization request a client opens in the principal's browser
/// (`VtaCalendarConnectorAuthorization`).
pub struct Authorization {
    pub url: String,
    pub state: String,
    pub expires_at: DateTime<Utc>,
}

impl Authorization {
    #[must_use]
    pub fn to_wire(&self) -> Value {
        json!({ "url": self.url, "state": self.state, "expiresAt": stamp(self.expires_at) })
    }
}

/// Begin a grant at the connector's OAuth provider: mint a `state` of 256 bits and a PKCE
/// verifier, keep both (the state only as its digest), and answer where the principal grants
/// access (VTI-CAL-101). A new request replaces an older one.
async fn begin_grant(
    state: &AppState,
    c: &mut Connector,
    client: &vta_config::OAuthClientConfig,
    redirect_uri: &str,
    now: DateTime<Utc>,
) -> Result<Authorization, AppError> {
    let st = random_token(32);
    let verifier = Zeroizing::new(random_token(32));
    let expires_at = now + Duration::minutes(AUTHORIZATION_TTL_MINUTES);
    let grant = PendingGrant {
        state_digest: digest(&st),
        verifier: verifier.to_string(),
        redirect_uri: redirect_uri.to_string(),
        expires_at,
        client_id: Some(client.client_id.clone()),
    };
    let raw =
        Zeroizing::new(serde_json::to_vec(&grant).map_err(|e| AppError::Internal(e.to_string()))?);
    c.auth_seed_id = Some(wrap(state, &auth_key(&c.connector_id), AUTH_TYPE, &raw).await?);
    c.redirect_uri = Some(redirect_uri.to_string());
    let url = match c.provider {
        Provider::Google => provider::google_authorize_url(
            &client.client_id,
            redirect_uri,
            &st,
            &verifier,
            c.busy.enabled,
        ),
        Provider::Microsoft => provider::microsoft_authorize_url(
            &client.client_id,
            client.tenant.as_deref(),
            redirect_uri,
            &st,
            &verifier,
        ),
        Provider::Caldav => {
            return Err(AppError::Internal(
                "no OAuth grant for this provider".into(),
            ));
        }
    };
    Ok(Authorization {
        url,
        state: st,
        expires_at,
    })
}

// ─── what a task asks ────────────────────────────────────────────────────

/// Why a connector task is refused: each maps to the task's own declared code.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    NotFound,
    PermissionDenied(String),
    ProviderUnavailable,
    ParametersInvalid(String),
    RedirectInvalid,
    CoverageInvalid(String),
    EndpointInvalid,
    SecretInvalid(String),
    CredentialRejected,
    ProviderUnreachable,
    ProviderRefused,
    LimitReached(usize),
    Removing,
    StateMismatch,
    AuthorizationExpired,
    AuthorizationDenied,
    ScopeInsufficient,
    Store(String),
}

impl From<AppError> for Refusal {
    fn from(e: AppError) -> Self {
        Self::Store(e.to_string())
    }
}

fn str_of<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

/// `coverage` as asked: each context once, each community once within it, every one the
/// caller has standing in.
fn coverage_of(auth: &AuthClaims, v: &Value) -> Result<Vec<Coverage>, Refusal> {
    let mut out: Vec<Coverage> = Vec::new();
    for item in v.as_array().into_iter().flatten() {
        let ctx = str_of(item, "contextId").unwrap_or_default().to_string();
        if out.iter().any(|c| c.context_id == ctx) {
            return Err(Refusal::CoverageInvalid(format!(
                "context {ctx} is named twice"
            )));
        }
        if !auth.has_context_access(&ctx) {
            return Err(Refusal::CoverageInvalid(
                "coverage names a context you have no standing in".into(),
            ));
        }
        let write = str_of(item, "write")
            .and_then(Mode::parse)
            .unwrap_or(Mode::Off);
        let mut communities: Vec<CommunityWrite> = Vec::new();
        for cw in item
            .get("communities")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let community = str_of(cw, "community").unwrap_or_default().to_string();
            if communities.iter().any(|c| c.community == community) {
                return Err(Refusal::CoverageInvalid(format!(
                    "community {community} is named twice in context {ctx}"
                )));
            }
            communities.push(CommunityWrite {
                community,
                write: str_of(cw, "write")
                    .and_then(Mode::parse)
                    .unwrap_or(Mode::Off),
            });
        }
        out.push(Coverage {
            context_id: ctx,
            write,
            communities,
        });
    }
    Ok(out)
}

fn busy_of(auth: &AuthClaims, v: Option<&Value>) -> Result<BusyChoice, Refusal> {
    let Some(v) = v else {
        return Ok(BusyChoice::default());
    };
    let strings = |k: &str| -> Vec<String> {
        v.get(k)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect()
    };
    let b = BusyChoice {
        enabled: v.get("enabled").and_then(Value::as_bool).unwrap_or(false),
        calendars: strings("calendars"),
        context_ids: strings("contextIds"),
    };
    if !b.context_ids.iter().all(|c| auth.has_context_access(c)) {
        return Err(Refusal::CoverageInvalid(
            "busy.contextIds names a context you have no standing in".into(),
        ));
    }
    Ok(b)
}

/// The CalDAV password a request carries, opened: sealed to one of this VTA's wrapping keys,
/// naming the same server and account (VTI-CAL-106).
async fn open_password(
    state: &AppState,
    sealed: &str,
    endpoint: &str,
    username: &str,
) -> Result<Zeroizing<String>, Refusal> {
    use vta_sdk::sealed_transfer::SealedPayloadV1;
    let (opened, _) = state
        .wrapping_cache
        .open_sealed(sealed)
        .await
        .map_err(|_| {
            Refusal::SecretInvalid(
                "the password does not open as a bundle sealed to this VTA".into(),
            )
        })?;
    let SealedPayloadV1::CalendarCredential(p) = opened.payload else {
        return Err(Refusal::SecretInvalid(
            "the bundle does not carry a calendar credential".into(),
        ));
    };
    if p.endpoint != endpoint || p.username != username {
        return Err(Refusal::SecretInvalid(
            "the bundle was sealed for another server or account".into(),
        ));
    }
    if p.password.is_empty() {
        return Err(Refusal::SecretInvalid(
            "the sealed password is empty".into(),
        ));
    }
    Ok(Zeroizing::new(p.password.clone()))
}

fn caldav_fault(f: Fault) -> Refusal {
    match f.code {
        FaultCode::CredentialRejected | FaultCode::GrantRevoked => Refusal::CredentialRejected,
        FaultCode::ProviderRefused => Refusal::EndpointInvalid,
        _ => Refusal::ProviderUnreachable,
    }
}

fn caldav_slug(id: &str) -> String {
    format!(
        "vti-{}",
        id.trim_start_matches("cconn_").to_ascii_lowercase()
    )
}

/// The OAuth clients offered for `p` (VTI-CAL-107): the operator's own, then the ones OpenVTC
/// publishes unless the operator turned them off. `None` when there are none.
fn oauth_provider(
    cfg: &vta_config::CalendarConnectorsConfig,
    p: Provider,
) -> Option<vta_config::OAuthProviderConfig> {
    match p {
        Provider::Google => cfg.google_clients(),
        Provider::Microsoft => cfg.microsoft_clients(),
        Provider::Caldav => None,
    }
    .filter(vta_config::OAuthProviderConfig::is_offered)
}

/// The client a connector's grant was made with: the one its record names, or — for a
/// connector made before clients were recorded — the one admitting its redirect, else the
/// first. `None` when the operator no longer registers it.
fn connector_client(
    cfg: &vta_config::CalendarConnectorsConfig,
    c: &Connector,
) -> Option<vta_config::OAuthClientConfig> {
    let pc = oauth_provider(cfg, c.provider)?;
    match (&c.client_id, &c.redirect_uri) {
        (Some(id), _) => pc.client_by_id(id),
        (None, Some(r)) => pc.client_for_redirect(r),
        (None, None) => pc.all_clients().into_iter().next(),
    }
}

async fn audit(state: &AppState, action: &str, actor: &str, c: &Connector, detail: &str) {
    vta_audit::record_with_detail_best_effort(
        &state.audit_sink,
        action,
        actor,
        None,
        "success",
        Some("trust-task"),
        Some(&c.context_id),
        Some(&format!(
            "connector {} ({}){}",
            c.connector_id,
            c.provider.as_str(),
            if detail.is_empty() {
                String::new()
            } else {
                format!(": {detail}")
            }
        )),
    )
    .await;
}

/// `vta/calendar/connectors/create/0.1`: the connector, and for an OAuth provider where the
/// principal grants access.
///
/// # Errors
/// A [`Refusal`].
pub async fn create(
    state: &AppState,
    auth: &AuthClaims,
    p: &Value,
    now: DateTime<Utc>,
) -> Result<(Connector, Option<Authorization>), Refusal> {
    let ctx = str_of(p, "contextId").unwrap_or_default().to_string();
    if !auth.has_context_access(&ctx) {
        return Err(Refusal::PermissionDenied(
            "no standing in this trust context".into(),
        ));
    }
    let coverage = coverage_of(auth, p.get("coverage").unwrap_or(&Value::Null))?;
    let busy = busy_of(auth, p.get("busy"))?;
    let provider = str_of(p, "provider")
        .and_then(Provider::parse)
        .ok_or_else(|| Refusal::ParametersInvalid("unknown provider".into()))?;
    let cfg = state.config.read().await.calendar.connectors.clone();
    let redirect = str_of(p, "redirectUri");
    let caldav = p.get("caldav");
    // Which providers this VTA offers (VTI-CAL-107).
    let offered = oauth_provider(&cfg, provider);
    if (provider.oauth() && offered.is_none()) || (provider == Provider::Caldav && !cfg.caldav) {
        return Err(Refusal::ProviderUnavailable);
    }
    if provider.oauth() && (redirect.is_none() || caldav.is_some()) {
        return Err(Refusal::ParametersInvalid(
            "an OAuth provider takes `redirectUri` and no `caldav`".into(),
        ));
    }
    if provider == Provider::Caldav && (caldav.is_none() || redirect.is_some()) {
        return Err(Refusal::ParametersInvalid(
            "`caldav` takes `caldav` and no `redirectUri`".into(),
        ));
    }
    // The client whose redirect addresses admit the one named (VTI-CAL-102).
    let client = match (offered.as_ref(), redirect) {
        (Some(pc), Some(r)) => Some(pc.client_for_redirect(r).ok_or(Refusal::RedirectInvalid)?),
        _ => None,
    };
    if all(&state.calendar_ks).await?.len() >= cfg.limit {
        return Err(Refusal::LimitReached(cfg.limit));
    }
    let label = str_of(p, "label").unwrap_or_default().to_string();
    let mut c = Connector {
        connector_id: new_connector_id(),
        context_id: ctx,
        provider,
        label,
        state: ConnectorState::Authorizing,
        coverage,
        busy,
        caldav_endpoint: None,
        caldav_username: None,
        caldav_home: None,
        redirect_uri: None,
        client_id: None,
        client_builtin: false,
        scopes: Vec::new(),
        calendar: None,
        seed_id: None,
        auth_seed_id: None,
        created_by: auth.did.clone(),
        created_at: now,
        updated_at: now,
        last_write_at: None,
        last_read_at: None,
        last_fault: None,
        attempts: 0,
        next_attempt_at: None,
        pending_writes: 0,
        keep_calendar: false,
        provisioning: false,
    };
    if let (Some(client), Some(r)) = (client, redirect) {
        let a = begin_grant(state, &mut c, &client, r, now).await?;
        let _g = WRITE_LOCK.lock().await;
        put(&state.calendar_ks, &c).await?;
        drop(_g);
        audit(state, "calendar.connector.create", &auth.did, &c, "").await;
        return Ok((c, Some(a)));
    }
    // CalDAV: the server, the account and the sealed password (VTI-CAL-106, 107).
    let cd = caldav.unwrap_or(&Value::Null);
    let endpoint = str_of(cd, "endpoint").unwrap_or_default().to_string();
    let username = str_of(cd, "username").unwrap_or_default().to_string();
    if !caldav_host_allowed(&cfg, &endpoint) || !provider::reachable(&endpoint) {
        return Err(Refusal::EndpointInvalid);
    }
    let password = open_password(
        state,
        str_of(cd, "sealedPassword").unwrap_or_default(),
        &endpoint,
        &username,
    )
    .await?;
    let dav = provider::Caldav {
        endpoint: &endpoint,
        username: &username,
        password: &password,
    };
    // Reading the account's calendar home changes nothing at the server.
    let home = dav.home().await.map_err(caldav_fault)?;
    let slug = caldav_slug(&c.connector_id);
    let Some(calendar) = provider::Caldav::calendar_url(&home, &slug) else {
        return Err(Refusal::EndpointInvalid);
    };
    // Remote first (VTI-CAL-108): the connector, its credential and the calendar's fixed
    // address are recorded — hidden as `provisioning` — before anything is made at the server,
    // so a creation that does not finish leaves a record the sweeper undoes, never an
    // unrecorded calendar.
    keep_credential(state, &mut c, &password).await?;
    c.caldav_endpoint = Some(endpoint.clone());
    c.caldav_username = Some(username.clone());
    c.caldav_home = Some(home.clone());
    c.calendar = Some(calendar);
    c.provisioning = true;
    {
        let _g = WRITE_LOCK.lock().await;
        put(&state.calendar_ks, &c).await?;
    }
    if let Err(f) = dav.create_calendar(&home, &slug).await {
        // The calendar may have been made even so (an answer lost): the sweeper deletes it
        // at its fixed address and forgets the connector.
        change(state, &c.connector_id, |r| {
            r.state = ConnectorState::Removing;
            r.keep_calendar = false;
        })
        .await?;
        kick(state, &c.connector_id);
        return Err(caldav_fault(f));
    }
    let Some(c) = change(state, &c.connector_id, |r| {
        r.provisioning = false;
        r.state = ConnectorState::Active;
    })
    .await?
    else {
        return Err(Refusal::Store("the connector record vanished".into()));
    };
    audit(state, "calendar.connector.create", &auth.did, &c, "").await;
    kick(state, &c.connector_id);
    Ok((c, None))
}

fn caldav_host_allowed(cfg: &vta_config::CalendarConnectorsConfig, endpoint: &str) -> bool {
    if cfg.caldav_hosts.is_empty() {
        return true;
    }
    url::Url::parse(endpoint)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .is_some_and(|h| cfg.caldav_hosts.iter().any(|a| a.eq_ignore_ascii_case(&h)))
}

/// A connector the caller may see, or `notFound` (VTI-CAL-100).
///
/// # Errors
/// `notFound`, or a store failure.
pub async fn visible_one(
    state: &AppState,
    auth: &AuthClaims,
    id: &str,
) -> Result<Connector, Refusal> {
    match get(&state.calendar_ks, id).await? {
        Some(c) if visible(auth, &c) => Ok(c),
        _ => Err(Refusal::NotFound),
    }
}

/// `vta/calendar/connectors/authorize/complete/0.1`.
///
/// # Errors
/// A [`Refusal`].
pub async fn complete(
    state: &AppState,
    auth: &AuthClaims,
    p: &Value,
    now: DateTime<Utc>,
) -> Result<Connector, Refusal> {
    let id = str_of(p, "connectorId").unwrap_or_default();
    let mut c = visible_one(state, auth, id).await?;
    let Some(grant) = pending_grant(state, &c).await? else {
        return Err(Refusal::NotFound);
    };
    // Item 3: the state issued for this connector, once, before it lapses.
    let presented = digest(str_of(p, "state").unwrap_or_default());
    if !constant_eq(presented.as_bytes(), grant.state_digest.as_bytes()) {
        return Err(Refusal::StateMismatch);
    }
    if grant.expires_at <= now {
        erase(state, &auth_key(id)).await?;
        return Err(Refusal::AuthorizationExpired);
    }
    // Item 6.
    if p.get("providerError").is_some() || p.get("code").is_none() {
        erase(state, &auth_key(id)).await?;
        return Err(Refusal::AuthorizationDenied);
    }
    let code = Zeroizing::new(str_of(p, "code").unwrap_or_default().to_string());
    let cfg = state.config.read().await.calendar.connectors.clone();
    // The client the grant was asked for with; one the operator has since removed is refused.
    let client = match &grant.client_id {
        Some(cid) => oauth_provider(&cfg, c.provider).and_then(|pc| pc.client_by_id(cid)),
        None => connector_client(&cfg, &c),
    };
    let Some(client) = client else {
        return Err(Refusal::ProviderRefused);
    };
    let oc = provider::OAuthClient {
        client_id: &client.client_id,
        client_secret: client.client_secret.as_deref(),
    };
    // Item 4.
    let redeemed = match c.provider {
        Provider::Microsoft => {
            provider::microsoft_redeem(
                &oc,
                client.tenant.as_deref(),
                &grant.redirect_uri,
                &code,
                &grant.verifier,
            )
            .await
        }
        _ => {
            provider::google_redeem(
                oc.client_id,
                oc.client_secret,
                &grant.redirect_uri,
                &code,
                &grant.verifier,
            )
            .await
        }
    };
    let tokens = match redeemed {
        Ok(t) => t,
        // Not accepted yet: the state stands for a retry within its lifetime.
        Err(provider::RedeemError::Unreachable) => return Err(Refusal::ProviderUnreachable),
        Err(provider::RedeemError::Refused) => {
            erase(state, &auth_key(id)).await?;
            return Err(Refusal::ProviderRefused);
        }
    };
    erase(state, &auth_key(id)).await?;
    let granted_enough = match c.provider {
        Provider::Microsoft => provider::microsoft_scope_ok(&tokens.scopes),
        _ => provider::google_scopes(c.busy.enabled)
            .iter()
            .all(|s| tokens.scopes.iter().any(|g| g == s)),
    };
    let Some(refresh) = tokens.refresh_token.as_ref() else {
        return Err(Refusal::ProviderRefused);
    };
    if !granted_enough {
        // Microsoft offers no revocation of one grant (VTI-CAL-116); nothing is kept of it.
        if c.provider == Provider::Google {
            provider::google_revoke(refresh).await;
        }
        return Err(Refusal::ScopeInsufficient);
    }
    // Item 5: the refresh token kept sealed, the connector's own calendar created.
    let renewal = c.seed_id.is_some();
    keep_credential(state, &mut c, refresh).await?;
    // The credential was issued to this client: every refresh uses it from now on.
    c.client_id = Some(client.client_id.clone());
    c.client_builtin = cfg.is_builtin(&client.client_id);
    ACCESS.lock().await.insert(
        c.connector_id.clone(),
        (tokens.access_token.clone(), tokens.expires_at),
    );
    c.scopes = tokens.scopes.clone();
    if c.calendar.is_none() {
        // Found again if an earlier attempt made it; a provider that does not answer now
        // leaves it to the sweeper (VTI-CAL-117).
        let marker = provider::calendar_marker(&c.connector_id);
        c.calendar = match c.provider {
            Provider::Microsoft => {
                provider::graph_ensure_calendar(&tokens.access_token, &marker).await
            }
            _ => provider::google_ensure_calendar(&tokens.access_token, &marker).await,
        }
        .ok();
    }
    c.state = ConnectorState::Active;
    c.attempts = 0;
    c.next_attempt_at = None;
    c.updated_at = now;
    let _g = WRITE_LOCK.lock().await;
    put(&state.calendar_ks, &c).await?;
    drop(_g);
    audit(
        state,
        if renewal {
            "calendar.connector.grant.renew"
        } else {
            "calendar.connector.grant.complete"
        },
        &auth.did,
        &c,
        "",
    )
    .await;
    kick(state, &c.connector_id);
    Ok(c)
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `vta/calendar/connectors/update/0.1`: the connector, and an authorization request where a
/// new grant was asked for.
///
/// # Errors
/// A [`Refusal`].
pub async fn update(
    state: &AppState,
    auth: &AuthClaims,
    p: &Value,
    now: DateTime<Utc>,
) -> Result<(Connector, Option<Authorization>), Refusal> {
    let id = str_of(p, "connectorId").unwrap_or_default();
    let mut c = visible_one(state, auth, id).await?;
    if c.state == ConnectorState::Removing {
        return Err(Refusal::Removing);
    }
    let changes = ["label", "coverage", "busy", "reauthorize", "caldavPassword"];
    if !changes.iter().any(|k| p.get(*k).is_some()) {
        return Err(Refusal::ParametersInvalid(
            "nothing was asked to change".into(),
        ));
    }
    if (p.get("reauthorize").is_some() && !c.provider.oauth())
        || (p.get("caldavPassword").is_some() && c.provider.oauth())
    {
        return Err(Refusal::ParametersInvalid(
            "`reauthorize` is an OAuth provider's, `caldavPassword` a CalDAV server's".into(),
        ));
    }
    let mut changed: Vec<&str> = Vec::new();
    if let Some(cov) = p.get("coverage") {
        c.coverage = coverage_of(auth, cov)?;
        changed.push("coverage");
    }
    let was_reading = c.busy.enabled;
    if p.get("busy").is_some() {
        c.busy = busy_of(auth, p.get("busy"))?;
        changed.push("busy");
    }
    if let Some(l) = str_of(p, "label") {
        c.label = l.to_string();
        changed.push("label");
    }
    let cfg = state.config.read().await.calendar.connectors.clone();
    let offered = oauth_provider(&cfg, c.provider);
    let mut authorization = None;
    let reauthorize = p
        .pointer("/reauthorize/redirectUri")
        .and_then(Value::as_str);
    // Reading turned on at a provider that granted no free/busy: a new grant is asked for
    // where the redirect is known (VTI-CAL-105).
    let needs_scope = c.provider == Provider::Google
        && c.busy.enabled
        && !c.scopes.is_empty()
        && !provider::google_scopes(true)
            .iter()
            .all(|s| c.scopes.iter().any(|g| g == s));
    let redirect = reauthorize
        .map(str::to_string)
        .or_else(|| needs_scope.then(|| c.redirect_uri.clone()).flatten());
    if let Some(r) = redirect {
        let Some(pc) = offered else {
            return Err(Refusal::ProviderRefused);
        };
        // The client admitting this redirect, which may be another than the one the current
        // credential was issued to (a grant renewed from the browser extension rather than
        // `pnm`): it becomes the connector's client once the new grant is redeemed.
        let Some(client) = pc.client_for_redirect(&r) else {
            return Err(Refusal::RedirectInvalid);
        };
        authorization = Some(begin_grant(state, &mut c, &client, &r, now).await?);
        changed.push("reauthorize");
    }
    if let Some(sealed) = str_of(p, "caldavPassword") {
        let (Some(endpoint), Some(username)) =
            (c.caldav_endpoint.clone(), c.caldav_username.clone())
        else {
            return Err(Refusal::ParametersInvalid(
                "this connector names no CalDAV account".into(),
            ));
        };
        let password = open_password(state, sealed, &endpoint, &username).await?;
        // Item 6: confirmed with the server before the old one is erased.
        let dav = provider::Caldav {
            endpoint: &endpoint,
            username: &username,
            password: &password,
        };
        dav.home().await.map_err(caldav_fault)?;
        keep_credential(state, &mut c, &password).await?;
        if c.state == ConnectorState::ReauthorizationRequired {
            c.state = ConnectorState::Active;
            c.attempts = 0;
            c.next_attempt_at = None;
        }
        changed.push("password");
    }
    // Item 4: reading turned off discards what was read (VTI-CAL-111).
    if !c.busy.enabled {
        state.calendar_ks.remove(busy_key(&c.connector_id)).await?;
        c.last_read_at = None;
    } else if !was_reading {
        // Read once at once.
        c.last_read_at = None;
    }
    c.updated_at = now;
    // A change of mode is written at once rather than at the next backoff (VTI-CAL-109).
    c.next_attempt_at = None;
    let _g = WRITE_LOCK.lock().await;
    put(&state.calendar_ks, &c).await?;
    drop(_g);
    audit(
        state,
        "calendar.connector.update",
        &auth.did,
        &c,
        &changed.join(", "),
    )
    .await;
    kick(state, &c.connector_id);
    Ok((c, authorization))
}

/// `vta/calendar/connectors/remove/0.1`: stop at once and answer the connector `removing`;
/// the sweeper does the rest (VTI-CAL-116).
///
/// # Errors
/// A [`Refusal`].
pub async fn begin_remove(
    state: &AppState,
    auth: &AuthClaims,
    p: &Value,
    now: DateTime<Utc>,
) -> Result<Connector, Refusal> {
    let id = str_of(p, "connectorId").unwrap_or_default();
    let mut c = visible_one(state, auth, id).await?;
    if c.state == ConnectorState::Removing {
        return Ok(c);
    }
    c.state = ConnectorState::Removing;
    c.keep_calendar = p
        .get("keepCalendar")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    c.updated_at = now;
    c.next_attempt_at = None;
    c.attempts = 0;
    // Busy time stops counting at once.
    state.calendar_ks.remove(busy_key(id)).await?;
    erase(state, &auth_key(id)).await?;
    let _g = WRITE_LOCK.lock().await;
    put(&state.calendar_ks, &c).await?;
    drop(_g);
    audit(state, "calendar.connector.remove", &auth.did, &c, "").await;
    kick(state, &c.connector_id);
    Ok(c)
}

// ─── writing, reading back, removing (the sweeper) ───────────────────────

/// Run one pass over `id` now, in the background (VTI-CAL-117).
pub fn kick(state: &AppState, id: &str) {
    let state = state.clone();
    let id = id.to_string();
    tokio::spawn(async move {
        if let Err(e) = settle_one(&state, &id, Utc::now()).await {
            tracing::warn!(error = %e, "a calendar connector pass failed; the sweeper tries again");
        }
    });
}

/// One entry the connector should hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Desired {
    pub uid: String,
    pub written: Written,
}

/// What was written of one entry: the digest of its content, and — where the provider names
/// entries itself (Microsoft) — the identifier it answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WrittenRow {
    digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider_id: Option<String>,
}

/// The identifier of an entry at the provider: derived from the connector and the event, so
/// never the same across connectors or feeds (VTI-CAL-109). Lowercase hex, which Google's
/// event-id alphabet and a CalDAV UID both admit.
#[must_use]
pub fn entry_uid(connector: &str, community: &str, event: &str) -> String {
    let d = digest(&format!(
        "vti-cal-connector-uid\0{connector}\0{community}\0{event}"
    ));
    d[..40].to_string()
}

fn written_digest(w: &Written) -> String {
    digest(&format!(
        "{}\0{}\0{}",
        stamp(w.start),
        stamp(w.end),
        w.title.as_deref().unwrap_or("\u{0}")
    ))
}

/// Whether `did` may still act in `ctx`: an ACL entry, live, whose scope covers it
/// (VTI-CAL-100).
async fn standing(state: &AppState, did: &str, ctx: &str, now: DateTime<Utc>) -> bool {
    match vti_common::acl::get_acl_entry(&state.acl_ks, did).await {
        Ok(Some(e)) => {
            !e.is_expired(u64::try_from(now.timestamp()).unwrap_or(0)) && e.can_act_in(ctx)
        }
        _ => false,
    }
}

/// What `c` should hold now (VTI-CAL-103, 104, 109): each covered context's entries the
/// configuring party still has standing in, as the context's or community's mode allows. A
/// notified entry is at most busy time; an event cancelled, a notification withdrawn or a
/// registration ended is not held; an action item and an agenda session are not written.
///
/// # Errors
/// A store failure.
pub async fn desired(
    state: &AppState,
    c: &Connector,
    now: DateTime<Utc>,
) -> Result<Vec<Desired>, AppError> {
    let mut out: BTreeMap<String, Desired> = BTreeMap::new();
    for cov in &c.coverage {
        if cov.write == Mode::Off && cov.communities.iter().all(|w| w.write == Mode::Off) {
            continue;
        }
        if !standing(state, &c.created_by, &cov.context_id, now).await {
            continue;
        }
        let listed = crate::operations::calendar::list(
            state,
            std::slice::from_ref(&cov.context_id),
            now - Duration::days(WRITE_PAST_DAYS),
            now + Duration::days(WRITE_AHEAD_DAYS),
            &[],
            true,
            false,
        )
        .await?;
        for l in listed {
            let w = &l.wire;
            if w.get("actionItem").is_some() || l.end <= l.start {
                continue;
            }
            let mode = cov.mode_for(&l.community);
            if mode == Mode::Off {
                continue;
            }
            let title = if l.tier == "notified" {
                if w.get("withdrawn").and_then(Value::as_bool) == Some(true) {
                    continue;
                }
                None
            } else {
                if w.pointer("/event/status").and_then(Value::as_str) == Some("cancelled") {
                    continue;
                }
                let hosting = w.get("hosting").and_then(Value::as_bool) == Some(true);
                let status = w.get("registrationStatus").and_then(Value::as_str);
                if !hosting && !matches!(status, Some("going" | "maybe" | "pending" | "waitlisted"))
                {
                    continue;
                }
                (mode == Mode::Titles)
                    .then(|| {
                        w.pointer("/event/title")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .flatten()
            };
            let uid = entry_uid(&c.connector_id, &l.community, &l.event_id);
            out.entry(uid.clone()).or_insert(Desired {
                uid,
                written: Written {
                    start: l.start,
                    end: l.end,
                    title,
                },
            });
        }
    }
    Ok(out.into_values().collect())
}

async fn written_rows(
    ks: &KeyspaceHandle,
    id: &str,
) -> Result<BTreeMap<String, WrittenRow>, AppError> {
    let prefix = written_prefix(id);
    Ok(ks
        .prefix_iter_raw(prefix.clone())
        .await?
        .into_iter()
        .filter_map(|(k, raw)| {
            let uid = std::str::from_utf8(&k)
                .ok()?
                .strip_prefix(&prefix)?
                .to_string();
            Some((uid, serde_json::from_slice(&raw).ok()?))
        })
        .collect())
}

/// An open session at the provider.
enum Session {
    Google(Zeroizing<String>),
    Microsoft(Zeroizing<String>),
    Caldav {
        endpoint: String,
        username: String,
        password: Zeroizing<String>,
    },
}

impl Session {
    fn dav(&self) -> Option<provider::Caldav<'_>> {
        match self {
            Self::Caldav {
                endpoint,
                username,
                password,
            } => Some(provider::Caldav {
                endpoint,
                username,
                password,
            }),
            Self::Google(_) | Self::Microsoft(_) => None,
        }
    }

    /// Write one entry; returns the provider's identifier where it names entries itself.
    async fn upsert(
        &self,
        cal: &str,
        uid: &str,
        known: Option<&str>,
        w: &Written,
    ) -> Result<Option<String>, Fault> {
        match self {
            Self::Google(t) => provider::google_upsert(t, cal, uid, w).await.map(|()| None),
            Self::Microsoft(t) => provider::graph_upsert(t, cal, uid, known, w)
                .await
                .map(Some),
            Self::Caldav { .. } => self
                .dav()
                .expect("caldav")
                .upsert(cal, uid, w)
                .await
                .map(|()| None),
        }
    }

    async fn delete(&self, cal: &str, uid: &str, known: Option<&str>) -> Result<(), Fault> {
        match self {
            Self::Google(t) => provider::google_delete(t, cal, uid).await,
            // Never written (no identifier answered): nothing to remove.
            Self::Microsoft(t) => match known {
                Some(id) => provider::graph_delete(t, id).await,
                None => Ok(()),
            },
            Self::Caldav { .. } => self.dav().expect("caldav").delete(cal, uid).await,
        }
    }

    async fn delete_calendar(&self, cal: &str) -> Result<(), Fault> {
        match self {
            Self::Google(t) => provider::google_delete_calendar(t, cal).await,
            Self::Microsoft(t) => provider::graph_delete_calendar(t, cal).await,
            Self::Caldav { .. } => self.dav().expect("caldav").delete_calendar(cal).await,
        }
    }
}

/// A session for `c`: a fresh access token, or the CalDAV password. `None` when no credential
/// is kept (after a restore).
async fn open(state: &AppState, c: &Connector) -> Result<Option<Session>, Fault> {
    let Ok(Some(secret)) = credential(state, c).await else {
        return Ok(None);
    };
    match c.provider {
        Provider::Caldav => Ok(Some(Session::Caldav {
            endpoint: c.caldav_endpoint.clone().unwrap_or_default(),
            username: c.caldav_username.clone().unwrap_or_default(),
            password: secret,
        })),
        Provider::Google | Provider::Microsoft => {
            let wrap_token = |t: Zeroizing<String>| match c.provider {
                Provider::Microsoft => Session::Microsoft(t),
                _ => Session::Google(t),
            };
            if let Some((t, exp)) = ACCESS.lock().await.get(&c.connector_id)
                && *exp > Utc::now()
            {
                return Ok(Some(wrap_token(t.clone())));
            }
            let cfg = state.config.read().await.calendar.connectors.clone();
            // The client the credential was issued to (VTI-CAL-106).
            let Some(client) = connector_client(&cfg, c) else {
                return Err(Fault::of(FaultCode::ProviderRefused));
            };
            let oc = provider::OAuthClient {
                client_id: &client.client_id,
                client_secret: client.client_secret.as_deref(),
            };
            let tokens = match c.provider {
                Provider::Microsoft => {
                    provider::microsoft_refresh(&oc, client.tenant.as_deref(), &secret).await?
                }
                _ => provider::google_refresh(oc.client_id, oc.client_secret, &secret).await?,
            };
            // A rotated refresh token replaces the one kept (VTI-CAL-106: the old is erased).
            if let Some(new) = tokens.refresh_token.as_ref()
                && new.as_str() != secret.as_str()
            {
                let key = credential_key(&c.connector_id);
                match wrap(state, &key, CREDENTIAL_TYPE, new.as_bytes()).await {
                    Ok(seed_id) => {
                        let _ = change(state, &c.connector_id, |r| r.seed_id = Some(seed_id)).await;
                    }
                    Err(e) => {
                        tracing::warn!(connector = %c.connector_id, error = %e, "could not keep a rotated refresh token");
                    }
                }
            }
            ACCESS.lock().await.insert(
                c.connector_id.clone(),
                (tokens.access_token.clone(), tokens.expires_at),
            );
            Ok(Some(wrap_token(tokens.access_token)))
        }
    }
}

async fn ensure_calendar(session: &Session, c: &Connector) -> Result<String, Fault> {
    if let Some(cal) = &c.calendar {
        return Ok(cal.clone());
    }
    let marker = provider::calendar_marker(&c.connector_id);
    match session {
        Session::Google(t) => provider::google_ensure_calendar(t, &marker).await,
        Session::Microsoft(t) => provider::graph_ensure_calendar(t, &marker).await,
        Session::Caldav { .. } => {
            let dav = session.dav().expect("caldav");
            let home = match &c.caldav_home {
                Some(h) => h.clone(),
                None => dav.home().await?,
            };
            dav.create_calendar(&home, &caldav_slug(&c.connector_id))
                .await
        }
    }
}

/// How long to wait after `attempts` failures: doubling from a minute, capped, never less
/// than the provider asked, with jitter.
fn backoff(attempts: u32, asked: Option<std::time::Duration>) -> Duration {
    use rand::RngExt as _;
    let base = 60i64
        .saturating_mul(1i64 << attempts.min(12))
        .min(MAX_BACKOFF_SECONDS);
    let asked = asked.map_or(0, |d| {
        i64::try_from(d.as_secs()).unwrap_or(MAX_BACKOFF_SECONDS)
    });
    Duration::seconds(base.max(asked) + rand::rng().random_range(0..30))
}

/// Re-read and change one connector's record under the lock, if it still exists and is in
/// the state `expect` names.
async fn change(
    state: &AppState,
    id: &str,
    f: impl FnOnce(&mut Connector),
) -> Result<Option<Connector>, AppError> {
    let _g = WRITE_LOCK.lock().await;
    let Some(mut c) = get(&state.calendar_ks, id).await? else {
        return Ok(None);
    };
    f(&mut c);
    put(&state.calendar_ks, &c).await?;
    Ok(Some(c))
}

/// Record a failure: `failing` with its class and the next attempt, or — where the provider
/// no longer honours the grant — `reauthorizationRequired` (VTI-CAL-108). Audited on
/// entering either state.
async fn record_fault(
    state: &AppState,
    c: &Connector,
    f: Fault,
    now: DateTime<Utc>,
) -> Result<(), AppError> {
    let entering = if f.code.needs_reauthorization() {
        ConnectorState::ReauthorizationRequired
    } else {
        ConnectorState::Failing
    };
    let before = c.state;
    let updated = change(state, &c.connector_id, |r| {
        if r.state == ConnectorState::Removing {
            r.attempts = r.attempts.saturating_add(1);
            r.next_attempt_at = Some(now + backoff(r.attempts, f.retry_after));
            return;
        }
        r.state = entering;
        r.last_fault = Some(LastFault {
            code: f.code.as_str().into(),
            occurred_at: now,
        });
        r.attempts = r.attempts.saturating_add(1);
        r.next_attempt_at = Some(now + backoff(r.attempts, f.retry_after));
    })
    .await?;
    if let Some(u) = updated
        && u.state != before
        && u.state != ConnectorState::Removing
    {
        if entering == ConnectorState::ReauthorizationRequired {
            ACCESS.lock().await.remove(&c.connector_id);
        }
        audit(
            state,
            "calendar.connector.state",
            "vta",
            &u,
            &format!("{} ({})", u.state.as_str(), f.code.as_str()),
        )
        .await;
    }
    Ok(())
}

/// One pass over one connector (module docs).
///
/// # Errors
/// A store failure.
pub async fn settle_one(state: &AppState, id: &str, now: DateTime<Utc>) -> Result<(), AppError> {
    let lock = pass_lock(id);
    let _pass = lock.lock().await;
    let Some(c) = get(&state.calendar_ks, id).await? else {
        return Ok(());
    };
    if c.next_attempt_at.is_some_and(|t| t > now) {
        return Ok(());
    }
    match c.state {
        // A creation still running, or one that stopped part-way: undone once it is older
        // than any creation takes (VTI-CAL-108).
        ConnectorState::Authorizing
            if c.provisioning
                && now - c.created_at > Duration::minutes(AUTHORIZATION_TTL_MINUTES) =>
        {
            let Some(c) = change(state, id, |r| {
                r.state = ConnectorState::Removing;
                r.keep_calendar = false;
            })
            .await?
            else {
                return Ok(());
            };
            remove_pass(state, &c, now).await
        }
        ConnectorState::Authorizing | ConnectorState::ReauthorizationRequired => Ok(()),
        ConnectorState::Removing => remove_pass(state, &c, now).await,
        ConnectorState::Active | ConnectorState::Failing => write_pass(state, c, now).await,
    }
}

async fn write_pass(state: &AppState, c: Connector, now: DateTime<Utc>) -> Result<(), AppError> {
    let ks = &state.calendar_ks;
    let session = match open(state, &c).await {
        Ok(Some(s)) => s,
        // No credential kept: a restored VTA asks for access again (VTI-CAL-106).
        Ok(None) => {
            return record_fault(state, &c, Fault::of(FaultCode::GrantRevoked), now).await;
        }
        Err(f) => return record_fault(state, &c, f, now).await,
    };
    let calendar = match ensure_calendar(&session, &c).await {
        Ok(cal) => cal,
        Err(f) => return record_fault(state, &c, f, now).await,
    };
    if c.calendar.as_deref() != Some(&calendar) {
        change(state, &c.connector_id, |r| {
            r.calendar = Some(calendar.clone())
        })
        .await?;
    }
    let want = desired(state, &c, now).await?;
    let held = written_rows(ks, &c.connector_id).await?;
    let wanted: BTreeMap<&str, &Desired> = want.iter().map(|d| (d.uid.as_str(), d)).collect();
    let mut ops: Vec<(String, Option<Written>)> = Vec::new();
    for d in &want {
        let dg = written_digest(&d.written);
        if held.get(&d.uid).is_none_or(|r| r.digest != dg) {
            ops.push((d.uid.clone(), Some(d.written.clone())));
        }
    }
    for uid in held.keys() {
        if !wanted.contains_key(uid.as_str()) {
            ops.push((uid.clone(), None));
        }
    }
    let total = ops.len();
    let mut done = 0usize;
    for (uid, w) in ops {
        let known = held.get(&uid).and_then(|r| r.provider_id.as_deref());
        let res = match &w {
            Some(w) => session.upsert(&calendar, &uid, known, w).await,
            None => session.delete(&calendar, &uid, known).await.map(|()| None),
        };
        match res {
            Ok(provider_id) => {
                let key = format!("{}{uid}", written_prefix(&c.connector_id));
                match &w {
                    Some(w) => {
                        ks.insert(
                            key,
                            &WrittenRow {
                                digest: written_digest(w),
                                provider_id,
                            },
                        )
                        .await?;
                    }
                    None => ks.remove(key).await?,
                }
                done += 1;
            }
            Err(f) => {
                if f.code == FaultCode::CalendarMissing {
                    // The calendar was deleted at the provider: make it again, and write
                    // everything into it (VTI-CAL-103).
                    for k in ks.prefix_keys(written_prefix(&c.connector_id)).await? {
                        ks.remove(k).await?;
                    }
                    change(state, &c.connector_id, |r| r.calendar = None).await?;
                }
                let left = u64::try_from(total - done).unwrap_or(u64::MAX);
                change(state, &c.connector_id, |r| r.pending_writes = left).await?;
                return record_fault(state, &c, f, now).await;
            }
        }
    }
    // Reading free/busy back, when due (VTI-CAL-110, 111).
    let mut read_at = c.last_read_at;
    if c.busy.enabled
        && c.last_read_at
            .is_none_or(|t| now - t >= Duration::minutes(BUSY_READ_EVERY_MINUTES))
    {
        let from = now;
        let to = now + Duration::days(crate::operations::calendar::BUSY_HORIZON_DAYS);
        let res = match &session {
            Session::Google(t) => provider::google_free_busy(t, &c.busy.calendars, from, to).await,
            Session::Microsoft(t) => {
                provider::graph_free_busy(t, &calendar, &c.busy.calendars, from, to).await
            }
            Session::Caldav { .. } => {
                let dav = session.dav().expect("caldav");
                let home = c.caldav_home.clone().unwrap_or_default();
                dav.free_busy(&home, &calendar, &c.busy.calendars, from, to)
                    .await
            }
        };
        match res {
            Ok(periods) => {
                let intervals = crate::operations::calendar::busy_intervals(&periods, now);
                ks.insert(
                    busy_key(&c.connector_id),
                    &BusyRead {
                        intervals,
                        read_at: now,
                    },
                )
                .await?;
                read_at = Some(now);
            }
            Err(f) => return record_fault(state, &c, f, now).await,
        }
    }
    let wrote = done > 0;
    let before = c.state;
    let updated = change(state, &c.connector_id, |r| {
        if r.state == ConnectorState::Removing {
            return;
        }
        r.state = ConnectorState::Active;
        r.attempts = 0;
        r.next_attempt_at = None;
        r.pending_writes = 0;
        if wrote {
            r.last_write_at = Some(now);
        }
        // Never newer than this pass, and kept as it was if the choice changed meanwhile.
        if r.busy.enabled {
            r.last_read_at = read_at.or(r.last_read_at);
        }
    })
    .await?;
    if before == ConnectorState::Failing
        && let Some(u) = updated
        && u.state == ConnectorState::Active
    {
        audit(state, "calendar.connector.state", "vta", &u, "active").await;
    }
    Ok(())
}

/// Busy time read back for one connector: intervals only.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BusyRead {
    intervals: Vec<(DateTime<Utc>, DateTime<Utc>)>,
    read_at: DateTime<Utc>,
}

/// The busy time read back that counts in `ctx` (VTI-CAL-113): from every connector reading
/// it whose principal named `ctx` (by default, the connector's own context), and which is
/// active or retrying.
///
/// # Errors
/// A store failure.
pub async fn busy_counted(
    ks: &KeyspaceHandle,
    ctx: &str,
) -> Result<Vec<(DateTime<Utc>, DateTime<Utc>)>, AppError> {
    let mut out = Vec::new();
    for c in all(ks).await? {
        if !c.busy.enabled
            || !matches!(c.state, ConnectorState::Active | ConnectorState::Failing)
            || !c.counted_contexts().iter().any(|x| x == ctx)
        {
            continue;
        }
        if let Some(b) = ks.get::<BusyRead>(busy_key(&c.connector_id)).await? {
            out.extend(b.intervals);
        }
    }
    Ok(out)
}

/// The removal (VTI-CAL-116, remove items 4 – 5): delete the calendar unless kept, retrying
/// until the provider answers — giving up only when the grant or password is refused —
/// then revoke the grant, erase the credential and what was written or read, and forget.
async fn remove_pass(state: &AppState, c: &Connector, now: DateTime<Utc>) -> Result<(), AppError> {
    let ks = &state.calendar_ks;
    let session = match open(state, c).await {
        Ok(s) => s,
        Err(f) if f.code.needs_reauthorization() => None,
        Err(f) => return record_fault(state, c, f, now).await,
    };
    if let (Some(s), Some(cal), false) = (&session, &c.calendar, c.keep_calendar)
        && let Err(f) = s.delete_calendar(cal).await
        && !f.code.needs_reauthorization()
    {
        return record_fault(state, c, f, now).await;
    }
    // Google revokes a grant; Microsoft offers no revocation of one grant, so its refresh
    // token is only erased here — the principal removes the app from their account's
    // permissions to end it there (VTI-CAL-116).
    if c.provider == Provider::Google
        && let Ok(Some(refresh)) = credential(state, c).await
    {
        provider::google_revoke(&refresh).await;
    }
    forget(&state.external_secrets_ks, ks, &c.connector_id).await?;
    ACCESS.lock().await.remove(&c.connector_id);
    audit(
        state,
        "calendar.connector.removed",
        "vta",
        c,
        if c.provisioning {
            "a creation that did not finish"
        } else {
            ""
        },
    )
    .await;
    Ok(())
}

/// Erase everything held for `id`: its credential, a pending grant, what it wrote and read,
/// and the record.
async fn forget(secrets: &KeyspaceHandle, ks: &KeyspaceHandle, id: &str) -> Result<(), AppError> {
    vta_keys::imported::delete_secret(secrets, &credential_key(id)).await?;
    vta_keys::imported::delete_secret(secrets, &auth_key(id)).await?;
    for k in ks.prefix_keys(written_prefix(id)).await? {
        ks.remove(k).await?;
    }
    ks.remove(busy_key(id)).await?;
    let _g = WRITE_LOCK.lock().await;
    ks.remove(record_key(id)).await?;
    Ok(())
}

/// Every connector, once: the calendar sweeper's minute (module docs). A connector that fails
/// is retried on its own schedule and never holds up another (VTI-CAL-115).
///
/// # Errors
/// A store failure listing the connectors.
pub async fn settle_all(state: &AppState) -> Result<(), AppError> {
    for c in all(&state.calendar_ks).await? {
        if let Err(e) = settle_one(state, &c.connector_id, Utc::now()).await {
            tracing::warn!(connector = %c.connector_id, error = %e, "calendar connector pass failed; the next pass tries again");
        }
    }
    Ok(())
}

/// A context deleted takes its connectors with it: their records, credentials and what they
/// wrote and read. What is at the provider stays — nothing is left to reach it with.
///
/// # Errors
/// A store failure.
pub async fn purge_context(
    ks: &KeyspaceHandle,
    secrets: &KeyspaceHandle,
    context: &str,
) -> Result<usize, AppError> {
    let mut removed = 0;
    for c in all(ks).await? {
        if c.context_id != context {
            continue;
        }
        vta_keys::imported::delete_secret(secrets, &credential_key(&c.connector_id)).await?;
        vta_keys::imported::delete_secret(secrets, &auth_key(&c.connector_id)).await?;
        for k in ks.prefix_keys(written_prefix(&c.connector_id)).await? {
            ks.remove(k).await?;
        }
        ks.remove(busy_key(&c.connector_id)).await?;
        ks.remove(record_key(&c.connector_id)).await?;
        ACCESS.lock().await.remove(&c.connector_id);
        removed += 1;
    }
    Ok(removed)
}
