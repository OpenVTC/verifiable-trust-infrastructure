//! **Calendar connectors** (`vta/calendar/connectors/*`, VTI-CAL-100 – 126): the VTA writes
//! the principal's calendar into a calendar it creates at a provider — Google Calendar,
//! Microsoft 365 / Outlook.com (Graph), or a CalDAV server (Apple iCloud, Fastmail, Nextcloud)
//! — and reads free/busy back; or, for busy time alone, reads a private iCalendar address
//! the principal holds (`icsBusy`) and writes nothing.
//!
//! - **Ways in** (VTI-CAL-119 – 122, 125): an authorization code relayed by the principal's
//!   client; for Microsoft, a device code the principal enters at the provider while the VTA
//!   polls for the grant itself ([`poll_device`]) — the user code is answered once, to the
//!   party that asked, and never kept, and the device code is kept sealed like a credential
//!   (`cconn-device:<id>`); an app-specific password for CalDAV; or a sealed iCalendar
//!   address. [`providers`] answers which of these this VTA can complete.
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

mod ics;
pub mod provider;

use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

use std::time::{Duration, SystemTime};

use crate::clock;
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
const DEVICE_TYPE: &str = "calendar-connector-device";
/// The least time between two polls of a device authorization, whatever the provider names
/// (RFC 8628 §3.5 lets it be no shorter than the provider's).
const DEVICE_MIN_INTERVAL_SECONDS: i64 = 5;

/// Minutes added to the clock, so a test can let a grant lapse.
#[cfg(test)]
pub static CLOCK_OFFSET_MINUTES: std::sync::atomic::AtomicI64 =
    std::sync::atomic::AtomicI64::new(0);

/// The time the connector tasks run at.
#[must_use]
pub fn now() -> SystemTime {
    #[cfg(test)]
    {
        clock::add_secs(
            clock::now(),
            CLOCK_OFFSET_MINUTES
                .load(std::sync::atomic::Ordering::SeqCst)
                .saturating_mul(60),
        )
    }
    #[cfg(not(test))]
    {
        clock::now()
    }
}

/// Serializes every read-modify-write of a connector record.
static WRITE_LOCK: Mutex<()> = Mutex::const_new(());

/// Keep every other writer of a connector record waiting, as a test's own change to one has to.
#[cfg(test)]
pub(crate) async fn hold_writes() -> tokio::sync::MutexGuard<'static, ()> {
    WRITE_LOCK.lock().await
}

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
static ACCESS: LazyLock<Mutex<HashMap<String, (Zeroizing<String>, SystemTime)>>> =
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
    /// Busy time only, from a private iCalendar address; writes nothing (VTI-CAL-123).
    IcsBusy,
}

impl Provider {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::Microsoft => "microsoft",
            Self::Caldav => "caldav",
            Self::IcsBusy => "icsBusy",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "google" => Self::Google,
            "microsoft" => Self::Microsoft,
            "caldav" => Self::Caldav,
            "icsBusy" => Self::IcsBusy,
            _ => return None,
        })
    }

    #[must_use]
    pub fn oauth(self) -> bool {
        matches!(self, Self::Google | Self::Microsoft)
    }

    /// Whether the connector writes the principal's calendar (VTI-CAL-123: `icsBusy` does not).
    #[must_use]
    pub fn writes(self) -> bool {
        !matches!(self, Self::IcsBusy)
    }
}

/// How a grant is taken at an OAuth provider (VTI-CAL-119).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Flow {
    AuthorizationCode,
    DeviceCode,
}

impl Flow {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuthorizationCode => "authorizationCode",
            Self::DeviceCode => "deviceCode",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "authorizationCode" => Self::AuthorizationCode,
            "deviceCode" => Self::DeviceCode,
            _ => return None,
        })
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
    /// A device authorization is open and the VTA is polling (VTI-CAL-120).
    AwaitingUser,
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
            Self::AwaitingUser => "awaitingUser",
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
    /// The name of this context's calendar at the provider; absent, `VTI — <context>`
    /// (VTI-CAL-128).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calendar_name: Option<String>,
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

    /// Whether anything of this context is written: a calendar exists for it only then
    /// (VTI-CAL-128).
    #[must_use]
    pub fn writes(&self) -> bool {
        self.write != Mode::Off || self.communities.iter().any(|c| c.write != Mode::Off)
    }

    /// The name its calendar has, or is to have, at the provider (VTI-CAL-128): its own, else
    /// `VTI — <context>` from the context's name (`context_label`).
    #[must_use]
    pub fn calendar_name(&self, context_label: &str) -> String {
        self.calendar_name
            .clone()
            .unwrap_or_else(|| default_calendar_name(context_label))
    }
}

/// The default name of a context's calendar at the provider (VTI-CAL-128).
#[must_use]
pub fn default_calendar_name(context_label: &str) -> String {
    format!("VTI \u{2014} {context_label}")
}

/// Each context `c` writes, with the name its calendar is to have (VTI-CAL-127).
async fn written_contexts(state: &AppState, c: &Connector) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for cov in c.coverage.iter().filter(|v| v.writes()) {
        let label = context_label(state, &cov.context_id).await;
        out.push((cov.context_id.clone(), cov.calendar_name(&label)));
    }
    out
}

/// What a context is called in a calendar's default name: its name, else its id.
async fn context_label(state: &AppState, ctx: &str) -> String {
    match crate::contexts::get_context(&state.contexts_ks, ctx).await {
        Ok(Some(r)) if !r.name.trim().is_empty() => r.name,
        _ => ctx.to_string(),
    }
}

/// Where one context's calendar at the provider stands (VTI-CAL-128 – 130).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CalendarState {
    /// Recorded before the provider made it; made by the next pass.
    Creating,
    Active,
    /// Its context left the connector or lost standing: nothing more is written to it, and the
    /// sweeper deletes it and its entries.
    Removing,
    /// The provider no longer has it: made again by the next pass.
    Missing,
}

impl CalendarState {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Creating => "creating",
            Self::Active => "active",
            Self::Removing => "removing",
            Self::Missing => "missing",
        }
    }
}

/// One covered context's own calendar at the provider (VTI-CAL-128): each context's entries are
/// written only into its calendar, so the provider never holds two contexts' entries together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextCalendar {
    pub context_id: String,
    pub name: String,
    pub state: CalendarState,
    /// The provider's id for it — Google's and Graph's id, CalDAV's address. Kept, never
    /// answered (VTI-CAL-128).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    /// The name the provider was last given, so a changed `calendarName` is renamed there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub named: Option<String>,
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
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub occurred_at: SystemTime,
}

/// An open device authorization, as the record keeps it: never the user code (VTI-CAL-121), and
/// the device code only sealed beside it (`cconn-device:<id>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevicePending {
    /// The client it was opened with: the grant becomes the connector's with it.
    pub client_id: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub expires_at: SystemTime,
    /// The provider's interval, grown by each `slow_down` (RFC 8628 §3.5).
    pub interval_secs: i64,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub next_poll_at: SystemTime,
    /// Opened to renew a grant the connector already holds: a refused or expired one leaves
    /// that grant in use (VTI-CAL-122).
    pub renewal: bool,
    /// The state the connector returns to when a renewal is refused or lapses.
    pub previous_state: ConnectorState,
    /// The seed generation the device code is wrapped under.
    pub seed_id: u32,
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
    /// The single calendar a connector made before calendars were kept per context (Google's
    /// id, Graph's id, CalDAV's address). The next pass adopts it as one context's calendar
    /// (VTI-CAL-128) and clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calendar: Option<String>,
    /// A calendar per written context (VTI-CAL-128 – 130).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub calendars: Vec<ContextCalendar>,
    /// The seed generation the credential is wrapped under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_id: Option<u32>,
    /// The seed generation a pending grant's verifier is wrapped under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_seed_id: Option<u32>,
    /// The party that configured it, whose standing each written context needs (VTI-CAL-100).
    pub created_by: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub updated_at: SystemTime,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "affinidi_time::serde_rfc3339_option"
    )]
    pub last_write_at: Option<SystemTime>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "affinidi_time::serde_rfc3339_option"
    )]
    pub last_read_at: Option<SystemTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fault: Option<LastFault>,
    #[serde(default)]
    pub attempts: u32,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "affinidi_time::serde_rfc3339_option"
    )]
    pub next_attempt_at: Option<SystemTime>,
    #[serde(default)]
    pub pending_writes: u64,
    /// `remove` asked to keep the provider calendar.
    #[serde(default)]
    pub keep_calendar: bool,
    /// A CalDAV connector recorded before its calendar is made (VTI-CAL-108): answered to no
    /// one, and undone by the sweeper if its creation does not finish.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub provisioning: bool,
    /// OAuth: how the grant was (or is being) taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<Flow>,
    /// An open device authorization (VTI-CAL-120 – 122).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<DevicePending>,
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

    /// The connector on the wire (`VtaCalendarConnector` of `…/0.2`): never a credential, the
    /// provider account's name or address, an iCalendar address, a user or device code, or an
    /// authorization request (VTI-CAL-106, 121, 124).
    #[must_use]
    pub fn to_wire(&self) -> Value {
        self.wire(false)
    }

    /// The connector as a `…/0.3` task answers it (`…/_shared/0.3`): also each covered
    /// context's `calendarName` and `calendars` — each context's calendar at the provider by
    /// its name and state, never its identifier there (VTI-CAL-127).
    #[must_use]
    pub fn to_wire_v3(&self) -> Value {
        let mut v = self.wire(true);
        if self.provider.writes() {
            v["calendars"] = json!(
                self.calendars
                    .iter()
                    .map(|x| json!({
                        "contextId": x.context_id,
                        "name": x.name,
                        "state": x.state.as_str(),
                    }))
                    .collect::<Vec<_>>()
            );
        }
        v
    }

    fn wire(&self, v3: bool) -> Value {
        let mut v = self.wire_common(self.state.as_str(), v3);
        if let Some(f) = &self.last_fault {
            v["lastFault"] = json!({ "code": f.code, "occurredAt": stamp(f.occurred_at) });
        }
        if let (true, Some(flow)) = (self.provider.oauth(), self.flow) {
            v["flow"] = json!(flow.as_str());
        }
        v
    }

    /// The connector as a `…/0.1` task answers it. 0.1 knows no device flow and no `icsBusy`
    /// connector — a caller filters those out first — so an open device authorization reads
    /// as `authorizing` and the new fault classes as the nearest 0.1 has.
    #[must_use]
    pub fn to_wire_v1(&self) -> Value {
        let state = match self.state {
            ConnectorState::AwaitingUser => ConnectorState::Authorizing,
            s => s,
        };
        let mut v = self.wire_common(state.as_str(), false);
        if let Some(f) = &self.last_fault {
            let code = FaultCode::parse(&f.code)
                .map_or_else(|| f.code.clone(), |c| c.as_v1_str().to_string());
            v["lastFault"] = json!({ "code": code, "occurredAt": stamp(f.occurred_at) });
        }
        v
    }

    fn wire_common(&self, state: &str, v3: bool) -> Value {
        let mut v = json!({
            "connectorId": self.connector_id,
            "contextId": self.context_id,
            "provider": self.provider.as_str(),
            "label": self.label,
            "state": state,
            "coverage": self.coverage.iter().map(|c| {
                let mut cv = json!({ "contextId": c.context_id, "write": mode_str(c.write) });
                if !c.communities.is_empty() {
                    cv["communities"] = json!(c.communities.iter().map(|w| json!({
                        "community": w.community, "write": mode_str(w.write),
                    })).collect::<Vec<_>>());
                }
                if let (true, Some(n)) = (v3, &c.calendar_name) {
                    cv["calendarName"] = json!(n);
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

fn stamp(t: SystemTime) -> String {
    clock::rfc3339_secs(t)
}

/// `n` minutes, for the constants here (none negative).
fn minutes(n: i64) -> Duration {
    Duration::from_secs(n.unsigned_abs().saturating_mul(60))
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

/// What a connector wrote into its single calendar before calendars were kept per context:
/// moved to the context that adopts that calendar on the next pass.
fn legacy_written_prefix(id: &str) -> String {
    format!("cconnw:{id}\0")
}

/// What a connector wrote into one context's calendar (VTI-CAL-127).
fn written_prefix(id: &str, ctx: &str) -> String {
    format!("cconnc:{id}\0{ctx}\0")
}

/// Everything a connector wrote, every context's.
fn all_written_prefix(id: &str) -> String {
    format!("cconnc:{id}\0")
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

fn device_key(id: &str) -> String {
    format!("cconn-device:{id}")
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

/// The seed generation `seed_id`, or the active one for `None`.
async fn generation(state: &AppState, seed_id: Option<u32>) -> Result<u32, AppError> {
    match seed_id {
        Some(i) => Ok(i),
        None => state.key_engine.active_seed_id(&state.keys_ks).await,
    }
}

/// Wrap and keep `secret` under `key_id` in the `external_secrets` keyspace, under the active
/// seed generation, which is returned.
async fn wrap(state: &AppState, key_id: &str, ty: &str, secret: &[u8]) -> Result<u32, AppError> {
    let id = generation(state, None).await?;
    state
        .key_engine
        .store_imported_secret_under(
            &state.external_secrets_ks,
            &state.keys_ks,
            id,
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
    let id = generation(state, seed_id).await?;
    Ok(Some(
        state
            .key_engine
            .imported_secret_under(&state.external_secrets_ks, &state.keys_ks, id, key_id, ty)
            .await?,
    ))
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

/// `id`'s record as it is held now, for a change whose caller has waited for the
/// provider: none for a connector removed, or being removed, meanwhile. Called under
/// [`WRITE_LOCK`].
async fn still_held(ks: &KeyspaceHandle, id: &str) -> Result<Connector, Refusal> {
    match get(ks, id).await? {
        Some(c) if c.state == ConnectorState::Removing => Err(Refusal::Removing),
        Some(c) => Ok(c),
        None => Err(Refusal::NotFound),
    }
}

/// `held` with what `changed` made of `first`, so that a change read before a wait
/// takes nothing back that another made during it.
fn onto(
    held: &Connector,
    first: &Connector,
    changed: &Connector,
) -> Result<Connector, serde_json::Error> {
    let mut out = serde_json::to_value(held)?;
    let (first, changed) = (serde_json::to_value(first)?, serde_json::to_value(changed)?);
    if let (Some(out), Some(first), Some(changed)) =
        (out.as_object_mut(), first.as_object(), changed.as_object())
    {
        for (k, v) in changed.iter().filter(|(k, v)| first.get(*k) != Some(v)) {
            out.insert(k.clone(), v.clone());
        }
        for k in first.keys().filter(|k| !changed.contains_key(*k)) {
            out.remove(k);
        }
    }
    serde_json::from_value(out)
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
    #[serde(with = "affinidi_time::serde_rfc3339")]
    expires_at: SystemTime,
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
    pub expires_at: SystemTime,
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
    now: SystemTime,
) -> Result<Authorization, AppError> {
    let st = random_token(32);
    let verifier = Zeroizing::new(random_token(32));
    let expires_at = clock::add_secs(now, AUTHORIZATION_TTL_MINUTES * 60);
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
        Provider::Caldav | Provider::IcsBusy => {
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

/// An open device authorization as answered to the party that asked
/// (`VtaCalendarConnectorDeviceAuthorization`): once, never recorded, logged or audited
/// (VTI-CAL-121).
pub struct DeviceStart {
    pub user_code: Zeroizing<String>,
    pub verification_uri: String,
    pub verification_uri_complete: Option<String>,
    pub expires_at: SystemTime,
    pub check_after_seconds: i64,
}

impl DeviceStart {
    #[must_use]
    pub fn to_wire(&self) -> Value {
        let mut v = json!({
            "userCode": self.user_code.as_str(),
            "verificationUri": self.verification_uri,
            "expiresAt": stamp(self.expires_at),
            "checkAfterSeconds": self.check_after_seconds.clamp(1, 300),
        });
        if let Some(u) = &self.verification_uri_complete {
            v["verificationUriComplete"] = json!(u);
        }
        v
    }
}

/// What a task began at the provider: a grant by an authorization code, or a device
/// authorization.
pub enum Grant {
    Code(Authorization),
    Device(DeviceStart),
}

/// The client a device code is asked for with: Microsoft's first whose app allows public
/// client flows. Never Google, whose device flow admits no calendar scope (VTI-CAL-119).
fn device_client(
    p: Provider,
    pc: &vta_config::OAuthProviderConfig,
) -> Option<vta_config::OAuthClientConfig> {
    (p == Provider::Microsoft)
        .then(|| pc.all_clients().into_iter().find(|c| c.device_code))
        .flatten()
}

/// Open a device authorization for `c` (VTI-CAL-120): keep the device code sealed, record the
/// authorization (never the user code) and show the connector `awaitingUser`. One open at a
/// time: a new one replaces the old (VTI-CAL-121). The caller writes the record.
async fn begin_device(
    state: &AppState,
    auth: &AuthClaims,
    c: &mut Connector,
    client: &vta_config::OAuthClientConfig,
    now: SystemTime,
) -> Result<DeviceStart, Refusal> {
    let d = provider::microsoft_device_authorize(&client.client_id, client.tenant.as_deref())
        .await
        .map_err(|e| match e {
            provider::DeviceStartError::Unreachable => Refusal::ProviderUnreachable,
            _ => Refusal::FlowUnavailable,
        })?;
    crate::auth::standing::recheck(auth).await?;
    let seed_id = wrap(
        state,
        &device_key(&c.connector_id),
        DEVICE_TYPE,
        d.device_code.as_bytes(),
    )
    .await?;
    // A renewal leaves the earlier grant in use if it is refused or lapses (VTI-CAL-122); the
    // state to return to is the one before any device authorization was opened.
    let previous_state = match (&c.device, c.state) {
        (Some(old), _) => old.previous_state,
        (None, ConnectorState::AwaitingUser) => ConnectorState::ReauthorizationRequired,
        (None, s) => s,
    };
    let interval = d.interval.max(DEVICE_MIN_INTERVAL_SECONDS);
    let expires_at = clock::add_secs(now, d.expires_in);
    c.device = Some(DevicePending {
        client_id: client.client_id.clone(),
        expires_at,
        interval_secs: interval,
        next_poll_at: clock::add_secs(now, interval),
        renewal: c.seed_id.is_some(),
        previous_state,
        seed_id,
    });
    c.state = ConnectorState::AwaitingUser;
    Ok(DeviceStart {
        user_code: d.user_code,
        verification_uri: d.verification_uri,
        verification_uri_complete: d.verification_uri_complete,
        expires_at,
        check_after_seconds: interval,
    })
}

/// Close an open device authorization without a grant — replaced by an authorization code, or
/// the connector removed: the device code erased and the earlier state restored.
async fn cancel_device(state: &AppState, c: &mut Connector) -> Result<(), AppError> {
    if let Some(d) = c.device.take() {
        erase(state, &device_key(&c.connector_id)).await?;
        if c.state == ConnectorState::AwaitingUser {
            c.state = d.previous_state;
        }
    }
    Ok(())
}

/// Poll the open device authorization when it is due (VTI-CAL-120 – 122): the grant taken,
/// refused or lapsed, or the next poll scheduled — later after each `slow_down`. Run under the
/// connector's pass lock, by its own watcher and by the sweeper's minute, so the provider is
/// never asked sooner than its interval.
///
/// # Errors
/// A store failure.
pub async fn poll_device(state: &AppState, c: &Connector, now: SystemTime) -> Result<(), AppError> {
    let Some(d) = c.device.clone() else {
        return Ok(());
    };
    if now >= d.expires_at {
        return finish_device(state, c, FaultCode::AuthorizationExpired, now).await;
    }
    if now < d.next_poll_at {
        return Ok(());
    }
    let Some(raw) = unwrap(
        state,
        &device_key(&c.connector_id),
        DEVICE_TYPE,
        Some(d.seed_id),
    )
    .await?
    else {
        // Nothing kept (a restore): it cannot be completed.
        return finish_device(state, c, FaultCode::AuthorizationExpired, now).await;
    };
    let code = Zeroizing::new(String::from_utf8_lossy(&raw).into_owned());
    let cfg = state.config.read().await.calendar.connectors.clone();
    let Some(client) =
        oauth_provider(&cfg, c.provider).and_then(|pc| pc.client_by_id(&d.client_id))
    else {
        // The operator removed the client meanwhile.
        return finish_device(state, c, FaultCode::AuthorizationDenied, now).await;
    };
    let next = |secs: i64| {
        let id = c.connector_id.clone();
        async move {
            change(state, &id, |r| {
                if let Some(rd) = r.device.as_mut() {
                    rd.interval_secs = secs;
                    rd.next_poll_at = clock::add_secs(now, secs);
                }
            })
            .await
            .map(|_| ())
        }
    };
    match provider::microsoft_device_poll(&client.client_id, client.tenant.as_deref(), &code).await
    {
        provider::DevicePoll::Pending | provider::DevicePoll::Unreachable => {
            next(d.interval_secs).await
        }
        // RFC 8628 §3.5: five seconds more, from now on.
        provider::DevicePoll::SlowDown => next(d.interval_secs + 5).await,
        provider::DevicePoll::Denied => {
            finish_device(state, c, FaultCode::AuthorizationDenied, now).await
        }
        provider::DevicePoll::Expired => {
            finish_device(state, c, FaultCode::AuthorizationExpired, now).await
        }
        provider::DevicePoll::Granted(tokens) => {
            grant_device(state, c, &cfg, &client, &tokens, now).await
        }
    }
}

/// The grant a device authorization issued: kept as the connector's credential (a renewal's
/// replaces the earlier one), the connector `active`.
async fn grant_device(
    state: &AppState,
    c: &Connector,
    cfg: &vta_config::CalendarConnectorsConfig,
    client: &vta_config::OAuthClientConfig,
    tokens: &provider::Tokens,
    now: SystemTime,
) -> Result<(), AppError> {
    let id = c.connector_id.as_str();
    let Some(refresh) = tokens.refresh_token.as_ref() else {
        return finish_device(state, c, FaultCode::AuthorizationDenied, now).await;
    };
    if !provider::microsoft_scope_ok(&tokens.scopes) {
        // Less than the connector needs (VTI-CAL-105); Microsoft has no per-grant
        // revocation, so nothing is kept of it.
        return finish_device(state, c, FaultCode::AuthorizationDenied, now).await;
    }
    erase(state, &device_key(id)).await?;
    let seed_id = wrap(
        state,
        &credential_key(id),
        CREDENTIAL_TYPE,
        refresh.as_bytes(),
    )
    .await?;
    ACCESS.lock().await.insert(
        id.to_string(),
        (tokens.access_token.clone(), tokens.expires_at),
    );
    // Each context's calendar is the sweeper's to make, before anything is written into it
    // (VTI-CAL-127, 128).
    let renewal = c.device.as_ref().is_some_and(|d| d.renewal);
    let builtin = cfg.is_builtin(&client.client_id);
    let updated = change(state, id, |r| {
        if r.state == ConnectorState::Removing {
            return;
        }
        r.seed_id = Some(seed_id);
        r.client_id = Some(client.client_id.clone());
        r.client_builtin = builtin;
        r.scopes = tokens.scopes.clone();
        r.flow = Some(Flow::DeviceCode);
        r.device = None;
        r.state = ConnectorState::Active;
        r.attempts = 0;
        r.next_attempt_at = None;
        r.updated_at = now;
    })
    .await?;
    let Some(u) = updated else {
        // Forgotten meanwhile: keep nothing.
        erase(state, &credential_key(id)).await?;
        ACCESS.lock().await.remove(id);
        return Ok(());
    };
    audit(
        state,
        "calendar.connector.device.outcome",
        "vta",
        &u,
        "granted",
    )
    .await;
    if u.state == ConnectorState::Active {
        audit(
            state,
            if renewal {
                "calendar.connector.grant.renew"
            } else {
                "calendar.connector.grant.complete"
            },
            "vta",
            &u,
            "deviceCode",
        )
        .await;
        kick(state, id);
    }
    Ok(())
}

/// A device authorization refused or lapsed (VTI-CAL-122): polling stops, the device code is
/// erased, and the connector shows the outcome — needing a grant again, or, for a renewal,
/// back on the grant it already held.
async fn finish_device(
    state: &AppState,
    c: &Connector,
    code: FaultCode,
    now: SystemTime,
) -> Result<(), AppError> {
    erase(state, &device_key(&c.connector_id)).await?;
    let updated = change(state, &c.connector_id, |r| {
        let Some(d) = r.device.take() else {
            return;
        };
        if r.state == ConnectorState::Removing {
            return;
        }
        r.state = if d.renewal {
            d.previous_state
        } else {
            ConnectorState::ReauthorizationRequired
        };
        r.last_fault = Some(LastFault {
            code: code.as_str().into(),
            occurred_at: now,
        });
        r.updated_at = now;
    })
    .await?;
    if let Some(u) = updated {
        audit(
            state,
            "calendar.connector.device.outcome",
            "vta",
            &u,
            code.as_str(),
        )
        .await;
    }
    Ok(())
}

/// Poll a connector's open device authorization in the background until it closes, each time
/// the provider's interval comes round (VTI-CAL-120). The sweeper's minute polls too, so an
/// authorization opened before a restart is still seen through.
fn watch_device(state: &AppState, id: &str) {
    if cfg!(test) {
        // Tests poll by hand, at the instants they choose.
        return;
    }
    let state = state.clone();
    let id = id.to_string();
    tokio::spawn(async move {
        loop {
            let Ok(Some(c)) = get(&state.calendar_ks, &id).await else {
                return;
            };
            let Some(d) = c.device else {
                return;
            };
            let wait =
                clock::since(d.next_poll_at, clock::now()).max(std::time::Duration::from_secs(1));
            tokio::time::sleep(wait).await;
            if let Err(e) = settle_one(&state, &id, clock::now()).await {
                tracing::warn!(error = %e, "polling a device authorization failed; trying again");
                tokio::time::sleep(std::time::Duration::from_secs(
                    u64::try_from(d.interval_secs).unwrap_or(5),
                ))
                .await;
            }
        }
    });
}

// ─── what a task asks ────────────────────────────────────────────────────

/// Why a connector task is refused: each maps to the task's own declared code.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    NotFound,
    PermissionDenied(String),
    ProviderUnavailable,
    /// The provider is offered, but not by the way in asked for (VTI-CAL-119).
    FlowUnavailable,
    /// An iCalendar address that does not answer with a calendar (VTI-CAL-124).
    AddressRejected,
    ParametersInvalid(String),
    RedirectInvalid,
    CoverageInvalid(String),
    /// `coverage` or `busy.contextIds` names a context the caller has no standing in: before
    /// 0.3 `coverageInvalid`, from 0.3 `permissionDenied` (VTI-CAL-128).
    CoverageNoStanding(String),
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
            return Err(Refusal::CoverageNoStanding(
                "coverage names a context you have no standing in (VTI-CAL-128)".into(),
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
        let calendar_name = str_of(item, "calendarName")
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map(str::to_string);
        out.push(Coverage {
            context_id: ctx,
            write,
            communities,
            calendar_name,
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
        return Err(Refusal::CoverageNoStanding(
            "busy.contextIds names a context you have no standing in (VTI-CAL-100)".into(),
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

/// The private iCalendar address a request carries, opened: sealed to one of this VTA's
/// wrapping keys (VTI-CAL-124). `webcal://` reads as `https://`.
async fn open_ics_address(state: &AppState, sealed: &str) -> Result<Zeroizing<String>, Refusal> {
    use vta_sdk::sealed_transfer::SealedPayloadV1;
    let (opened, _) = state
        .wrapping_cache
        .open_sealed(sealed)
        .await
        .map_err(|_| {
            Refusal::SecretInvalid(
                "the address does not open as a bundle sealed to this VTA".into(),
            )
        })?;
    let SealedPayloadV1::CalendarIcsAddress(p) = opened.payload else {
        return Err(Refusal::SecretInvalid(
            "the bundle does not carry an iCalendar address".into(),
        ));
    };
    if p.address.trim().is_empty() {
        return Err(Refusal::SecretInvalid("the sealed address is empty".into()));
    }
    Ok(Zeroizing::new(provider::ics_address(&p.address)))
}

/// An iCalendar address this VTA may read, answering with a calendar (VTI-CAL-107, 124).
async fn check_ics(address: &str) -> Result<(), Refusal> {
    if !provider::reachable(address) {
        return Err(Refusal::EndpointInvalid);
    }
    match provider::ics_fetch(address).await {
        Ok(_) => Ok(()),
        Err(f)
            if matches!(
                f.code,
                FaultCode::ProviderUnreachable | FaultCode::RateLimited
            ) =>
        {
            Err(Refusal::ProviderUnreachable)
        }
        Err(_) => Err(Refusal::AddressRejected),
    }
}

fn caldav_fault(f: Fault) -> Refusal {
    match f.code {
        FaultCode::CredentialRejected | FaultCode::GrantRevoked => Refusal::CredentialRejected,
        FaultCode::ProviderRefused => Refusal::EndpointInvalid,
        _ => Refusal::ProviderUnreachable,
    }
}

/// The single calendar's name under a CalDAV home before calendars were kept per context.
fn legacy_caldav_slug(id: &str) -> String {
    format!(
        "vti-{}",
        id.trim_start_matches("cconn_").to_ascii_lowercase()
    )
}

/// A context's calendar's name under a CalDAV home: fixed by the connector and the context,
/// so its address is known — and recorded — before it is made (VTI-CAL-108, 127), and naming
/// neither the principal nor a community (VTI-CAL-104).
fn caldav_slug(id: &str, ctx: &str) -> String {
    format!(
        "{}-{}",
        legacy_caldav_slug(id),
        &digest(&format!("vti-cal-ctx\0{ctx}"))[..12]
    )
}

/// The marker that finds a context's calendar again at Google or Microsoft (VTI-CAL-108).
#[must_use]
pub fn context_marker(id: &str, ctx: &str) -> String {
    provider::calendar_marker(&format!("{id}\0{ctx}"))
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
        Provider::Caldav | Provider::IcsBusy => None,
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

/// `vta/calendar/connectors/create/0.1` and `/0.2`: the connector, and for an OAuth provider
/// where — or by which code — the principal grants access.
///
/// # Errors
/// A [`Refusal`].
pub async fn create(
    state: &AppState,
    auth: &AuthClaims,
    p: &Value,
    now: SystemTime,
) -> Result<(Connector, Option<Grant>), Refusal> {
    let ctx = str_of(p, "contextId").unwrap_or_default().to_string();
    if !auth.has_context_access(&ctx) {
        return Err(Refusal::PermissionDenied(
            "no standing in this trust context".into(),
        ));
    }
    let provider = str_of(p, "provider")
        .and_then(Provider::parse)
        .ok_or_else(|| Refusal::ParametersInvalid("unknown provider".into()))?;
    let cfg = state.config.read().await.calendar.connectors.clone();
    let redirect = str_of(p, "redirectUri");
    let caldav = p.get("caldav");
    let ics = p.get("ics");
    let asked_flow = match str_of(p, "flow") {
        Some(f) => {
            Some(Flow::parse(f).ok_or_else(|| Refusal::ParametersInvalid("unknown flow".into()))?)
        }
        None => None,
    };
    // Which providers this VTA offers (VTI-CAL-107, 125).
    let offered = oauth_provider(&cfg, provider);
    let available = match provider {
        Provider::Google | Provider::Microsoft => offered.is_some(),
        Provider::Caldav => cfg.caldav,
        Provider::IcsBusy => cfg.ics_busy,
    };
    if !available {
        return Err(Refusal::ProviderUnavailable);
    }
    // What each provider takes.
    let only = |ok: bool, why: &str| {
        if ok {
            Ok(())
        } else {
            Err(Refusal::ParametersInvalid(why.into()))
        }
    };
    only(
        caldav.is_some() == (provider == Provider::Caldav),
        "`caldav` is given for a CalDAV connector, and only for one",
    )?;
    only(
        ics.is_some() == (provider == Provider::IcsBusy),
        "`ics` is given for an icsBusy connector, and only for one",
    )?;
    only(
        asked_flow.is_none() || provider.oauth(),
        "`flow` is an OAuth provider's alone",
    )?;
    let flow = provider
        .oauth()
        .then(|| asked_flow.unwrap_or(Flow::AuthorizationCode));
    only(
        redirect.is_some() == (flow == Some(Flow::AuthorizationCode)),
        "`redirectUri` is given for an authorization code, and only for one",
    )?;
    let coverage = if provider.writes() {
        let Some(cov) = p.get("coverage") else {
            return Err(Refusal::ParametersInvalid(
                "`coverage` is required for a connector that writes".into(),
            ));
        };
        coverage_of(auth, cov)?
    } else {
        only(
            p.get("coverage").is_none(),
            "an icsBusy connector writes nothing: it takes no `coverage`",
        )?;
        Vec::new()
    };
    let busy = busy_of(auth, p.get("busy"))?;
    only(
        provider.writes() || busy.enabled,
        "an icsBusy connector reads busy time: `busy.enabled` is true",
    )?;
    // The client for the way in asked (VTI-CAL-102, 119).
    let client = match (flow, offered.as_ref(), redirect) {
        (Some(Flow::AuthorizationCode), Some(pc), Some(r)) => {
            Some(pc.client_for_redirect(r).ok_or(Refusal::RedirectInvalid)?)
        }
        (Some(Flow::DeviceCode), Some(pc), _) => {
            Some(device_client(provider, pc).ok_or(Refusal::FlowUnavailable)?)
        }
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
        calendars: Vec::new(),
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
        flow,
        device: None,
    };
    if provider.oauth() {
        // A calendar per written context, `creating` until the grant completes and the
        // sweeper makes it (VTI-CAL-127).
        let targets = written_contexts(state, &c).await;
        reconcile(&mut c, &targets);
    }
    match (flow, client, redirect) {
        (Some(Flow::AuthorizationCode), Some(client), Some(r)) => {
            let a = begin_grant(state, &mut c, &client, r, now).await?;
            let _g = WRITE_LOCK.lock().await;
            put(&state.calendar_ks, &c).await?;
            drop(_g);
            audit(state, "calendar.connector.create", &auth.did, &c, "").await;
            return Ok((c, Some(Grant::Code(a))));
        }
        (Some(Flow::DeviceCode), Some(client), _) => {
            // The provider is asked first: nothing is recorded for a device authorization it
            // will not open.
            let d = begin_device(state, auth, &mut c, &client, now).await?;
            let _g = WRITE_LOCK.lock().await;
            put(&state.calendar_ks, &c).await?;
            drop(_g);
            audit(state, "calendar.connector.create", &auth.did, &c, "").await;
            audit(state, "calendar.connector.device.open", &auth.did, &c, "").await;
            watch_device(state, &c.connector_id);
            return Ok((c, Some(Grant::Device(d))));
        }
        _ => {}
    }
    if provider == Provider::IcsBusy {
        // Busy time from a private iCalendar address (VTI-CAL-123, 124): opened, checked to
        // answer with a calendar, and kept sealed as the connector's credential.
        let sealed = ics
            .and_then(|i| str_of(i, "sealedAddress"))
            .unwrap_or_default();
        let address = open_ics_address(state, sealed).await?;
        check_ics(&address).await?;
        crate::auth::standing::recheck(auth).await?;
        keep_credential(state, &mut c, &address).await?;
        c.state = ConnectorState::Active;
        {
            let _g = WRITE_LOCK.lock().await;
            put(&state.calendar_ks, &c).await?;
        }
        audit(state, "calendar.connector.create", &auth.did, &c, "").await;
        kick(state, &c.connector_id);
        return Ok((c, None));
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
    crate::auth::standing::recheck(auth).await?;
    // A calendar per written context (VTI-CAL-127), each at an address fixed by the connector
    // and the context.
    let mut calendars = Vec::new();
    for cov in c.coverage.iter().filter(|cov| cov.writes()) {
        let label = context_label(state, &cov.context_id).await;
        let Some(url) =
            provider::Caldav::calendar_url(&home, &caldav_slug(&c.connector_id, &cov.context_id))
        else {
            return Err(Refusal::EndpointInvalid);
        };
        calendars.push(ContextCalendar {
            context_id: cov.context_id.clone(),
            name: cov.calendar_name(&label),
            state: CalendarState::Creating,
            provider_id: Some(url),
            named: None,
        });
    }
    // Remote first (VTI-CAL-108): the connector, its credential and each calendar's fixed
    // address are recorded — hidden as `provisioning` — before anything is made at the server,
    // so a creation that does not finish leaves a record the sweeper undoes, never an
    // unrecorded calendar.
    keep_credential(state, &mut c, &password).await?;
    c.caldav_endpoint = Some(endpoint.clone());
    c.caldav_username = Some(username.clone());
    c.caldav_home = Some(home.clone());
    c.calendars = calendars.clone();
    c.provisioning = true;
    {
        let _g = WRITE_LOCK.lock().await;
        put(&state.calendar_ks, &c).await?;
    }
    for cal in &calendars {
        let slug = caldav_slug(&c.connector_id, &cal.context_id);
        if let Err(f) = dav.create_calendar(&home, &slug, &cal.name).await {
            // A calendar may have been made even so (an answer lost): the sweeper deletes
            // every one at its fixed address and forgets the connector.
            change(state, &c.connector_id, |r| {
                r.state = ConnectorState::Removing;
                r.keep_calendar = false;
            })
            .await?;
            kick(state, &c.connector_id);
            return Err(caldav_fault(f));
        }
    }
    let Some(c) = change(state, &c.connector_id, |r| {
        r.provisioning = false;
        r.state = ConnectorState::Active;
        for cal in &mut r.calendars {
            if cal.state == CalendarState::Creating {
                cal.state = CalendarState::Active;
                cal.named = Some(cal.name.clone());
            }
        }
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

/// `vta/calendar/connectors/providers/list/0.1` and `/0.2`: which providers this VTA offers and
/// the ways in to each, recommended first — so a client offers only what can be completed
/// (VTI-CAL-119, 125) — and, at 0.2 (`reasons`), why what is not offered is not (VTI-CAL-132).
/// Never a client identifier or secret, nor anything of a connector.
///
/// # Errors
/// `notFound` for a context the caller has no standing in, or a store failure.
pub async fn providers(
    state: &AppState,
    auth: &AuthClaims,
    p: &Value,
    reasons: bool,
) -> Result<Value, Refusal> {
    if let Some(ctx) = str_of(p, "contextId")
        && !auth.has_context_access(ctx)
    {
        return Err(Refusal::NotFound);
    }
    let cfg = state.config.read().await.calendar.connectors.clone();
    let offers: Vec<Value> = [
        Provider::Google,
        Provider::Microsoft,
        Provider::Caldav,
        Provider::IcsBusy,
    ]
    .into_iter()
    .map(|p| provider_offer(&cfg, p, reasons))
    .collect();
    let held = all(&state.calendar_ks).await?.len();
    Ok(json!({
        "providers": offers,
        "connectorsHeld": held,
        "connectorLimit": cfg.limit,
    }))
}

/// Why a provider or a way in to it is not offered (VTI-CAL-132): derived from the operator's
/// configuration and the built-in table, and answered as nothing more than this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotOfferedReason {
    NoClient,
    BuiltinOff,
    RedirectNotRegistered,
    DeviceCodeDisabled,
    DeviceCodeUnsupported,
    DisabledByOperator,
    Unreachable,
}

impl NotOfferedReason {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoClient => "noClient",
            Self::BuiltinOff => "builtinOff",
            Self::RedirectNotRegistered => "redirectNotRegistered",
            Self::DeviceCodeDisabled => "deviceCodeDisabled",
            Self::DeviceCodeUnsupported => "deviceCodeUnsupported",
            Self::DisabledByOperator => "disabledByOperator",
            Self::Unreachable => "unreachable",
        }
    }
}

/// Why an OAuth provider with no client in use is not offered: the software ships one the
/// operator turned off, or there is none at all (VTI-CAL-132).
fn no_client_reason(cfg: &vta_config::CalendarConnectorsConfig, p: Provider) -> NotOfferedReason {
    let ships = match p {
        Provider::Google => !cfg.builtin.google.is_empty(),
        Provider::Microsoft => !cfg.builtin.microsoft.is_empty(),
        Provider::Caldav | Provider::IcsBusy => false,
    };
    if ships && !cfg.builtin_clients {
        NotOfferedReason::BuiltinOff
    } else {
        NotOfferedReason::NoClient
    }
}

fn is_loopback(r: &str) -> bool {
    r.starts_with("http://127.0.0.1") || r.starts_with("http://[::1]")
}

/// One provider's `VtaCalendarConnectorProviderOffer`; with `reasons`, as `providers/list/0.2`
/// answers it (VTI-CAL-132).
fn provider_offer(cfg: &vta_config::CalendarConnectorsConfig, p: Provider, reasons: bool) -> Value {
    let mut v = json!({
        "provider": p.as_str(),
        "available": true,
        "flows": [],
        "writes": p.writes(),
        "readsBusy": true,
    });
    let unavailable = |v: &mut Value, why: NotOfferedReason| {
        v["available"] = json!(false);
        // `unavailableBecause` keeps the 0.1 vocabulary there; 0.2 also knows `builtinOff`.
        v["unavailableBecause"] = json!(match why {
            NotOfferedReason::DisabledByOperator => "disabledByOperator",
            NotOfferedReason::Unreachable => "unreachable",
            NotOfferedReason::BuiltinOff if reasons => "builtinOff",
            _ => "notConfigured",
        });
        if reasons {
            v["reason"] = json!(why.as_str());
        }
    };
    match p {
        Provider::Google | Provider::Microsoft => {
            let Some(pc) = oauth_provider(cfg, p) else {
                unavailable(&mut v, no_client_reason(cfg, p));
                return v;
            };
            let clients = pc.all_clients();
            let built_in = |cs: &[&vta_config::OAuthClientConfig]| {
                !cs.is_empty() && cs.iter().all(|c| cfg.is_builtin(&c.client_id))
            };
            let mut flows = Vec::new();
            // A device code asks least of the principal — no browser on this machine, no
            // port — so it is recommended first where it can be completed (VTI-CAL-119).
            let device: Vec<_> = if p == Provider::Microsoft {
                clients.iter().filter(|c| c.device_code).collect()
            } else {
                Vec::new()
            };
            if !device.is_empty() {
                flows.push(json!({ "flow": "deviceCode", "builtIn": built_in(&device) }));
            }
            let code: Vec<_> = clients
                .iter()
                .filter(|c| !c.redirect_uris.is_empty())
                .collect();
            let mut kinds = Vec::new();
            let mut not_offered = Vec::new();
            let uris = || code.iter().flat_map(|c| &c.redirect_uris);
            if uris().any(|r| is_loopback(r)) {
                kinds.push("loopback");
            } else {
                not_offered.push(json!({
                    "flow": "authorizationCode",
                    "redirectKind": "loopback",
                    "reason": NotOfferedReason::RedirectNotRegistered.as_str(),
                }));
            }
            if uris().any(|r| r.starts_with("https://")) {
                kinds.push("extension");
            } else {
                not_offered.push(json!({
                    "flow": "authorizationCode",
                    "redirectKind": "extension",
                    "reason": NotOfferedReason::RedirectNotRegistered.as_str(),
                }));
            }
            if !code.is_empty() {
                flows.push(json!({
                    "flow": "authorizationCode",
                    "redirectKinds": kinds,
                    "builtIn": built_in(&code),
                }));
            }
            // Google's device flow admits no calendar scope (VTI-CAL-119); Microsoft's needs a
            // client allowing public client flows.
            if p == Provider::Google {
                not_offered.push(json!({
                    "flow": "deviceCode",
                    "reason": NotOfferedReason::DeviceCodeUnsupported.as_str(),
                }));
            } else if device.is_empty() {
                not_offered.push(json!({
                    "flow": "deviceCode",
                    "reason": NotOfferedReason::DeviceCodeDisabled.as_str(),
                }));
            }
            // Clients exist, but none admits a redirect address or takes a device code.
            if flows.is_empty() {
                unavailable(&mut v, NotOfferedReason::RedirectNotRegistered);
            }
            v["flows"] = json!(flows);
            if reasons && !not_offered.is_empty() {
                v["notOffered"] = json!(not_offered);
            }
        }
        Provider::Caldav => {
            if !cfg.caldav {
                unavailable(&mut v, NotOfferedReason::DisabledByOperator);
            } else if !cfg.caldav_hosts.is_empty() {
                let mut hosts: Vec<String> = cfg
                    .caldav_hosts
                    .iter()
                    .map(|h| h.to_ascii_lowercase())
                    .collect();
                hosts.sort();
                hosts.dedup();
                v["caldavHosts"] = json!(hosts);
            }
        }
        Provider::IcsBusy => {
            if !cfg.ics_busy {
                unavailable(&mut v, NotOfferedReason::DisabledByOperator);
            }
        }
    }
    v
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
    now: SystemTime,
) -> Result<Connector, Refusal> {
    let id = str_of(p, "connectorId").unwrap_or_default();
    let c = visible_one(state, auth, id).await?;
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
    // Item 5: the refresh token kept sealed; each context's calendar is made by the pass this
    // starts, before anything is written into it (VTI-CAL-127, 128).
    let renewal = c.seed_id.is_some();
    if let Err(e) = crate::auth::standing::recheck(auth).await {
        if c.provider == Provider::Google {
            provider::google_revoke(refresh).await;
        }
        return Err(e.into());
    }
    let lock = WRITE_LOCK.lock().await;
    // As it is now: its choices may have changed, or it may be gone.
    let mut c = match still_held(&state.calendar_ks, id).await {
        Ok(now) => now,
        Err(e) => {
            drop(lock);
            if c.provider == Provider::Google {
                provider::google_revoke(refresh).await;
            }
            return Err(e);
        }
    };
    keep_credential(state, &mut c, refresh).await?;
    // The credential was issued to this client: every refresh uses it from now on.
    c.client_id = Some(client.client_id.clone());
    c.client_builtin = cfg.is_builtin(&client.client_id);
    c.scopes = tokens.scopes.clone();
    c.flow = Some(Flow::AuthorizationCode);
    c.state = ConnectorState::Active;
    c.attempts = 0;
    c.next_attempt_at = None;
    c.updated_at = now;
    put(&state.calendar_ks, &c).await?;
    drop(lock);
    ACCESS.lock().await.insert(
        c.connector_id.clone(),
        (tokens.access_token.clone(), tokens.expires_at),
    );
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

/// `vta/calendar/connectors/update/0.1` and `/0.2`: the connector, and an authorization
/// request or a device authorization where a new grant was asked for.
///
/// # Errors
/// A [`Refusal`].
pub async fn update(
    state: &AppState,
    auth: &AuthClaims,
    p: &Value,
    now: SystemTime,
) -> Result<(Connector, Option<Grant>), Refusal> {
    let id = str_of(p, "connectorId").unwrap_or_default();
    let mut c = visible_one(state, auth, id).await?;
    if c.state == ConnectorState::Removing {
        return Err(Refusal::Removing);
    }
    let first = c.clone();
    let changes = [
        "label",
        "coverage",
        "busy",
        "reauthorize",
        "caldavPassword",
        "icsAddress",
    ];
    if !changes.iter().any(|k| p.get(*k).is_some()) {
        return Err(Refusal::ParametersInvalid(
            "nothing was asked to change".into(),
        ));
    }
    if (p.get("reauthorize").is_some() && !c.provider.oauth())
        || (p.get("caldavPassword").is_some() && c.provider != Provider::Caldav)
        || (p.get("icsAddress").is_some() && c.provider != Provider::IcsBusy)
    {
        return Err(Refusal::ParametersInvalid(
            "`reauthorize` is an OAuth provider's, `caldavPassword` a CalDAV server's and \
             `icsAddress` an icsBusy connector's"
                .into(),
        ));
    }
    if !c.provider.writes() && p.get("coverage").is_some() {
        return Err(Refusal::ParametersInvalid(
            "an icsBusy connector writes nothing: it takes no `coverage`".into(),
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
        if !c.provider.writes() && !c.busy.enabled {
            return Err(Refusal::ParametersInvalid(
                "an icsBusy connector reads busy time: `busy.enabled` is true; remove it instead"
                    .into(),
            ));
        }
        changed.push("busy");
    }
    if let Some(l) = str_of(p, "label") {
        c.label = l.to_string();
        changed.push("label");
    }
    let cfg = state.config.read().await.calendar.connectors.clone();
    let offered = oauth_provider(&cfg, c.provider);
    let mut grant = None;
    let flow = match p.pointer("/reauthorize/flow").and_then(Value::as_str) {
        Some(f) => {
            Flow::parse(f).ok_or_else(|| Refusal::ParametersInvalid("unknown flow".into()))?
        }
        None => Flow::AuthorizationCode,
    };
    let reauthorize = p
        .pointer("/reauthorize/redirectUri")
        .and_then(Value::as_str);
    if p.get("reauthorize").is_some() && reauthorize.is_some() != (flow == Flow::AuthorizationCode)
    {
        return Err(Refusal::ParametersInvalid(
            "`reauthorize.redirectUri` is given for an authorization code, and only for one".into(),
        ));
    }
    let mut opened_device = false;
    if p.get("reauthorize").is_some() && flow == Flow::DeviceCode {
        let Some(pc) = offered.as_ref() else {
            return Err(Refusal::ProviderRefused);
        };
        let Some(client) = device_client(c.provider, pc) else {
            return Err(Refusal::FlowUnavailable);
        };
        // One request at a time: a pending authorization code is dropped.
        erase(state, &auth_key(&c.connector_id)).await?;
        grant = Some(Grant::Device(
            begin_device(state, auth, &mut c, &client, now).await?,
        ));
        opened_device = true;
        changed.push("reauthorize");
    }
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
    if let (Some(r), false) = (redirect, opened_device) {
        let Some(pc) = offered else {
            return Err(Refusal::ProviderRefused);
        };
        // The client admitting this redirect, which may be another than the one the current
        // credential was issued to (a grant renewed from the browser extension rather than
        // `pnm`): it becomes the connector's client once the new grant is redeemed.
        let Some(client) = pc.client_for_redirect(&r) else {
            return Err(Refusal::RedirectInvalid);
        };
        // One request at a time: an open device authorization is closed.
        cancel_device(state, &mut c).await?;
        grant = Some(Grant::Code(
            begin_grant(state, &mut c, &client, &r, now).await?,
        ));
        changed.push("reauthorize");
    }
    // Kept with the record, once it is known to be held still.
    let mut secret = None;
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
        crate::auth::standing::recheck(auth).await?;
        secret = Some(password);
        if c.state == ConnectorState::ReauthorizationRequired {
            c.state = ConnectorState::Active;
            c.attempts = 0;
            c.next_attempt_at = None;
        }
        changed.push("password");
    }
    let mut address_replaced = false;
    if let Some(sealed) = str_of(p, "icsAddress") {
        // Checked to answer with a calendar before the old one is erased (VTI-CAL-124).
        let address = open_ics_address(state, sealed).await?;
        check_ics(&address).await?;
        crate::auth::standing::recheck(auth).await?;
        secret = Some(address);
        if matches!(
            c.state,
            ConnectorState::ReauthorizationRequired | ConnectorState::Failing
        ) {
            c.state = ConnectorState::Active;
            c.attempts = 0;
        }
        address_replaced = true;
        changed.push("address");
    }
    let _g = WRITE_LOCK.lock().await;
    // What was not asked to change is taken as it stands now, the sweeper's calendars and
    // another's choices alike, never as read above.
    let held = match still_held(&state.calendar_ks, &c.connector_id).await {
        Ok(held) => held,
        Err(e) => {
            // Nothing is left behind of the grant begun for it.
            erase(state, &auth_key(&c.connector_id)).await?;
            erase(state, &device_key(&c.connector_id)).await?;
            return Err(e);
        }
    };
    c = onto(&held, &first, &c).map_err(|e| Refusal::Store(e.to_string()))?;
    if let Some(secret) = &secret {
        keep_credential(state, &mut c, secret).await?;
    }
    // Item 4: reading turned off discards what was read (VTI-CAL-111).
    if !c.busy.enabled {
        state.calendar_ks.remove(busy_key(&c.connector_id)).await?;
        c.last_read_at = None;
    } else if !was_reading || address_replaced {
        // Read at once.
        c.last_read_at = None;
    }
    c.updated_at = now;
    // A change of mode is written at once rather than at the next backoff (VTI-CAL-109).
    c.next_attempt_at = None;
    // Each context written now, with its calendar's name (VTI-CAL-127 – 129).
    let targets = written_contexts(state, &c).await;
    if c.provider.writes() && c.calendar.is_none() && !c.provisioning {
        // A context added is `creating` and one dropped `removing` in this very answer; nothing
        // more is written into a dropped one (VTI-CAL-128, 129).
        reconcile(&mut c, &targets);
    }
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
    if opened_device {
        audit(state, "calendar.connector.device.open", &auth.did, &c, "").await;
        watch_device(state, &c.connector_id);
    }
    if address_replaced {
        // VTI-CAL-126: by the connector and provider alone, never the address.
        audit(
            state,
            "calendar.connector.address.replace",
            &auth.did,
            &c,
            "",
        )
        .await;
    }
    kick(state, &c.connector_id);
    Ok((c, grant))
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
    now: SystemTime,
) -> Result<Connector, Refusal> {
    let id = str_of(p, "connectorId").unwrap_or_default();
    let c = visible_one(state, auth, id).await?;
    if c.state == ConnectorState::Removing {
        return Ok(c);
    }
    // Busy time stops counting at once; an open device authorization is no longer polled.
    state.calendar_ks.remove(busy_key(id)).await?;
    erase(state, &auth_key(id)).await?;
    erase(state, &device_key(id)).await?;
    let _g = WRITE_LOCK.lock().await;
    // As it is now, never as read above: what was changed since is removed with it, and a
    // connector removed since is not brought back.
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
    c.device = None;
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
        if let Err(e) = settle_one(&state, &id, clock::now()).await {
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
async fn standing(state: &AppState, did: &str, ctx: &str, now: SystemTime) -> bool {
    match vti_common::acl::get_acl_entry(&state.acl_ks, did).await {
        Ok(Some(e)) => {
            e.can_act_in(ctx)
                && vti_common::acl::entry_stands(
                    &state.acl_ks,
                    &e,
                    u64::try_from(clock::unix_secs(now)).unwrap_or(0),
                )
                .await
        }
        _ => false,
    }
}

/// What `c` should hold in `cov`'s context's calendar now (VTI-CAL-103, 104, 109, 127): the
/// context's entries as the context's or community's mode allows. A notified entry is at most
/// busy time; an event cancelled, a notification withdrawn or a registration ended is not
/// held; an action item and an agenda session are not written. Standing is the caller's to
/// check (VTI-CAL-100).
///
/// # Errors
/// A store failure.
pub async fn desired(
    state: &AppState,
    c: &Connector,
    cov: &Coverage,
    now: SystemTime,
) -> Result<Vec<Desired>, AppError> {
    let mut out: BTreeMap<String, Desired> = BTreeMap::new();
    if !cov.writes() {
        return Ok(Vec::new());
    }
    let listed = crate::operations::calendar::list(
        state,
        std::slice::from_ref(&cov.context_id),
        clock::add_secs(now, -WRITE_PAST_DAYS * 86_400),
        clock::add_secs(now, WRITE_AHEAD_DAYS * 86_400),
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
            if !hosting && !matches!(status, Some("going" | "maybe" | "pending" | "waitlisted")) {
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
    Ok(out.into_values().collect())
}

async fn written_rows(
    ks: &KeyspaceHandle,
    prefix: &str,
) -> Result<BTreeMap<String, WrittenRow>, AppError> {
    let prefix = prefix.to_string();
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

    async fn rename_calendar(&self, cal: &str, name: &str) -> Result<(), Fault> {
        match self {
            Self::Google(t) => provider::google_rename_calendar(t, cal, name).await,
            Self::Microsoft(t) => provider::graph_rename_calendar(t, cal, name).await,
            Self::Caldav { .. } => self.dav().expect("caldav").rename_calendar(cal, name).await,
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
        // Nothing is ever written or deleted at an iCalendar address (VTI-CAL-123).
        Provider::IcsBusy => Ok(None),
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
                && *exp > clock::now()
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

async fn caldav_home(session: &Session, c: &Connector) -> Result<String, Fault> {
    match &c.caldav_home {
        Some(h) => Ok(h.clone()),
        None => session.dav().expect("caldav").home().await,
    }
}

/// `ctx`'s calendar at the provider (VTI-CAL-127): the one already made for it — by an attempt
/// whose answer was lost — or a new one named `name`.
async fn ensure_calendar(
    session: &Session,
    c: &Connector,
    ctx: &str,
    name: &str,
) -> Result<String, Fault> {
    let marker = context_marker(&c.connector_id, ctx);
    match session {
        Session::Google(t) => provider::google_ensure_calendar(t, &marker, name).await,
        Session::Microsoft(t) => provider::graph_ensure_calendar(t, &marker, name).await,
        Session::Caldav { .. } => {
            let home = caldav_home(session, c).await?;
            session
                .dav()
                .expect("caldav")
                .create_calendar(&home, &caldav_slug(&c.connector_id, ctx), name)
                .await
        }
    }
}

/// `ctx`'s calendar, if one was made for it though its identifier was never recorded.
async fn find_calendar(
    session: &Session,
    c: &Connector,
    ctx: &str,
) -> Result<Option<String>, Fault> {
    let marker = context_marker(&c.connector_id, ctx);
    match session {
        Session::Google(t) => provider::google_find_calendar(t, &marker).await,
        Session::Microsoft(t) => provider::graph_find_calendar(t, &marker).await,
        // Its address is fixed: deleting one never made is done.
        Session::Caldav { .. } => {
            let home = caldav_home(session, c).await?;
            Ok(provider::Caldav::calendar_url(
                &home,
                &caldav_slug(&c.connector_id, ctx),
            ))
        }
    }
}

/// Bring `c.calendars` to `targets` — each context it writes now, with the name its calendar
/// is to have (VTI-CAL-127 – 129): a context new to it gets a calendar `creating`; one no
/// longer written has its calendar `removing`, never written again; a name changed is renamed
/// by the next pass. Changes nothing at the provider.
pub(crate) fn reconcile(c: &mut Connector, targets: &[(String, String)]) {
    // A single calendar not yet adopted: the pass adopting it reconciles after.
    if c.calendar.is_some() {
        return;
    }
    for (ctx, name) in targets {
        match c.calendars.iter_mut().find(|x| &x.context_id == ctx) {
            // Being removed: made again once it is gone.
            Some(x) if x.state == CalendarState::Removing => {}
            Some(x) => x.name.clone_from(name),
            None => c.calendars.push(ContextCalendar {
                context_id: ctx.clone(),
                name: name.clone(),
                state: CalendarState::Creating,
                provider_id: None,
                named: None,
            }),
        }
    }
    for x in &mut c.calendars {
        if !targets.iter().any(|(ctx, _)| ctx == &x.context_id) {
            x.state = CalendarState::Removing;
        }
    }
}

/// The single calendar a connector made before calendars were kept per context (VTI-CAL-127):
/// adopted as its home context's — or, where the home context is not written, the first
/// written context's — with what was written into it, and renamed by the next pass. With no
/// context written, it is deleted.
async fn adopt_legacy(state: &AppState, c: &Connector) -> Result<Option<Connector>, AppError> {
    let Some(legacy) = c.calendar.clone() else {
        return Ok(Some(c.clone()));
    };
    let ks = &state.calendar_ks;
    let writes = |ctx: &str| c.coverage.iter().any(|v| v.context_id == ctx && v.writes());
    let to = if writes(&c.context_id) {
        Some(c.context_id.clone())
    } else {
        c.coverage
            .iter()
            .find(|v| v.writes())
            .map(|v| v.context_id.clone())
    };
    let ctx = to.clone().unwrap_or_else(|| c.context_id.clone());
    // What was written moves first: a pass that stops part-way moves the rest next time.
    let old = legacy_written_prefix(&c.connector_id);
    for (uid, row) in written_rows(ks, &old).await? {
        ks.insert(
            format!("{}{uid}", written_prefix(&c.connector_id, &ctx)),
            &row,
        )
        .await?;
        ks.remove(format!("{old}{uid}")).await?;
    }
    let label = context_label(state, &ctx).await;
    let name = c.coverage.iter().find(|v| v.context_id == ctx).map_or_else(
        || default_calendar_name(&label),
        |v| v.calendar_name(&label),
    );
    change(state, &c.connector_id, |r| {
        r.calendar = None;
        r.calendars.retain(|x| x.context_id != ctx);
        r.calendars.push(ContextCalendar {
            context_id: ctx.clone(),
            name: name.clone(),
            state: if to.is_some() {
                CalendarState::Active
            } else {
                CalendarState::Removing
            },
            provider_id: Some(legacy.clone()),
            // Named `VTI` before: renamed to its context's name.
            named: None,
        });
    })
    .await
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
    let secs = base
        .max(asked)
        .saturating_add(rand::rng().random_range(0..30));
    Duration::from_secs(u64::try_from(secs).unwrap_or(0))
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
    now: SystemTime,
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
            r.next_attempt_at = Some(clock::add(now, backoff(r.attempts, f.retry_after)));
            return;
        }
        r.state = entering;
        r.last_fault = Some(LastFault {
            code: f.code.as_str().into(),
            occurred_at: now,
        });
        r.attempts = r.attempts.saturating_add(1);
        r.next_attempt_at = Some(clock::add(now, backoff(r.attempts, f.retry_after)));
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
pub async fn settle_one(state: &AppState, id: &str, now: SystemTime) -> Result<(), AppError> {
    let lock = pass_lock(id);
    let _pass = lock.lock().await;
    let Some(c) = get(&state.calendar_ks, id).await? else {
        return Ok(());
    };
    // An open device authorization is polled on its own interval, whatever the backoff
    // (VTI-CAL-120); nothing is written or read meanwhile.
    if c.device.is_some() && c.state != ConnectorState::Removing {
        return poll_device(state, &c, now).await;
    }
    if c.next_attempt_at.is_some_and(|t| t > now) {
        return Ok(());
    }
    match c.state {
        // A creation still running, or one that stopped part-way: undone once it is older
        // than any creation takes (VTI-CAL-108).
        ConnectorState::Authorizing
            if c.provisioning
                && clock::since(now, c.created_at) > minutes(AUTHORIZATION_TTL_MINUTES) =>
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
        ConnectorState::Authorizing
        | ConnectorState::ReauthorizationRequired
        | ConnectorState::AwaitingUser => Ok(()),
        ConnectorState::Removing => remove_pass(state, &c, now).await,
        ConnectorState::Active | ConnectorState::Failing if c.provider == Provider::IcsBusy => {
            ics_pass(state, c, now).await
        }
        ConnectorState::Active | ConnectorState::Failing => write_pass(state, c, now).await,
    }
}

/// An `icsBusy` connector's pass: read the address when due and keep its busy intervals —
/// nothing is ever written (VTI-CAL-123, 124).
async fn ics_pass(state: &AppState, c: Connector, now: SystemTime) -> Result<(), AppError> {
    let due = c.state == ConnectorState::Failing
        || c.last_read_at
            .is_none_or(|t| clock::since(now, t) >= minutes(BUSY_READ_EVERY_MINUTES));
    if !due {
        return Ok(());
    }
    let address = match credential(state, &c).await? {
        Some(a) => a,
        // Nothing kept (a restore): the principal gives the address again (VTI-CAL-106).
        None => {
            return record_fault(state, &c, Fault::of(FaultCode::AddressRejected), now).await;
        }
    };
    let to = clock::add_secs(now, crate::operations::calendar::BUSY_HORIZON_DAYS * 86_400);
    let periods = match provider::ics_free_busy(&address, now, to).await {
        Ok(p) => p,
        Err(f) => return record_fault(state, &c, f, now).await,
    };
    let intervals = crate::operations::calendar::busy_intervals(&periods, now);
    state
        .calendar_ks
        .insert(
            busy_key(&c.connector_id),
            &BusyRead {
                intervals,
                read_at: now,
            },
        )
        .await?;
    let before = c.state;
    let updated = change(state, &c.connector_id, |r| {
        if r.state == ConnectorState::Removing {
            return;
        }
        r.state = ConnectorState::Active;
        r.attempts = 0;
        r.next_attempt_at = None;
        r.last_read_at = Some(now);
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

/// Delete `ctx`'s calendar at the provider with what was written into it, then forget it
/// (VTI-CAL-129).
async fn drop_calendar(
    state: &AppState,
    session: &Session,
    c: &Connector,
    cal: &ContextCalendar,
) -> Result<(), Fault> {
    let id = match &cal.provider_id {
        Some(id) => Some(id.clone()),
        None => find_calendar(session, c, &cal.context_id).await?,
    };
    if let Some(id) = id {
        session.delete_calendar(&id).await?;
    }
    let ks = &state.calendar_ks;
    let gone = async {
        for k in ks
            .prefix_keys(written_prefix(&c.connector_id, &cal.context_id))
            .await?
        {
            ks.remove(k).await?;
        }
        change(state, &c.connector_id, |r| {
            r.calendars.retain(|x| {
                !(x.context_id == cal.context_id && x.state == CalendarState::Removing)
            });
        })
        .await
    };
    if let Err(e) = gone.await {
        tracing::warn!(connector = %c.connector_id, error = %e, "a removed calendar's rows were not erased; the next pass tries again");
        return Err(Fault::of(FaultCode::ProviderUnreachable));
    }
    audit(
        state,
        "calendar.connector.calendar.removed",
        "vta",
        c,
        &format!("context {}", cal.context_id),
    )
    .await;
    Ok(())
}

/// Forget what was written into `ctx`'s calendar and mark it `missing`: the provider no
/// longer has it, and the next pass makes it again and writes everything into it
/// (VTI-CAL-103, 127).
async fn mark_missing(state: &AppState, c: &Connector, ctx: &str) -> Result<(), AppError> {
    let ks = &state.calendar_ks;
    for k in ks.prefix_keys(written_prefix(&c.connector_id, ctx)).await? {
        ks.remove(k).await?;
    }
    change(state, &c.connector_id, |r| {
        if let Some(x) = r
            .calendars
            .iter_mut()
            .find(|x| x.context_id == ctx && x.state != CalendarState::Removing)
        {
            x.state = CalendarState::Missing;
            x.provider_id = None;
            x.named = None;
        }
    })
    .await?;
    Ok(())
}

async fn write_pass(state: &AppState, c: Connector, now: SystemTime) -> Result<(), AppError> {
    let ks = &state.calendar_ks;
    let session = match open(state, &c).await {
        Ok(Some(s)) => s,
        // No credential kept: a restored VTA asks for access again (VTI-CAL-106).
        Ok(None) => {
            return record_fault(state, &c, Fault::of(FaultCode::GrantRevoked), now).await;
        }
        Err(f) => return record_fault(state, &c, f, now).await,
    };
    let Some(c) = adopt_legacy(state, &c).await? else {
        return Ok(());
    };
    // The contexts written now: each covered context written in, where the configuring party
    // still has standing (VTI-CAL-100, 129).
    let mut targets = Vec::new();
    for t in written_contexts(state, &c).await {
        if standing(state, &c.created_by, &t.0, now).await {
            targets.push(t);
        }
    }
    let Some(c) = change(state, &c.connector_id, |r| reconcile(r, &targets)).await? else {
        return Ok(());
    };
    if c.state == ConnectorState::Removing {
        return Ok(());
    }
    // A context no longer served: its calendar and what was written there go (VTI-CAL-129).
    for cal in c
        .calendars
        .iter()
        .filter(|x| x.state == CalendarState::Removing)
    {
        if let Err(f) = drop_calendar(state, &session, &c, cal).await {
            return record_fault(state, &c, f, now).await;
        }
    }
    // A context new to the connector, or whose calendar went missing: its calendar is made
    // before anything is written into it (VTI-CAL-128).
    for cal in c
        .calendars
        .iter()
        .filter(|x| matches!(x.state, CalendarState::Creating | CalendarState::Missing))
    {
        let id = match ensure_calendar(&session, &c, &cal.context_id, &cal.name).await {
            Ok(id) => id,
            Err(f) => return record_fault(state, &c, f, now).await,
        };
        change(state, &c.connector_id, |r| {
            if let Some(x) = r
                .calendars
                .iter_mut()
                .find(|x| x.context_id == cal.context_id && x.state != CalendarState::Removing)
            {
                x.provider_id = Some(id.clone());
                x.state = CalendarState::Active;
                x.named = Some(cal.name.clone());
            }
        })
        .await?;
        audit(
            state,
            "calendar.connector.calendar.created",
            "vta",
            &c,
            &format!("context {}", cal.context_id),
        )
        .await;
    }
    let Some(c) = get(ks, &c.connector_id).await? else {
        return Ok(());
    };
    // A name changed: renamed at the provider (VTI-CAL-127).
    for cal in c
        .calendars
        .iter()
        .filter(|x| x.state == CalendarState::Active && x.named.as_deref() != Some(&x.name))
    {
        let Some(id) = &cal.provider_id else { continue };
        match session.rename_calendar(id, &cal.name).await {
            Ok(()) => {
                change(state, &c.connector_id, |r| {
                    if let Some(x) = r.calendars.iter_mut().find(|x| {
                        x.context_id == cal.context_id && x.state == CalendarState::Active
                    }) {
                        x.named = Some(cal.name.clone());
                    }
                })
                .await?;
            }
            Err(f) if f.code == FaultCode::CalendarMissing => {
                mark_missing(state, &c, &cal.context_id).await?;
                return record_fault(state, &c, f, now).await;
            }
            Err(f) => return record_fault(state, &c, f, now).await,
        }
    }
    // Each context's entries, only into its own calendar (VTI-CAL-127).
    let mut ops: Vec<(String, String, String, Option<Written>, Option<String>)> = Vec::new();
    for cal in c
        .calendars
        .iter()
        .filter(|x| x.state == CalendarState::Active)
    {
        let (Some(id), Some(cov)) = (
            &cal.provider_id,
            c.coverage.iter().find(|v| v.context_id == cal.context_id),
        ) else {
            continue;
        };
        let want = desired(state, &c, cov, now).await?;
        let held = written_rows(ks, &written_prefix(&c.connector_id, &cal.context_id)).await?;
        let wanted: BTreeMap<&str, &Desired> = want.iter().map(|d| (d.uid.as_str(), d)).collect();
        for d in &want {
            let dg = written_digest(&d.written);
            let row = held.get(&d.uid);
            if row.is_none_or(|r| r.digest != dg) {
                ops.push((
                    cal.context_id.clone(),
                    id.clone(),
                    d.uid.clone(),
                    Some(d.written.clone()),
                    row.and_then(|r| r.provider_id.clone()),
                ));
            }
        }
        for (uid, row) in &held {
            if !wanted.contains_key(uid.as_str()) {
                ops.push((
                    cal.context_id.clone(),
                    id.clone(),
                    uid.clone(),
                    None,
                    row.provider_id.clone(),
                ));
            }
        }
    }
    let total = ops.len();
    let mut done = 0usize;
    for (ctx, calendar, uid, w, known) in ops {
        let res = match &w {
            Some(w) => session.upsert(&calendar, &uid, known.as_deref(), w).await,
            None => session
                .delete(&calendar, &uid, known.as_deref())
                .await
                .map(|()| None),
        };
        match res {
            Ok(provider_id) => {
                let key = format!("{}{uid}", written_prefix(&c.connector_id, &ctx));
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
                    // The calendar was deleted at the provider: made again by the next pass,
                    // and everything written into it (VTI-CAL-103).
                    mark_missing(state, &c, &ctx).await?;
                }
                let left = u64::try_from(total - done).unwrap_or(u64::MAX);
                change(state, &c.connector_id, |r| r.pending_writes = left).await?;
                return record_fault(state, &c, f, now).await;
            }
        }
    }
    // Reading free/busy back, when due (VTI-CAL-110, 111) — never from the VTA's own
    // calendars (VTI-CAL-112).
    let own: Vec<String> = c
        .calendars
        .iter()
        .filter_map(|x| x.provider_id.clone())
        .collect();
    let mut read_at = c.last_read_at;
    if c.busy.enabled
        && c.last_read_at
            .is_none_or(|t| clock::since(now, t) >= minutes(BUSY_READ_EVERY_MINUTES))
    {
        let from = now;
        let to = clock::add_secs(now, crate::operations::calendar::BUSY_HORIZON_DAYS * 86_400);
        let res = match &session {
            Session::Google(t) => {
                provider::google_free_busy(t, &own, &c.busy.calendars, from, to).await
            }
            Session::Microsoft(t) => {
                provider::graph_free_busy(t, &own, &c.busy.calendars, from, to).await
            }
            Session::Caldav { .. } => {
                let dav = session.dav().expect("caldav");
                let home = c.caldav_home.clone().unwrap_or_default();
                dav.free_busy(&home, &own, &c.busy.calendars, from, to)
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
    #[serde(with = "serde_intervals")]
    intervals: Vec<(SystemTime, SystemTime)>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    read_at: SystemTime,
}

/// Intervals as `[start, end]` pairs of RFC 3339 strings, each written as a lone field is.
mod serde_intervals {
    use std::time::SystemTime;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    struct At(#[serde(with = "affinidi_time::serde_rfc3339")] SystemTime);

    pub fn serialize<S: Serializer>(
        v: &[(SystemTime, SystemTime)],
        s: S,
    ) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter().map(|(a, b)| (At(*a), At(*b))))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Vec<(SystemTime, SystemTime)>, D::Error> {
        let v: Vec<(At, At)> = Deserialize::deserialize(d)?;
        Ok(v.into_iter().map(|(a, b)| (a.0, b.0)).collect())
    }
}

/// The busy time read back that counts in `ctx` (VTI-CAL-113): from every connector reading
/// it whose principal named `ctx` (by default, the connector's own context), which is active or
/// retrying, and whose configuring party still has standing in `ctx` — losing it stops the
/// counting at once (VTI-CAL-129).
///
/// # Errors
/// A store failure.
pub async fn busy_counted(
    state: &AppState,
    ctx: &str,
) -> Result<Vec<(SystemTime, SystemTime)>, AppError> {
    let ks = &state.calendar_ks;
    let mut out = Vec::new();
    for c in all(ks).await? {
        // A renewal awaiting the principal still holds its earlier grant (VTI-CAL-122).
        let renewing = c.device.as_ref().is_some_and(|d| d.renewal)
            && matches!(
                c.device.as_ref().map(|d| d.previous_state),
                Some(ConnectorState::Active | ConnectorState::Failing)
            );
        if !c.busy.enabled
            || !(matches!(c.state, ConnectorState::Active | ConnectorState::Failing) || renewing)
            || !c.counted_contexts().iter().any(|x| x == ctx)
            || !standing(state, &c.created_by, ctx, now()).await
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
async fn remove_pass(state: &AppState, c: &Connector, now: SystemTime) -> Result<(), AppError> {
    let ks = &state.calendar_ks;
    let session = match open(state, c).await {
        Ok(s) => s,
        Err(f) if f.code.needs_reauthorization() => None,
        Err(f) => return record_fault(state, c, f, now).await,
    };
    // Every context's calendar, one still `removing` included, and a calendar made before
    // calendars were kept per context (VTI-CAL-129).
    if let (Some(s), false) = (&session, c.keep_calendar) {
        let mut ids: Vec<String> = c.calendar.iter().cloned().collect();
        for cal in &c.calendars {
            match &cal.provider_id {
                Some(id) => ids.push(id.clone()),
                None => match find_calendar(s, c, &cal.context_id).await {
                    Ok(Some(id)) => ids.push(id),
                    Ok(None) => {}
                    Err(f) if f.code.needs_reauthorization() => {}
                    Err(f) => return record_fault(state, c, f, now).await,
                },
            }
        }
        for id in ids {
            if let Err(f) = s.delete_calendar(&id).await
                && !f.code.needs_reauthorization()
            {
                return record_fault(state, c, f, now).await;
            }
        }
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
    vta_keys::imported::delete_secret(secrets, &device_key(id)).await?;
    erase_written(ks, id).await?;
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
        if let Err(e) = settle_one(state, &c.connector_id, clock::now()).await {
            tracing::warn!(connector = %c.connector_id, error = %e, "calendar connector pass failed; the next pass tries again");
        }
    }
    Ok(())
}

/// Erase what `id` wrote, every context's and any from before calendars were kept per context.
async fn erase_written(ks: &KeyspaceHandle, id: &str) -> Result<(), AppError> {
    for prefix in [legacy_written_prefix(id), all_written_prefix(id)] {
        for k in ks.prefix_keys(prefix).await? {
            ks.remove(k).await?;
        }
    }
    Ok(())
}

/// A context deleted takes the connectors homed in it with it: their records, credentials and
/// what they wrote and read — what is at the provider stays, nothing being left to reach it
/// with. A connector homed elsewhere stops serving it: dropped from its coverage and from where
/// its busy time counts, its calendar there `removing`, deleted by the next pass (VTI-CAL-129).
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
            if c.contexts().iter().any(|x| x == context) {
                let _g = WRITE_LOCK.lock().await;
                if let Some(mut r) = get(ks, &c.connector_id).await? {
                    r.coverage.retain(|v| v.context_id != context);
                    r.busy.context_ids.retain(|x| x != context);
                    for x in &mut r.calendars {
                        if x.context_id == context {
                            x.state = CalendarState::Removing;
                        }
                    }
                    r.next_attempt_at = None;
                    put(ks, &r).await?;
                }
            }
            continue;
        }
        vta_keys::imported::delete_secret(secrets, &credential_key(&c.connector_id)).await?;
        vta_keys::imported::delete_secret(secrets, &auth_key(&c.connector_id)).await?;
        vta_keys::imported::delete_secret(secrets, &device_key(&c.connector_id)).await?;
        erase_written(ks, &c.connector_id).await?;
        ks.remove(busy_key(&c.connector_id)).await?;
        ks.remove(record_key(&c.connector_id)).await?;
        ACCESS.lock().await.remove(&c.connector_id);
        removed += 1;
    }
    Ok(removed)
}

#[cfg(test)]
mod chrono_form_tests {
    use super::*;

    #[test]
    fn connector_chrono_form_round_trips() {
        crate::clock::assert_chrono_forms_round_trip::<Connector>(
            r#"{"connectorId":"cc_1","contextId":"ctx","provider":"google","label":"Work","state":"active","coverage":[],"busy":{"enabled":true,"calendars":[],"contextIds":[]},"scopes":[],"createdBy":"did:example:me","createdAt":"{T}","updatedAt":"{T}","lastWriteAt":"{T}","lastReadAt":"{T}","lastFault":{"code":"providerUnreachable","occurredAt":"{T}"},"attempts":1,"nextAttemptAt":"{T}","pendingWrites":0,"keepCalendar":false,"device":{"clientId":"c","expiresAt":"{T}","intervalSecs":5,"nextPollAt":"{T}","renewal":false,"previousState":"active","seedId":1}}"#,
        );
    }

    #[test]
    fn pending_grant_chrono_form_round_trips() {
        crate::clock::assert_chrono_forms_round_trip::<PendingGrant>(
            r#"{"stateDigest":"d","verifier":"v","redirectUri":"http://127.0.0.1/cb","expiresAt":"{T}","clientId":"c"}"#,
        );
    }

    #[test]
    fn busy_read_chrono_form_round_trips() {
        crate::clock::assert_chrono_forms_round_trip::<BusyRead>(
            r#"{"intervals":[["{T}","{T}"],["{T}","{T}"]],"readAt":"{T}"}"#,
        );
    }

    #[test]
    fn busy_read_without_intervals_round_trips() {
        crate::clock::assert_chrono_forms_round_trip::<BusyRead>(
            r#"{"intervals":[],"readAt":"{T}"}"#,
        );
    }
}
