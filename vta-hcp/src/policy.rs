//! The provider's policy: lifetimes, caps and the configured vocabulary
//! (hcp.md §4.1, §5.2, §6, §11 decisions 9 and 16).
//!
//! The values HCP or the suite fixes are constants; the ones the VTA chooses
//! are fields with those choices as defaults, so `vta-service` can fill them
//! from configuration (purpose IRIs, the Client Operator) without a code
//! change.

use std::time::Duration;

use crate::wire::grants_request;

/// The longest a temporary grant may last (HCP 6.1.3).
pub const MAX_TEMPORARY_GRANT: Duration = Duration::from_secs(24 * 60 * 60);

/// How long a Management Client token is honoured after it is minted
/// (hcp.md §4.4, "Management tokens"). Short, like the VTA's own access
/// tokens: the Management Client mints another rather than holding one long.
pub const MANAGEMENT_TOKEN_LIFETIME: Duration = Duration::from_secs(60 * 60);

/// The most entries a query returns, whatever `maxEntries` asks (hcp.md §6).
pub const MAX_ENTRIES_CAP: u64 = 20;

/// The longest `useUntil` for a client with no notification endpoint
/// (HCP 6.2.3, 7.6).
pub const NO_ENDPOINT_USE_UNTIL: Duration = Duration::from_secs(60 * 60);

/// The longest a revocation notice is retried after its first attempt
/// (hcp.md §8; the suite's question 16).
pub const NOTICE_GIVE_UP_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

/// How long a pending notice with no push carrying it is left before the sweep
/// takes it as never queued and queues it again (`notify::unsent`): long enough
/// that the revoke's own first attempt, still being resolved and queued, is
/// never doubled.
pub const NOTICE_REQUEUE_AFTER: Duration = Duration::from_secs(60);

/// How long after the person approves a hold the client may still collect the
/// grant: the life of the single-use consent grant an approval writes
/// (`vta-service`'s `task_consent::GRANT_TTL_SECS`, 600 seconds; hcp.md §5.2,
/// "Four timers"). An approval comes at the latest when the hold's 300 seconds
/// end, so the grant's first response is at the latest this long after that.
pub const APPROVAL_COLLECT_WINDOW: Duration = Duration::from_secs(600);

/// How long a persistent grant's access token lasts from minting: HCP 13.4's
/// maximum. A persistent grant has no `expiresAt` to end it with, so the client
/// renews it (`hcp/grants/renew`).
pub const PERSISTENT_TOKEN_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// The longest renewal horizon a persistent grant may have: HCP 13.4's maximum
/// refresh-token lifetime for a persistent grant, 1 year.
pub const MAX_RENEWAL_HORIZON: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// The shortest renewal horizon a provider may set (one day): shorter, a
/// persistent grant's 24-hour token could not be renewed once.
pub const MIN_RENEWAL_HORIZON: Duration = Duration::from_secs(24 * 60 * 60);

/// The renewal horizon unless configured otherwise (30 days).
pub const DEFAULT_RENEWAL_HORIZON: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// The shortest election window a provider may set (one minute): the suite's
/// `hcp/grants/elect` asks for "a few minutes" beyond the approval, and less
/// than a minute leaves the person no time to read what persistence means.
pub const MIN_ELECTION_WINDOW: Duration = Duration::from_secs(60);

/// The longest election window a provider may set (one hour): "short enough
/// that the client is not kept waiting long" (`hcp/grants/elect`, "The
/// election", rule 2).
pub const MAX_ELECTION_WINDOW: Duration = Duration::from_secs(60 * 60);

/// The election window unless configured otherwise (5 minutes).
pub const DEFAULT_ELECTION_WINDOW: Duration = Duration::from_secs(5 * 60);

/// A purpose the VTA knows, by its DTG registry IRI, with the description the
/// VTA shows in place of a request's (hcp.md §4.1, §11 decision 9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredPurpose {
    /// The IRI, e.g. `https://registry.trustoverip.org/dtg/purpose/task-execution/1`.
    pub code: String,
    /// The VTA's description.
    pub description: String,
}

/// The fewest live entries a provider may let one Context Client hold in one
/// context (one).
pub const MIN_MAX_ENTRIES_PER_CLIENT: u64 = 1;
/// The most live entries a provider may let one Context Client hold in one
/// context (one million).
pub const MAX_MAX_ENTRIES_PER_CLIENT: u64 = 1_000_000;
/// The live entries one Context Client may hold in one context unless
/// configured otherwise (10000).
pub const DEFAULT_MAX_ENTRIES_PER_CLIENT: u64 = 10_000;

/// The provider policy.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct HcpPolicy {
    /// A temporary grant's lifetime when the request names no `expiresIn`
    /// (4 hours; hcp.md §4.1). Capped at [`MAX_TEMPORARY_GRANT`].
    pub default_grant_lifetime: Duration,
    /// How long a hold waits on the person before it is denied (300 s;
    /// hcp.md §5.2).
    pub hold_lifetime: Duration,
    /// How long after the first response a resubmission on the thread gets a
    /// new token for the same grant (1 hour; the suite's question 39).
    pub resubmit_window: Duration,
    /// The `hint.retryAfter` a held request is answered with, in whole
    /// seconds, 1 to 3600 (the suite's `$defs.NextStepHint`).
    pub hold_retry_after_secs: u32,
    /// `maxEntries` when a query names none (5; hcp.md §6).
    pub default_max_entries: u64,
    /// The purposes the VTA has descriptions for.
    pub purposes: Vec<ConfiguredPurpose>,
    /// The Client Operator recorded at registration (hcp.md §5.2), from VTA
    /// configuration; `None` until configured.
    pub client_operator: Option<grants_request::Named>,
    /// The HCP Provider's identifier in audit participants (HCP 8.2): the
    /// VTA's DID, from configuration; `None` until configured.
    pub provider_id: Option<String>,
    /// For a request that asks for persistence, how long after the latest
    /// approval the person's election is still accepted: `electBy` is the
    /// hold's expiry plus this (5 minutes; the suite's `hcp/grants/elect`, "The
    /// election", rule 2). `vta-service` fills it from `[hcp]
    /// election_window_secs`, refusing to start outside
    /// [`MIN_ELECTION_WINDOW`]..=[`MAX_ELECTION_WINDOW`].
    pub election_window: Duration,
    /// How long after its last token a persistent grant can still be renewed
    /// (`hcp/grants/renew`): HCP 13.4's refresh-token lifetime, 30 days by
    /// default, never more than [`MAX_RENEWAL_HORIZON`]. `vta-service` fills it
    /// from `[hcp] renewal_horizon_days`, refusing to start outside
    /// [`MIN_RENEWAL_HORIZON`]..=[`MAX_RENEWAL_HORIZON`].
    pub renewal_horizon: Duration,
    /// How long a removal of another Management Client key, or a compromise
    /// mark on a former key, waits before it takes effect
    /// (`removalDelaySeconds`, trust-tasks-tf #1506): 24 hours by default,
    /// within [`MIN_REMOVAL_DELAY`]..=[`MAX_REMOVAL_DELAY`].
    pub removal_delay: Duration,
    /// The most a content credential's cached status may age before an
    /// entry resting on it is withheld from Context Clients
    /// (`credential_status_interval`, HCP 14.7, 19): one hour by default,
    /// within [`MIN_CREDENTIAL_STATUS_INTERVAL`]..=[`MAX_CREDENTIAL_STATUS_INTERVAL`]
    /// (HCP 14.7 caps it at 24 hours).
    pub credential_status_interval: Duration,
    /// The most live entries (neither withdrawn nor erased) one Context
    /// Client may have created in one context: a create under a grant past
    /// it is refused, `unavailable` with `retryAfter` (the create spec's
    /// "rate limited" row, HCP 5.5). The Management Client's creates and
    /// imports are not counted. 10000 by default, within
    /// [`MIN_MAX_ENTRIES_PER_CLIENT`]..=[`MAX_MAX_ENTRIES_PER_CLIENT`];
    /// `vta-service` fills it from `[hcp] max_entries_per_client`. Enforced by
    /// an [`EntryBackend`](crate::store::EntryBackend) that holds contexts
    /// (`vta-service`'s one store).
    pub max_entries_per_client: u64,
}

/// The shortest credential-status interval a provider may set (one minute).
pub const MIN_CREDENTIAL_STATUS_INTERVAL: Duration = Duration::from_secs(60);
/// The longest credential-status interval (24 hours, HCP 14.7).
pub const MAX_CREDENTIAL_STATUS_INTERVAL: Duration = Duration::from_secs(86_400);
/// The credential-status interval unless configured otherwise (one hour).
pub const DEFAULT_CREDENTIAL_STATUS_INTERVAL: Duration = Duration::from_secs(3_600);

/// The shortest removal delay a provider may set (one hour).
pub const MIN_REMOVAL_DELAY: Duration = Duration::from_secs(3600);
/// The longest removal delay a provider may set (seven days).
pub const MAX_REMOVAL_DELAY: Duration = Duration::from_secs(604_800);
/// The removal delay unless configured otherwise (24 hours).
pub const DEFAULT_REMOVAL_DELAY: Duration = Duration::from_secs(86_400);

impl HcpPolicy {
    /// The renewal horizon, capped at [`MAX_RENEWAL_HORIZON`].
    #[must_use]
    pub fn renewal_horizon(&self) -> Duration {
        self.renewal_horizon.min(MAX_RENEWAL_HORIZON)
    }

    /// The credential-status interval, held within its bounds.
    #[must_use]
    pub fn credential_status_interval(&self) -> Duration {
        self.credential_status_interval.clamp(
            MIN_CREDENTIAL_STATUS_INTERVAL,
            MAX_CREDENTIAL_STATUS_INTERVAL,
        )
    }

    /// The removal delay, held within its bounds.
    #[must_use]
    pub fn removal_delay(&self) -> Duration {
        self.removal_delay
            .clamp(MIN_REMOVAL_DELAY, MAX_REMOVAL_DELAY)
    }

    /// The per-client entry cap, held within its bounds.
    #[must_use]
    pub fn max_entries_per_client(&self) -> u64 {
        self.max_entries_per_client
            .clamp(MIN_MAX_ENTRIES_PER_CLIENT, MAX_MAX_ENTRIES_PER_CLIENT)
    }
}

impl Default for HcpPolicy {
    fn default() -> Self {
        Self {
            default_grant_lifetime: Duration::from_secs(4 * 60 * 60),
            hold_lifetime: Duration::from_secs(300),
            resubmit_window: Duration::from_secs(60 * 60),
            hold_retry_after_secs: 5,
            default_max_entries: 5,
            purposes: Vec::new(),
            client_operator: None,
            provider_id: None,
            election_window: DEFAULT_ELECTION_WINDOW,
            renewal_horizon: DEFAULT_RENEWAL_HORIZON,
            removal_delay: DEFAULT_REMOVAL_DELAY,
            credential_status_interval: DEFAULT_CREDENTIAL_STATUS_INTERVAL,
            max_entries_per_client: DEFAULT_MAX_ENTRIES_PER_CLIENT,
        }
    }
}
