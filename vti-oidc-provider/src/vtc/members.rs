//! [`VtcMembers`]: the [`Admission`] implementation over a VTC (note §4, §8).
//!
//! `decide` asks the VTC about the one DID, live, every time. `known` and
//! `standing` read the local snapshot. Only the VTC's declared `notFound` is
//! "not a member"; every other failure is [`Unavailable`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use super::cache::{Lookup, MemberCache, normalise};
use super::continuity::ContinuityStore;
use super::source::{Member, MemberSource, SourceError};
use crate::admission::{Admission, Decision, Standing, Unavailable};
use crate::config::{VtcConfig, is_role};

/// Consecutive failed `show` calls after which the provider reports not ready.
const NOT_READY_AFTER_FAILURES: u32 = 5;

/// What [`VtcMembers`] needs from `[vtc]`, validated.
#[derive(Debug, Clone)]
pub struct VtcSettings {
    /// How often the member list is read.
    pub refresh: Duration,
    /// How old the list may be before `known` is false for everyone.
    pub max_age: Duration,
    /// Bound on one `members/show`.
    pub request_timeout: Duration,
    /// Bound on one whole list walk.
    pub refresh_timeout: Duration,
    /// The roles admitted; `None`: every role but `application`.
    pub admit_roles: Option<BTreeSet<String>>,
    /// Role to group name; an empty name drops the role.
    pub group_map: BTreeMap<String, String>,
    /// A positive `decide` answer is reused this long (zero: never).
    pub decide_cache: Duration,
}

impl VtcSettings {
    /// The settings of a validated `[vtc]` table.
    pub fn from_config(vtc: &VtcConfig) -> Self {
        Self {
            refresh: Duration::from_secs(vtc.refresh_secs),
            max_age: Duration::from_secs(vtc.max_age_secs),
            request_timeout: Duration::from_secs(vtc.request_timeout_secs),
            refresh_timeout: Duration::from_secs(vtc.refresh_timeout_secs),
            admit_roles: vtc
                .admit_roles
                .as_ref()
                .map(|r| r.iter().cloned().collect()),
            group_map: vtc.group_map.clone(),
            decide_cache: Duration::from_secs(vtc.decide_cache_secs),
        }
    }

    fn admits(&self, role: &str) -> bool {
        if role == "application" || !is_role(role) {
            return false;
        }
        self.admit_roles.as_ref().is_none_or(|r| r.contains(role))
    }

    /// The `groups` claim for a role (note §4.1): the role, renamed or dropped
    /// by the map, one entry.
    fn groups(&self, role: &str) -> Vec<String> {
        match self.group_map.get(role) {
            Some(name) if name.is_empty() => Vec::new(),
            Some(name) => vec![name.clone()],
            None => vec![role.to_string()],
        }
    }
}

/// Admission from the members of one community.
pub struct VtcMembers {
    source: Box<dyn MemberSource>,
    settings: VtcSettings,
    cache: MemberCache,
    /// The continuity ledger: `subject_key` of a member (note §5).
    continuity: ContinuityStore,
    /// One refresh at a time.
    refreshing: tokio::sync::Mutex<()>,
    /// The provider's own entry was refused at the VTC at the last read.
    denied: AtomicBool,
    /// Consecutive `show` failures.
    failures: AtomicU32,
    /// Positive answers reused for `settings.decide_cache`.
    decided: Mutex<HashMap<String, (Instant, Decision)>>,
}

impl std::fmt::Debug for VtcMembers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VtcMembers")
            .field("cache", &self.cache)
            .field("denied", &self.denied.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl VtcMembers {
    /// Admission over `source`. Nothing is admitted from the list until the
    /// first [`Self::refresh`] succeeds; `decide` works at once.
    pub fn new(
        source: Box<dyn MemberSource>,
        settings: VtcSettings,
        continuity: ContinuityStore,
    ) -> Self {
        Self {
            cache: MemberCache::new(settings.max_age),
            continuity,
            source,
            settings,
            refreshing: tokio::sync::Mutex::new(()),
            denied: AtomicBool::new(false),
            failures: AtomicU32::new(0),
            decided: Mutex::new(HashMap::new()),
        }
    }

    /// The snapshot (for readiness and tests).
    pub fn cache(&self) -> &MemberCache {
        &self.cache
    }

    /// Read every member and, only if the whole walk succeeded, replace the
    /// snapshot. Single flight: a refresh already running makes this a no-op.
    /// Bounded by `refresh_timeout`. Returns whether the snapshot was replaced.
    pub async fn refresh(&self) -> bool {
        let Ok(_one) = self.refreshing.try_lock() else {
            return false;
        };
        let walk = tokio::time::timeout(self.settings.refresh_timeout, self.source.list()).await;
        match walk {
            Ok(Ok(members)) => {
                let (now, before) = self.cache.replace(&members, Instant::now());
                self.denied.store(false, Ordering::Relaxed);
                // The VTC answered. Without this, a provider taken out of
                // rotation gets no sign-in that could clear the count.
                self.failures.store(0, Ordering::Relaxed);
                // Counts only: never a DID or a roster field in a log (note §9).
                tracing::debug!(members = now, before, "member list refreshed");
                true
            }
            Ok(Err(e)) => {
                self.note_source_error(&e, "the member list was not refreshed");
                false
            }
            Err(_) => {
                tracing::warn!("the member list was not refreshed: the walk timed out");
                false
            }
        }
    }

    /// Refresh now and then every `settings.refresh`, until the task ends.
    pub async fn run_refresh_loop(self: std::sync::Arc<Self>) {
        loop {
            self.refresh().await;
            tokio::time::sleep(self.settings.refresh).await;
        }
    }

    fn note_source_error(&self, e: &SourceError, what: &str) {
        match e {
            SourceError::Denied(_) => {
                self.denied.store(true, Ordering::Relaxed);
                tracing::error!(
                    error = %e,
                    "{what}: the VTC refused the provider's own entry; check that its \
                     administrative entry and the `oidc-provider-read` role still exist"
                );
            }
            SourceError::Failed(_) => tracing::warn!(error = %e, "{what}"),
        }
    }

    /// Whether the provider can admit people now, and if not, why (for
    /// `/readyz`, plan task 4a).
    pub fn ready(&self) -> Result<(), String> {
        self.ready_at(Instant::now())
    }

    /// [`Self::ready`] as of `now`.
    pub fn ready_at(&self, now: Instant) -> Result<(), String> {
        if self.denied.load(Ordering::Relaxed) {
            return Err("the VTC refused the provider's own entry".to_string());
        }
        match self.cache.age_at(now) {
            None => return Err("the member list has not been read yet".to_string()),
            Some(age) if age > self.settings.max_age => {
                return Err(format!(
                    "the member list is {}s old (limit {}s)",
                    age.as_secs(),
                    self.settings.max_age.as_secs()
                ));
            }
            Some(_) => {}
        }
        if self.failures.load(Ordering::Relaxed) >= NOT_READY_AFTER_FAILURES {
            return Err("the VTC has not answered the last reads".to_string());
        }
        self.continuity.ready()
    }

    fn cached(&self, did: &str) -> Option<Decision> {
        if self.settings.decide_cache.is_zero() {
            return None;
        }
        // Never past a snapshot that no longer lists the DID.
        if !matches!(self.cache.lookup(did), Lookup::Listed(_)) {
            return None;
        }
        let map = self.decided.lock().unwrap_or_else(|p| p.into_inner());
        map.get(did)
            .filter(|(at, _)| at.elapsed() <= self.settings.decide_cache)
            .map(|(_, d)| d.clone())
    }
}

#[async_trait::async_trait]
impl Admission for VtcMembers {
    fn known(&self, did: &str) -> bool {
        matches!(self.cache.lookup(did), Lookup::Listed(role) if self.settings.admits(&role))
    }

    fn standing(&self, did: &str) -> Standing {
        match self.cache.lookup(did) {
            Lookup::Stale => Standing::Unknown,
            Lookup::Listed(role) if self.settings.admits(&role) => Standing::Admitted,
            // Absent, or listed with a role that is not admitted (note §8).
            Lookup::Listed(_) | Lookup::Absent => Standing::Withdrawn,
        }
    }

    async fn decide(&self, did: &str) -> Result<Decision, Unavailable> {
        let asked = normalise(did);
        if let Some(decision) = self.cached(&asked) {
            return Ok(decision);
        }
        let shown = tokio::time::timeout(self.settings.request_timeout, self.source.show(&asked))
            .await
            .unwrap_or_else(|_| Err(SourceError::Failed("the request timed out".into())));
        let member = match shown {
            Ok(Some(member)) => member,
            // The one definite "no" (note §8).
            Ok(None) => {
                self.failures.store(0, Ordering::Relaxed);
                self.forget(&asked);
                return Ok(Decision::Refuse);
            }
            Err(e) => {
                self.failures.fetch_add(1, Ordering::Relaxed);
                self.note_source_error(&e, "a sign-in could not be decided");
                return Err(Unavailable(match e {
                    SourceError::Denied(_) => "the VTC refused the provider's own entry".into(),
                    SourceError::Failed(why) => why,
                }));
            }
        };
        self.failures.store(0, Ordering::Relaxed);
        self.denied.store(false, Ordering::Relaxed);
        if normalise(&member.did) != asked {
            return Err(Unavailable(
                "the VTC answered about a different DID".to_string(),
            ));
        }
        if !is_role(&member.role) && member.role != "application" {
            return Err(Unavailable(
                "the VTC sent a role that is not a role".to_string(),
            ));
        }
        if !self.settings.admits(&member.role) {
            self.forget(&asked);
            return Ok(Decision::Refuse);
        }
        let decision = Decision::Admit {
            groups: self.settings.groups(&member.role),
            subject_key: self.subject_key(&asked, &member).await?,
        };
        if !self.settings.decide_cache.is_zero() {
            self.decided
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(asked, (Instant::now(), decision.clone()));
        }
        Ok(decision)
    }
}

impl VtcMembers {
    fn forget(&self, did: &str) {
        self.decided
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(did);
    }

    /// The DID the pairwise subject derives from, through the continuity
    /// ledger (note §5). A contradiction or a ledger failure is `Unavailable`.
    async fn subject_key(&self, asked: &str, member: &Member) -> Result<String, Unavailable> {
        self.continuity
            .resolve(asked, member.joined_at, member.status_list_index)
            .await
            .map_err(|e| {
                // Never the DID: the reason names the rule only.
                tracing::error!(error = %e, "a sign-in was refused: no subject could be derived");
                Unavailable(e.to_string())
            })
    }
}
