//! The person's Management Client: `hcp/management-client/{get,set}` (the
//! suite's questions 74 and 82; hcp.md §4.4).
//!
//! The Management Client is an **ordered list of the person's keys**, one per
//! device, at most [`MAX_KEYS`], with one **primary**: grant requests are put
//! to the primary, and the person's acts are accepted from any key on it.
//!
//! The spine owns who the candidates are (its ACL: the admins unrestricted in
//! scope, unexpired) and the configured `[hcp] management_client`; this module
//! owns the choice, the stored list and its key history.
//!
//! # Choosing ("Choosing the Management Client")
//!
//! 1. `config`: the configured DID, as a one-key list, whatever was set.
//! 2. `store`: the list set through `hcp/management-client/set`, less any key
//!    no longer a candidate, while one remains. Where the primary was
//!    dropped, the first remaining key is the primary.
//! 3. `soleAdmin`: otherwise the only candidate.
//! 4. `none`: no candidate, or several and none set. Never the oldest, the
//!    last seen or any other pick among several.
//!
//! A stored key that is no longer a candidate is not used. [`resolve`] names
//! such keys ([`Resolution::dropped`]) so a mutating caller drops them
//! ([`drop_stale`]), closing their key-history periods with no `removedBy`,
//! and so they cannot return if made admins again. A read
//! (`hcp/management-client/get`) leaves them in place.
//!
//! # Changing ("Changing the list")
//!
//! [`set`] checks in the specification's order: configured →
//! `fixedByProvider`; for `set` and `add`, not a candidate → `notEligible`;
//! then the action. Every change to a list in effect is the act of a key on
//! it; anyone else is `alreadySet`. With no list in effect from the store,
//! `remove`, `primary` and `cancelRemoval` come only from the `soleAdmin`
//! key (another admin is `alreadySet`); under `none` (several candidates,
//! none set) no key is on a list to act, so each is `notListed`. A change is
//! recorded by compare-and-set, after an audit row that must land
//! (VTI-AUD-003).
//!
//! # Removal delay (trust-tasks-tf #1506)
//!
//! A key removing itself leaves at once, and the removals it asked for
//! lapse. Removing **another** key, or marking a former key compromised, is
//! a pending removal ([`PendingRemovalRecord`]): it waits the policy's
//! removal delay, the target staying listed and acting fully for the person,
//! and any listed key may cancel it (`cancelRemoval`). [`apply_due`], run by
//! the spine's HCP sweep, applies each due one: it lapses where its requester
//! is no longer listed or applying it would empty the list; otherwise the key
//! leaves with `removedBy` the requester and any mark applies from
//! `compromisedSince`. A pending removal whose target leaves first ends,
//! unless it carries a mark, which then waits as a mark on the former key.
//!
//! While `[hcp] management_client` names the Management Client (`config`),
//! no pending removal takes effect: the sweep holds each
//! ([`PendingRemovalRecord::held_since`]) and applies none. `get` still
//! reports them, with `effectiveAt` as stored (a held one's may be past), and
//! `formerKeys`. Once the configuration no longer names one, the sweep's
//! first pass resets each held removal's `effectiveAt` to that time plus the
//! removal delay, so a listed key can still cancel it before it applies.
//!
//! # A listed key that rotates (VTI-CLT-025)
//!
//! A key's holder may move its ACL entry to a new key: a change of name, not
//! of authority. The list names keys by DID, so [`follow_rotation`], given a
//! rotation the spine read from its ACL's own record, puts the new DID in the
//! old one's place. It is no more than the old key could do itself at once
//! (`add` the new key, `remove` its own), and it carries what the old key was
//! under: a removal pending against it stays pending against the new one.
//! Under `config` nothing changes until the configuration is lifted.
//!
//! # Provenance ("Provenance")
//!
//! The key history decides whether a write is the person's, under `config`
//! as under any other source:
//! [`withheld_by_compromise`] holds back from Context Clients a person's
//! write made by a key marked compromised from before it, until the person
//! confirms it from a key that is not.

use serde_json::{Value, json};
use std::time::SystemTime;

use crate::ctx::{HcpCtx, Vid};
use crate::error::HcpError;
use crate::model::{
    Disposition, EntryAuthorRecord, EntryRecord, KeyPeriod, ManagementClientKeyRecord,
    ManagementClientRecord, PendingRemovalRecord, RemovalNoticeState,
};
use crate::store::{HcpStores, Read};

/// The audit action of every change to the list. Not an `hcp.*` action:
/// HCP 8.1 defines no such event, and the HCP read index projects only those.
pub const SET_ACTION: &str = "management_client.set";

/// The audit action of each removal notice the provider queued, or could not
/// (`hcp/management-client/removal-notice`): one row per recipient of an
/// event, outcome `queued` or `notQueued`. Not an `hcp.*` action.
pub const NOTICE_ACTION: &str = "management_client.notice";

/// The most keys the provider accepts on the list (`maxKeys`, at most 8).
pub const MAX_KEYS: usize = 8;

/// The most removals held pending at once (`maxPendingRemovals`, at most 8).
pub const MAX_PENDING_REMOVALS: usize = 8;

/// The most closed key-history records `get` reports (`formerKeys`).
pub const FORMER_KEYS_SHOWN: usize = 64;

/// How many times a compare-and-set is retried against a concurrent change.
const CAS_ATTEMPTS: usize = 8;

/// Serialises this process's writers of the Management Client record
/// ([`set`], [`apply_due`], [`drop_stale`], [`follow_rotation`]). The compare-and-set stays the
/// guard against any other writer; the lock keeps two of this process's
/// writers from both auditing a change only one of them records, so a due
/// removal's `removalApplied` / `removalLapsed` row is written once.
static LIST_WRITE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Where the Management Client in effect comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Source {
    /// `[hcp] management_client`.
    Config,
    /// Set through `hcp/management-client/set`.
    Store,
    /// None set, and the only candidate.
    SoleAdmin,
    /// There is none.
    None,
}

impl Source {
    /// The wire value (`source`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Store => "store",
            Self::SoleAdmin => "soleAdmin",
            Self::None => "none",
        }
    }
}

/// Why there is no Management Client in effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unresolved {
    /// No administrator unrestricted in scope.
    NoCandidate,
    /// Several, and none set.
    Ambiguous,
}

impl Unresolved {
    /// The refusal a grant request gets for it
    /// (`managementClientNotConfigured`, `details.reason`).
    #[must_use]
    pub fn refusal(self) -> HcpError {
        HcpError::ManagementClientNotConfigured {
            ambiguous: self == Self::Ambiguous,
        }
    }
}

/// One key in effect.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResolvedKey {
    /// Its DID.
    pub did: Vid,
    /// When it joined the list; `None` from config or as the sole admin.
    pub added_at: Option<SystemTime>,
    /// Who put it there; `None` where `added_at` is.
    pub added_by: Option<Vid>,
}

/// The Management Client list in effect, as an authorization check needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Enrolled {
    /// Every key on the list; any of them acts for the person.
    pub listed: Vec<Vid>,
    /// The primary, to which the provider puts things.
    pub primary: Vid,
    /// The DID the person's own `subject.id` is derived from.
    pub person: Vid,
}

impl Enrolled {
    /// A one-key list: `did`, its own primary and person.
    #[must_use]
    pub fn single(did: Vid) -> Self {
        Self {
            listed: vec![did.clone()],
            primary: did.clone(),
            person: did,
        }
    }
}

/// The Management Client in effect.
#[derive(Debug)]
#[non_exhaustive]
pub struct Resolution {
    /// The keys in effect, in order; empty for [`Source::None`].
    pub keys: Vec<ResolvedKey>,
    /// The primary; `None` for [`Source::None`].
    pub primary: Option<Vid>,
    /// The person's anchor ([`ManagementClientRecord::person`]); `None` for
    /// [`Source::None`].
    pub person: Option<Vid>,
    /// Where it comes from.
    pub source: Source,
    /// Why there is none, for [`Source::None`].
    pub unresolved: Option<Unresolved>,
    /// The stored list's closed key-history periods, most recent `until`
    /// first.
    pub former: Vec<KeyPeriod>,
    /// Stored keys no longer candidates, which [`drop_stale`] drops.
    pub dropped: Vec<Vid>,
    /// The stored record as read, while it lists a key in `dropped`.
    pub stale: Option<Read<ManagementClientRecord>>,
    /// The stored removals pending, soonest first.
    pub pending: Vec<PendingRemovalRecord>,
}

impl Resolution {
    /// The primary, or the refusal a grant request gets without one.
    pub fn require(&self) -> Result<&Vid, HcpError> {
        match (&self.primary, self.unresolved) {
            (Some(did), _) => Ok(did),
            (None, Some(why)) => Err(why.refusal()),
            (None, None) => Err(Unresolved::NoCandidate.refusal()),
        }
    }

    /// The list in effect, or the refusal a grant request gets without one.
    pub fn enrolled(&self) -> Result<Enrolled, HcpError> {
        let primary = self.require()?.clone();
        Ok(Enrolled {
            listed: self.keys.iter().map(|k| k.did.clone()).collect(),
            person: self.person.clone().unwrap_or_else(|| primary.clone()),
            primary,
        })
    }

    /// Whether `did` is a key in effect.
    #[must_use]
    pub fn lists(&self, did: &Vid) -> bool {
        self.keys.iter().any(|k| &k.did == did)
    }
}

/// Choose the Management Client in effect from `configured` (`[hcp]
/// management_client`), the stored list and `candidates` (the admins
/// unrestricted in scope, unexpired).
pub async fn resolve(
    stores: &HcpStores,
    configured: Option<&str>,
    candidates: &[Vid],
) -> Result<Resolution, HcpError> {
    let stored = stores.management_client_for_update().await?;
    let former = stored
        .as_ref()
        .map(|r| former_keys(&r.record))
        .unwrap_or_default();
    let mut pending = stored
        .as_ref()
        .map(|r| r.record.pending.clone())
        .unwrap_or_default();
    pending.sort_by_key(|p| p.effective_at);
    if let Some(did) = configured {
        let did = Vid::new(did);
        return Ok(Resolution {
            keys: vec![unlisted(&did)],
            primary: Some(did.clone()),
            person: Some(did),
            source: Source::Config,
            unresolved: None,
            former,
            dropped: Vec::new(),
            stale: None,
            pending,
        });
    }
    let mut person = None;
    let mut dropped = Vec::new();
    let mut stale = None;
    if let Some(read) = stored {
        let record = &read.record;
        person = Some(record.person.clone());
        let kept: Vec<&ManagementClientKeyRecord> = record
            .keys
            .iter()
            .filter(|k| candidates.contains(&k.did))
            .collect();
        dropped = record
            .keys
            .iter()
            .filter(|k| !candidates.contains(&k.did))
            .map(|k| k.did.clone())
            .collect();
        if !kept.is_empty() {
            let primary = record
                .primary
                .clone()
                .filter(|p| kept.iter().any(|k| &k.did == p))
                .unwrap_or_else(|| kept[0].did.clone());
            let keys = kept
                .into_iter()
                .map(|k| ResolvedKey {
                    did: k.did.clone(),
                    added_at: Some(k.added_at),
                    added_by: Some(k.added_by.clone()),
                })
                .collect();
            let person = Some(record.person.clone());
            return Ok(Resolution {
                keys,
                primary: Some(primary),
                person,
                source: Source::Store,
                unresolved: None,
                former,
                stale: (!dropped.is_empty()).then_some(read),
                dropped,
                pending,
            });
        }
        if !dropped.is_empty() {
            stale = Some(read);
        }
    }
    Ok(match candidates {
        [only] => Resolution {
            keys: vec![unlisted(only)],
            primary: Some(only.clone()),
            person: Some(person.unwrap_or_else(|| only.clone())),
            source: Source::SoleAdmin,
            unresolved: None,
            former,
            dropped,
            stale,
            pending,
        },
        _ => Resolution {
            keys: Vec::new(),
            primary: None,
            person: None,
            source: Source::None,
            unresolved: Some(if candidates.is_empty() {
                Unresolved::NoCandidate
            } else {
                Unresolved::Ambiguous
            }),
            former,
            dropped,
            stale,
            pending,
        },
    })
}

fn unlisted(did: &Vid) -> ResolvedKey {
    ResolvedKey {
        did: did.clone(),
        added_at: None,
        added_by: None,
    }
}

/// The record's closed periods, most recent `until` first.
fn former_keys(record: &ManagementClientRecord) -> Vec<KeyPeriod> {
    let mut former: Vec<KeyPeriod> = record
        .history
        .iter()
        .filter(|p| p.until.is_some())
        .cloned()
        .collect();
    former.sort_by_key(|p| std::cmp::Reverse(p.until));
    former
}

/// Drop the stored keys that are no longer candidates, if the record is
/// still as read: each leaves the list with its period closed and no
/// `removedBy`, and the first remaining key becomes primary where the
/// primary left. Best effort: a failure leaves them ignored, as before.
///
/// Returns the pending removals it ended ([`RemovalEvent`], `lapsed` with
/// `targetLeft`): those whose target was dropped and that carry no compromise
/// mark, each to be told to the person's keys and its target
/// (`hcp/management-client/removal-notice`).
#[must_use = "each event is to be told to the person's keys"]
pub async fn drop_stale(stores: &HcpStores, resolution: &Resolution) -> Vec<RemovalEvent> {
    let Some(read) = &resolution.stale else {
        return Vec::new();
    };
    let _write = LIST_WRITE.lock().await;
    let mut next = read.record.clone();
    let now = crate::clock::now();
    for did in &resolution.dropped {
        close(&mut next, did, now, None);
    }
    settle_departed(&mut next);
    match stores.set_management_client(Some(read), &next).await {
        Ok(true) => {
            tracing::info!(
                dropped = resolution.dropped.len(),
                "stored HCP Management Client keys that are no longer unrestricted admins were dropped"
            );
            let in_effect: Vec<Vid> = resolution.keys.iter().map(|k| k.did.clone()).collect();
            read.record
                .pending
                .iter()
                .filter(|p| !next.pending.iter().any(|q| same_removal(p, q)))
                .map(|p| RemovalEvent {
                    kind: RemovalEventKind::Lapsed,
                    removal: p.clone(),
                    occurred_at: now,
                    cancelled_by: None,
                    lapse_reason: Some(LapseReason::TargetLeft),
                    recipients: dedup(in_effect.iter().chain(std::iter::once(&p.did)).cloned()),
                })
                .collect()
        }
        Ok(false) => Vec::new(),
        Err(e) => {
            tracing::warn!(error = %e, "stale HCP Management Client keys were not dropped");
            Vec::new()
        }
    }
}

/// Take `did` off `record`'s list, closing its open period at `at`, removed
/// by `by`; the first remaining key becomes primary where `did` was.
fn close(record: &mut ManagementClientRecord, did: &Vid, at: SystemTime, by: Option<&Vid>) {
    record.keys.retain(|k| &k.did != did);
    for period in record
        .history
        .iter_mut()
        .filter(|p| &p.did == did && p.until.is_none())
    {
        period.until = Some(at);
        period.removed_by = by.cloned();
    }
    if record.primary.as_ref() == Some(did) || record.keys.is_empty() {
        record.primary = record.keys.first().map(|k| k.did.clone());
    }
}

/// End the pending removals whose target is no longer listed, unless they
/// carry a compromise mark, which then waits as a mark on the former key (a
/// key cannot escape a mark by leaving).
fn settle_departed(record: &mut ManagementClientRecord) {
    let keys: Vec<Vid> = record.keys.iter().map(|k| k.did.clone()).collect();
    record
        .pending
        .retain(|p| p.compromised || keys.contains(&p.did));
}

/// Put `did` at the end of `record`'s list, opening its period.
fn append(record: &mut ManagementClientRecord, did: &Vid, at: SystemTime, by: &Vid) {
    record.keys.push(ManagementClientKeyRecord {
        did: did.clone(),
        added_at: at,
        added_by: by.clone(),
    });
    record
        .history
        .push(KeyPeriod::open(did.clone(), at, by.clone()));
    if record.primary.is_none() {
        record.primary = Some(did.clone());
    }
}

/// Put `to` in the place of the listed key `from`, whose holder moved its ACL
/// entry to `to` (VTI-CLT-025). The caller has established the rotation;
/// `candidates` was read after it.
///
/// `to` takes `from`'s position, and is the primary where `from` was. `from`'s
/// period closes, removed by itself, and `to`'s opens, added by `from`; the
/// person's anchor and every other period stay (VTI-HCP-024). A removal
/// pending against `from` is pending against `to`, with its times; one that
/// marks `from` compromised stays for that mark too. The removals `from` asked
/// for are `to`'s.
///
/// Returns `None`, with nothing changed, where the list does not follow:
/// `configured` names the Management Client (VTI-HCP-023), `from` is not
/// listed, `to` is not a candidate, `to` has been marked compromised or has a
/// removal pending, or a mark cannot be carried within
/// [`MAX_PENDING_REMOVALS`]. `from` is then a key that is no longer a
/// candidate, like any other.
///
/// Otherwise returns the removals now pending against `to`, each a
/// `requested` event. The change is audited first ([`SET_ACTION`], `rotated`;
/// VTI-HCP-026, VTI-AUD-003), and not made where that fails.
pub async fn follow_rotation(
    stores: &HcpStores,
    audit: &vta_audit::SharedAuditSink,
    configured: Option<&str>,
    candidates: &[Vid],
    from: &Vid,
    to: &Vid,
    now: SystemTime,
) -> Result<Option<Vec<RemovalEvent>>, HcpError> {
    if configured.is_some() || !candidates.contains(to) || from == to {
        return Ok(None);
    }
    let _write = LIST_WRITE.lock().await;
    let mut audited = false;
    for _ in 0..CAS_ATTEMPTS {
        let Some(read) = stores.management_client_for_update().await? else {
            return Ok(None);
        };
        let mut next = read.record.clone();
        if !rename(&mut next, from, to, now) {
            return Ok(None);
        }
        next.changed_by = from.clone();
        next.changed_at = now;
        if !audited {
            let detail = json!({
                "did": to.as_str(),
                "previous": from.as_str(),
                "primary": next.primary.as_ref().map(Vid::as_str),
                "keys": next.keys.iter().map(|k| k.did.as_str()).collect::<Vec<_>>(),
            })
            .to_string();
            vta_audit::record_with_detail(
                audit,
                SET_ACTION,
                from.as_str(),
                Some(to.as_str()),
                "rotated",
                None,
                None,
                Some(&detail),
            )
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "management-client rotation audit row not written; not following");
                HcpError::AuditUnavailable
            })?;
            audited = true;
        }
        if stores.set_management_client(Some(&read), &next).await? {
            tracing::info!(
                from = %from.as_str(),
                to = %to.as_str(),
                "the HCP Management Client list follows a key's rotation"
            );
            return Ok(Some(
                next.pending_for(to)
                    .map(|p| RemovalEvent {
                        kind: RemovalEventKind::Requested,
                        removal: p.clone(),
                        occurred_at: now,
                        cancelled_by: None,
                        lapse_reason: None,
                        recipients: recipients(&next, None, candidates, to),
                    })
                    .into_iter()
                    .collect(),
            ));
        }
    }
    Err(HcpError::Internal(
        "the HCP Management Client list kept changing under a rotation".into(),
    ))
}

/// [`follow_rotation`]'s change to `record`; `false` where it does not follow,
/// and `record` is then not to be used.
fn rename(record: &mut ManagementClientRecord, from: &Vid, to: &Vid, now: SystemTime) -> bool {
    let marked = |p: &KeyPeriod| &p.did == to && p.compromised_since.is_some();
    if !record.lists(from) || record.history.iter().any(marked) || record.pending_for(to).is_some()
    {
        return false;
    }
    let was_primary = record.primary.as_ref() == Some(from);
    let position = record.keys.iter().position(|k| &k.did == from);
    close(record, from, now, Some(from));
    if !record.lists(to) {
        append(record, to, now, from);
        if let (Some(position), Some(key)) = (position, record.keys.pop()) {
            record.keys.insert(position, key);
        }
    }
    if was_primary {
        record.primary = Some(to.clone());
    }
    for p in record
        .pending
        .iter_mut()
        .filter(|p| &p.requested_by == from)
    {
        p.requested_by = to.clone();
    }
    if let Some(i) = record.pending.iter().position(|p| &p.did == from) {
        if !record.pending[i].compromised {
            record.pending[i].did = to.clone();
        } else if record.pending.len() < MAX_PENDING_REMOVALS {
            let mut carried = record.pending[i].clone();
            carried.did = to.clone();
            record.pending.push(carried);
        } else {
            return false;
        }
    }
    true
}

/// What `hcp/management-client/set` is asked to do (`action`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Action {
    /// Make `did` the whole list and its primary.
    Set,
    /// Append `did`.
    Add,
    /// Take `did` off.
    Remove,
    /// Make `did`, already listed, the primary.
    Primary,
    /// Cancel the pending removal of `did`.
    CancelRemoval,
}

impl Action {
    /// The wire value, absent read as [`Action::Set`].
    #[must_use]
    pub fn parse(action: Option<&str>) -> Option<Self> {
        match action {
            None | Some("set") => Some(Self::Set),
            Some("add") => Some(Self::Add),
            Some("remove") => Some(Self::Remove),
            Some("primary") => Some(Self::Primary),
            Some("cancelRemoval") => Some(Self::CancelRemoval),
            _ => None,
        }
    }
}

/// One `hcp/management-client/set` request, as the spine read it. `replace`
/// and `compromised` are `None` where the request omits them, so a member
/// given with the wrong action is told apart from one left out.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SetRequest {
    /// The action.
    pub action: Action,
    /// The key it is about.
    pub did: Vid,
    /// `replace`, as given.
    pub replace: Option<bool>,
    /// `compromised`, as given.
    pub compromised: Option<bool>,
    /// `compromisedSince`, as given.
    pub compromised_since: Option<SystemTime>,
    /// The request's `issuedAt`, which `compromisedSince` may not follow.
    pub issued_at: Option<SystemTime>,
}

impl SetRequest {
    /// A request for `action` on `did` with no optional members.
    #[must_use]
    pub fn new(action: Action, did: Vid) -> Self {
        Self {
            action,
            did,
            replace: None,
            compromised: None,
            compromised_since: None,
            issued_at: None,
        }
    }

    /// With `replace`.
    #[must_use]
    pub fn replacing(mut self, replace: bool) -> Self {
        self.replace = Some(replace);
        self
    }

    /// With `compromised: true` from `since`.
    #[must_use]
    pub fn compromised(mut self, since: Option<SystemTime>) -> Self {
        self.compromised = Some(true);
        self.compromised_since = since;
        self
    }

    /// With the request's `issuedAt`.
    #[must_use]
    pub fn issued_at(mut self, at: Option<SystemTime>) -> Self {
        self.issued_at = at;
        self
    }

    /// The members given with an action they do not belong to
    /// (`malformedRequest`).
    fn check(&self, now: SystemTime) -> Result<(), HcpError> {
        if self.replace.is_some() && self.action != Action::Set {
            return Err(HcpError::Malformed("replace is given only with set"));
        }
        if self.compromised.is_some() && self.action != Action::Remove {
            return Err(HcpError::Malformed("compromised is given only with remove"));
        }
        if let Some(since) = self.compromised_since {
            if self.compromised != Some(true) {
                return Err(HcpError::Malformed(
                    "compromisedSince is given only with compromised: true",
                ));
            }
            if since > self.issued_at.unwrap_or(now) {
                return Err(HcpError::Malformed(
                    "compromisedSince is never later than issuedAt",
                ));
            }
        }
        Ok(())
    }

    fn marks_compromised(&self) -> bool {
        self.compromised == Some(true)
    }
}

/// What a successful `hcp/management-client/set` did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SetOutcome {
    /// The primary after the request.
    pub primary: Vid,
    /// The list after the request.
    pub keys: Vec<ManagementClientKeyRecord>,
    /// Whether anything was recorded.
    pub changed: bool,
    /// The primary a `set` replaced.
    pub previous: Option<Vid>,
    /// The keys that left the list.
    pub removed: Vec<Vid>,
    /// The removals pending after the request, soonest first.
    pub pending: Vec<PendingRemovalRecord>,
    /// What the request did to pending removals, each to be told to the
    /// person's keys and its target (`hcp/management-client/removal-notice`):
    /// a removal requested, cancelled (by `cancelRemoval` or a replacement),
    /// or lapsed (its requester removed itself, or its target left). Empty
    /// where nothing was recorded.
    pub events: Vec<RemovalEvent>,
}

impl SetOutcome {
    /// The `hcp/management-client/set/0.3` response (0.1's and 0.2's, as JSON).
    pub fn into_response(self) -> Result<crate::wire::management_client_set::Response, HcpError> {
        // With no stored key the sole administrator is the list in effect, of
        // one key, shown as `get` shows it: `keys` is never empty.
        let keys = if self.keys.is_empty() {
            vec![json!({ "did": self.primary.as_str(), "addedAt": null, "addedBy": null })]
        } else {
            self.keys.iter().map(key_json).collect::<Vec<_>>()
        };
        let mut response = json!({
            "managementClient": self.primary.as_str(),
            "keys": keys,
            "source": "store",
            "changed": self.changed,
        });
        if let Some(previous) = &self.previous {
            response["previous"] = json!(previous.as_str());
        }
        if !self.removed.is_empty() {
            response["removed"] = json!(self.removed.iter().map(Vid::as_str).collect::<Vec<_>>());
        }
        if !self.pending.is_empty() {
            response["pendingRemovals"] = pending_json(&self.pending);
        }
        serde_json::from_value(response)
            .map_err(|e| HcpError::Internal(format!("management-client set response: {e}")))
    }
}

fn at(t: SystemTime) -> String {
    crate::clock::secs(t)
}

fn key_json(k: &ManagementClientKeyRecord) -> Value {
    json!({ "did": k.did.as_str(), "addedAt": at(k.added_at), "addedBy": k.added_by.as_str() })
}

/// `keys` as `hcp/management-client/get` reports them.
#[must_use]
pub fn keys_json(keys: &[ResolvedKey]) -> Value {
    Value::Array(
        keys.iter()
            .map(|k| {
                json!({
                    "did": k.did.as_str(),
                    "addedAt": k.added_at.map(at),
                    "addedBy": k.added_by.as_ref().map(Vid::as_str),
                })
            })
            .collect(),
    )
}

/// `pendingRemovals` as `hcp/management-client/{get,set}` report them,
/// soonest first.
#[must_use]
pub fn pending_json(pending: &[PendingRemovalRecord]) -> Value {
    let mut sorted: Vec<&PendingRemovalRecord> = pending.iter().collect();
    sorted.sort_by_key(|p| p.effective_at);
    Value::Array(
        sorted
            .into_iter()
            .map(|p| {
                let mut v = json!({
                    "did": p.did.as_str(),
                    "requestedBy": p.requested_by.as_str(),
                    "requestedAt": at(p.requested_at),
                    "effectiveAt": at(p.effective_at),
                    "compromised": p.compromised,
                });
                if let Some(since) = p.compromised_since {
                    v["compromisedSince"] = json!(at(since));
                }
                v
            })
            .collect(),
    )
}

/// `formerKeys` as `hcp/management-client/get` reports them: at most
/// [`FORMER_KEYS_SHOWN`], most recent first.
#[must_use]
pub fn former_keys_json(former: &[KeyPeriod]) -> Value {
    Value::Array(
        former
            .iter()
            .take(FORMER_KEYS_SHOWN)
            .map(|p| {
                let mut v = json!({
                    "did": p.did.as_str(),
                    "from": at(p.from),
                    "until": p.until.map(at),
                    "removedBy": p.removed_by.as_ref().map(Vid::as_str),
                    "compromised": p.compromised_since.is_some(),
                });
                if let Some(since) = p.compromised_since {
                    v["compromisedSince"] = json!(at(since));
                }
                v
            })
            .collect(),
    )
}

/// The change one action makes to the record as read, before it is written.
struct Change {
    record: ManagementClientRecord,
    changed: bool,
    previous: Option<Vid>,
    removed: Vec<Vid>,
    /// The audit row's outcome.
    outcome: &'static str,
}

/// `hcp/management-client/set`: apply `req` for the issuer the spine
/// authenticated as an admin unrestricted in scope
/// (`ctx.origin().proven_issuer()`), with `candidates` and `configured` as
/// [`resolve`] takes them. `request` is the signed document, kept with the
/// list.
pub async fn set(
    ctx: &HcpCtx<'_>,
    configured: Option<&str>,
    candidates: &[Vid],
    req: &SetRequest,
    request: &Value,
) -> Result<SetOutcome, HcpError> {
    let now = ctx.now();
    let delay = ctx.policy().removal_delay();
    req.check(now)?;
    // Rule 1: the configuration wins, and nothing is recorded.
    if let Some(current) = configured {
        return Err(HcpError::ManagementClientFixed {
            current: Vid::new(current),
        });
    }
    // Rule 2.
    if matches!(req.action, Action::Set | Action::Add) && !candidates.contains(&req.did) {
        return Err(HcpError::ManagementClientNotEligible);
    }
    let issuer = ctx
        .origin()
        .proven_issuer()
        .ok_or(HcpError::ProofRequired)?
        .clone();
    let stores = ctx.stores();
    let _write = LIST_WRITE.lock().await;
    for _ in 0..CAS_ATTEMPTS {
        let read = stores.management_client_for_update().await?;
        let change = plan(read.as_ref(), candidates, req, &issuer, now, delay, request)?;
        let outcome = |c: &Change| SetOutcome {
            primary: c
                .record
                .primary
                .clone()
                .or_else(|| candidates.first().cloned())
                .unwrap_or_else(|| req.did.clone()),
            keys: c.record.keys.clone(),
            changed: c.changed,
            previous: c.previous.clone(),
            removed: c.removed.clone(),
            pending: c.record.pending.clone(),
            events: Vec::new(),
        };
        if !change.changed {
            return Ok(outcome(&change));
        }
        audit(ctx, &issuer, req, &change).await?;
        if stores
            .set_management_client(read.as_ref(), &change.record)
            .await?
        {
            let before = read
                .as_ref()
                .map(|r| r.record.pending.as_slice())
                .unwrap_or_default();
            let mut done = outcome(&change);
            done.events = set_events(before, &change.record, req, &issuer, now, candidates);
            return Ok(done);
        }
    }
    Err(HcpError::Internal(
        "the HCP Management Client list kept changing under a set".into(),
    ))
}

/// Rule 3, the action, against the record as read with its stale keys
/// dropped.
#[allow(clippy::too_many_arguments)]
fn plan(
    read: Option<&Read<ManagementClientRecord>>,
    candidates: &[Vid],
    req: &SetRequest,
    issuer: &Vid,
    now: SystemTime,
    delay: std::time::Duration,
    request: &Value,
) -> Result<Change, HcpError> {
    let mut record = read.map(|r| r.record.clone());
    let mut dropped = false;
    if let Some(r) = record.as_mut() {
        let stale: Vec<Vid> = r
            .keys
            .iter()
            .filter(|k| !candidates.contains(&k.did))
            .map(|k| k.did.clone())
            .collect();
        for did in &stale {
            close(r, did, now, None);
        }
        dropped = !stale.is_empty();
    }
    let listed = record.as_ref().is_some_and(|r| !r.keys.is_empty());
    let unchanged = |record: ManagementClientRecord| Change {
        record,
        changed: false,
        previous: None,
        removed: Vec::new(),
        outcome: "unchanged",
    };
    let stamp = |mut r: ManagementClientRecord, outcome, previous, removed| {
        settle_departed(&mut r);
        r.changed_by = issuer.clone();
        r.changed_at = now;
        r.request = request.clone();
        Change {
            record: r,
            changed: true,
            previous,
            removed,
            outcome,
        }
    };
    // No list in effect from the store: `set` and `add` are a first set.
    if !listed && matches!(req.action, Action::Set | Action::Add) {
        let record = match record {
            Some(mut r) => {
                append(&mut r, &req.did, now, issuer);
                r.primary = Some(req.did.clone());
                r
            }
            None => {
                ManagementClientRecord::first(req.did.clone(), issuer.clone(), now, Value::Null)
            }
        };
        return Ok(stamp(record, "set", None, Vec::new()));
    }
    // A remove, primary or cancelRemoval with no list in effect from the
    // store: only the key in effect as `soleAdmin` acts. It can mark a key in
    // the history compromised (a pending removal like any other) or cancel
    // one; it is never removed itself (lastKey). With no key in effect at
    // all (`none`: several candidates, none set), no key is on a list to
    // act, so each is `notListed`, never `alreadySet` naming the issuer.
    if !listed {
        let sole = match candidates {
            [only] => Some(only),
            _ => None,
        };
        let Some(only) = sole else {
            return Err(HcpError::ManagementClientNotListed);
        };
        if only != issuer {
            return Err(HcpError::ManagementClientAlreadySet {
                current: only.clone(),
            });
        }
        return match (req.action, record) {
            (Action::Remove, Some(mut r))
                if req.marks_compromised() && r.history.iter().any(|p| p.did == req.did) =>
            {
                request_removal(&mut r, req, issuer, now, delay)?;
                Ok(stamp(r, "removalRequested", None, Vec::new()))
            }
            (Action::Remove, _) if sole == Some(&req.did) => Err(HcpError::ManagementClientLastKey),
            (Action::CancelRemoval, Some(mut r)) => {
                cancel_removal(&mut r, &req.did)?;
                Ok(stamp(r, "removalCancelled", None, Vec::new()))
            }
            (Action::CancelRemoval, None) => Err(HcpError::ManagementClientNoPendingRemoval),
            _ => Err(HcpError::ManagementClientNotListed),
        };
    }
    let Some(mut record) = record else {
        return Err(HcpError::Internal(
            "a listed Management Client has a record".into(),
        ));
    };
    let primary = record.primary.clone().unwrap_or_else(|| req.did.clone());
    let in_list = record.lists(issuer);
    if req.action != Action::Set && !in_list {
        return Err(HcpError::ManagementClientAlreadySet { current: primary });
    }
    match req.action {
        Action::Set => {
            if record.keys.len() == 1 && record.lists(&req.did) {
                return Ok(if dropped {
                    stamp(record, "unchanged", None, Vec::new())
                } else {
                    unchanged(record)
                });
            }
            if req.replace != Some(true) || !in_list {
                return Err(HcpError::ManagementClientAlreadySet { current: primary });
            }
            // A replacement may not take other keys off past the delay.
            if record.keys.iter().any(|k| &k.did != issuer) {
                return Err(HcpError::ManagementClientOtherKeysListed);
            }
            record.pending.clear();
            let removed: Vec<Vid> = record
                .keys
                .iter()
                .map(|k| k.did.clone())
                .filter(|d| d != &req.did)
                .collect();
            for did in &removed {
                close(&mut record, did, now, None);
            }
            if !record.lists(&req.did) {
                append(&mut record, &req.did, now, issuer);
            }
            record.primary = Some(req.did.clone());
            Ok(stamp(record, "replaced", Some(primary), removed))
        }
        Action::Add => {
            if record.lists(&req.did) {
                return Ok(unchanged(record));
            }
            if record.keys.len() >= MAX_KEYS {
                return Err(HcpError::ManagementClientTooManyKeys { max_keys: MAX_KEYS });
            }
            append(&mut record, &req.did, now, issuer);
            Ok(stamp(record, "added", None, Vec::new()))
        }
        Action::Remove => Ok(match remove_key(&mut record, req, issuer, now, delay)? {
            Removal::Immediate => stamp(record, "removed", None, vec![req.did.clone()]),
            Removal::Pending => stamp(record, "removalRequested", None, Vec::new()),
        }),
        Action::Primary => {
            if !record.lists(&req.did) {
                return Err(HcpError::ManagementClientNotListed);
            }
            if primary == req.did {
                return Ok(unchanged(record));
            }
            record.primary = Some(req.did.clone());
            Ok(stamp(record, "primary", None, Vec::new()))
        }
        Action::CancelRemoval => {
            cancel_removal(&mut record, &req.did)?;
            Ok(stamp(record, "removalCancelled", None, Vec::new()))
        }
    }
}

/// What a `remove` did.
enum Removal {
    /// The key removed itself and has left.
    Immediate,
    /// A removal of another key, or a mark on a former key, is pending.
    Pending,
}

/// `remove` of `req.did` from a list `issuer` is on (trust-tasks-tf #1506),
/// in the specification's order: not listed → `notListed` (unless it marks a
/// key in the history compromised, a pending removal); the list would be
/// empty once this and every pending removal took effect → `lastKey`; one
/// already pending → `removalPending`; too many pending →
/// `tooManyPendingRemovals`. A key removing itself leaves at once, marked
/// where asked, and the removals it requested lapse; another key's removal
/// waits the delay.
fn remove_key(
    record: &mut ManagementClientRecord,
    req: &SetRequest,
    issuer: &Vid,
    now: SystemTime,
    delay: std::time::Duration,
) -> Result<Removal, HcpError> {
    if !record.lists(&req.did) {
        if req.marks_compromised() && record.history.iter().any(|p| p.did == req.did) {
            request_removal(record, req, issuer, now, delay)?;
            return Ok(Removal::Pending);
        }
        return Err(HcpError::ManagementClientNotListed);
    }
    let leaving = |did: &Vid| &req.did == did || record.pending.iter().any(|p| &p.did == did);
    if record.keys.iter().all(|k| leaving(&k.did)) {
        return Err(HcpError::ManagementClientLastKey);
    }
    if let Some(p) = record.pending_for(&req.did) {
        return Err(HcpError::ManagementClientRemovalPending {
            effective_at: p.effective_at,
        });
    }
    if &req.did == issuer {
        close(record, &req.did, now, Some(issuer));
        if req.marks_compromised() {
            mark(record, &req.did, req.compromised_since);
        }
        record.pending.retain(|p| &p.requested_by != issuer);
        return Ok(Removal::Immediate);
    }
    request_removal(record, req, issuer, now, delay)?;
    Ok(Removal::Pending)
}

/// Record a pending removal of `req.did`, effective after `delay`.
fn request_removal(
    record: &mut ManagementClientRecord,
    req: &SetRequest,
    issuer: &Vid,
    now: SystemTime,
    delay: std::time::Duration,
) -> Result<(), HcpError> {
    if let Some(p) = record.pending_for(&req.did) {
        return Err(HcpError::ManagementClientRemovalPending {
            effective_at: p.effective_at,
        });
    }
    if record.pending.len() >= MAX_PENDING_REMOVALS {
        return Err(HcpError::ManagementClientTooManyPendingRemovals {
            max_pending_removals: MAX_PENDING_REMOVALS,
        });
    }
    record.pending.push(PendingRemovalRecord {
        did: req.did.clone(),
        requested_by: issuer.clone(),
        requested_at: now,
        effective_at: crate::clock::add(now, delay),
        compromised: req.marks_compromised(),
        compromised_since: req.compromised_since,
        held_since: None,
    });
    Ok(())
}

/// End the pending removal of `did`, with its mark; `noPendingRemoval`
/// where there is none.
fn cancel_removal(record: &mut ManagementClientRecord, did: &Vid) -> Result<(), HcpError> {
    let before = record.pending.len();
    record.pending.retain(|p| &p.did != did);
    if record.pending.len() == before {
        return Err(HcpError::ManagementClientNoPendingRemoval);
    }
    Ok(())
}

/// Mark `did`'s most recent period compromised from `since`; `false` where
/// it has none.
fn mark(record: &mut ManagementClientRecord, did: &Vid, since: Option<SystemTime>) -> bool {
    match record.history.iter_mut().rev().find(|p| &p.did == did) {
        Some(period) => {
            period.mark_compromised(since);
            true
        }
        None => false,
    }
}

/// What one pass of [`apply_due`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DueOutcome {
    /// Pending removals that took effect.
    pub applied: usize,
    /// Pending removals that lapsed.
    pub lapsed: usize,
    /// Pending removals newly held because `[hcp] management_client` names
    /// the Management Client.
    pub held: usize,
    /// Held removals released once the configuration no longer names one,
    /// each `effective_at` reset to the pass's time plus the removal delay.
    pub resumed: usize,
}

impl DueOutcome {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// One pending removal a pass settled, holds or releases, and the audit
/// row's outcome for it.
type DueRow = (PendingRemovalRecord, &'static str, Option<LapseReason>);

/// Settle the pending removals at `now` (trust-tasks-tf #1506, "Removal
/// delay"), the sweep's one pass over them.
///
/// While `configured` (`[hcp] management_client`) names the Management
/// Client, no pending removal takes effect: each is held
/// ([`PendingRemovalRecord::held_since`], `removalHeld`), whether due or
/// not, and nothing is applied or lapses. A held removal's `effectiveAt` is
/// left as stored, and `hcp/management-client/get` reports it so. The
/// configuration changes only across a restart, and the sweep runs at boot,
/// so every removal stored when the configuration came in is held before it
/// could fall due.
///
/// Once the configuration no longer names one, each held removal's
/// `effectiveAt` is reset to `now` plus the policy's removal delay and its
/// mark cleared (`removalResumed`), so a listed key can still cancel it; it
/// applies only after that fresh delay.
///
/// With no configuration, each due removal, soonest first, lapses where its
/// requester is no longer listed (on the stored list and still a candidate,
/// or the sole candidate where no stored key is) or applying it would empty
/// the list; otherwise the key leaves with `until` its `effectiveAt` and
/// `removedBy` its requester, and a mark applies from its
/// `compromisedSince`.
///
/// One audit row per removal (`management_client.set`, `removalApplied` /
/// `removalLapsed` / `removalHeld` / `removalResumed`), which must land, then
/// one compare-and-set; a write that loses a race is retried, at most
/// [`CAS_ATTEMPTS`] times, and the rest wait for the next pass.
///
/// Idempotent under contention: passes are serialised with every other writer
/// in this process ([`LIST_WRITE`]), and a retry after a lost compare-and-set
/// never writes a second row for a removal it already audited with the same
/// outcome (keyed by the removal: target, requester, `requestedAt`). A row is
/// written again only where the retry reaches a different outcome.
pub async fn apply_due(
    stores: &HcpStores,
    audit: &vta_audit::SharedAuditSink,
    configured: Option<&str>,
    candidates: &[Vid],
    policy: &crate::policy::HcpPolicy,
    now: SystemTime,
) -> Result<DueOutcome, HcpError> {
    apply_due_with_events(stores, audit, configured, candidates, policy, now)
        .await
        .map(|(outcome, _)| outcome)
}

/// [`apply_due`], also returning what the pass did to each removal it
/// settled, held or released ([`RemovalEvent`]: `applied`, `lapsed`, `held`,
/// `resumed`), each to be told to the person's keys and its target
/// (`hcp/management-client/removal-notice`). Empty when nothing was recorded.
pub async fn apply_due_with_events(
    stores: &HcpStores,
    audit: &vta_audit::SharedAuditSink,
    configured: Option<&str>,
    candidates: &[Vid],
    policy: &crate::policy::HcpPolicy,
    now: SystemTime,
) -> Result<(DueOutcome, Vec<RemovalEvent>), HcpError> {
    let delay = policy.removal_delay();
    let _write = LIST_WRITE.lock().await;
    let mut audited: Vec<(Vid, Vid, SystemTime, &'static str)> = Vec::new();
    for _ in 0..CAS_ATTEMPTS {
        let Some(read) = stores.management_client_for_update().await? else {
            return Ok((DueOutcome::default(), Vec::new()));
        };
        let mut next = read.record.clone();
        let (rows, outcome) = if configured.is_some() {
            hold_pending(&mut next, now)
        } else {
            settle_pending(&mut next, candidates, now, delay)
        };
        if outcome.is_empty() {
            return Ok((DueOutcome::default(), Vec::new()));
        }
        next.changed_at = now;
        for (p, result, _) in &rows {
            let removal = (
                p.did.clone(),
                p.requested_by.clone(),
                p.requested_at,
                *result,
            );
            if audited.contains(&removal) {
                continue;
            }
            let detail = json!({
                "did": p.did.as_str(),
                "requestedBy": p.requested_by.as_str(),
                "requestedAt": at(p.requested_at),
                "effectiveAt": at(p.effective_at),
                "compromised": p.compromised,
                "compromisedSince": p.compromised_since.map(at),
                "heldSince": p.held_since.map(at),
                "keys": next.keys.iter().map(|k| k.did.as_str()).collect::<Vec<_>>(),
            })
            .to_string();
            vta_audit::record_with_detail(
                audit,
                SET_ACTION,
                p.requested_by.as_str(),
                Some(p.did.as_str()),
                result,
                None,
                None,
                Some(&detail),
            )
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "management-client removal audit row not written; not applying");
                HcpError::AuditUnavailable
            })?;
            audited.push(removal);
        }
        if stores.set_management_client(Some(&read), &next).await? {
            let mut events = Vec::with_capacity(rows.len());
            for (p, result, reason) in rows {
                tracing::info!(
                    target_key = %p.did.as_str(),
                    requested_by = %p.requested_by.as_str(),
                    outcome = result,
                    "HCP Management Client pending removal settled"
                );
                let kind = match result {
                    "removalHeld" => RemovalEventKind::Held,
                    "removalResumed" => RemovalEventKind::Resumed,
                    "removalApplied" => RemovalEventKind::Applied,
                    _ => RemovalEventKind::Lapsed,
                };
                let recipients = recipients(&next, configured, candidates, &p.did);
                events.push(RemovalEvent {
                    kind,
                    removal: p,
                    occurred_at: now,
                    cancelled_by: None,
                    lapse_reason: reason,
                    recipients,
                });
            }
            return Ok((outcome, events));
        }
    }
    Ok((DueOutcome::default(), Vec::new()))
}

/// Under `[hcp] management_client`: mark every pending removal not yet held
/// as held from `now`. Nothing applies or lapses.
fn hold_pending(record: &mut ManagementClientRecord, now: SystemTime) -> (Vec<DueRow>, DueOutcome) {
    let mut rows = Vec::new();
    let mut outcome = DueOutcome::default();
    for p in record.pending.iter_mut().filter(|p| p.held_since.is_none()) {
        p.held_since = Some(now);
        rows.push((p.clone(), "removalHeld", None));
        outcome.held += 1;
    }
    (rows, outcome)
}

/// With no `[hcp] management_client`: release each held removal with a
/// fresh delay from `now`, then apply or lapse each due one.
fn settle_pending(
    record: &mut ManagementClientRecord,
    candidates: &[Vid],
    now: SystemTime,
    delay: std::time::Duration,
) -> (Vec<DueRow>, DueOutcome) {
    let mut rows = Vec::new();
    let mut outcome = DueOutcome::default();
    for p in record.pending.iter_mut().filter(|p| p.held_since.is_some()) {
        p.effective_at = crate::clock::add(now, delay);
        // The row names when it was held and its new `effectiveAt`.
        rows.push((p.clone(), "removalResumed", None));
        p.held_since = None;
        outcome.resumed += 1;
    }
    let mut due: Vec<PendingRemovalRecord> = record
        .pending
        .iter()
        .filter(|p| p.effective_at <= now)
        .cloned()
        .collect();
    due.sort_by_key(|p| p.effective_at);
    for p in due {
        record.pending.retain(|q| q.did != p.did);
        let any_listed_candidate = record.keys.iter().any(|k| candidates.contains(&k.did));
        let requester_listed = candidates.contains(&p.requested_by)
            && (record.lists(&p.requested_by)
                || (!any_listed_candidate && candidates == [p.requested_by.clone()]));
        let applies = requester_listed
            && if record.lists(&p.did) {
                record.keys.len() > 1
            } else {
                p.compromised && record.history.iter().any(|h| h.did == p.did)
            };
        if applies {
            if record.lists(&p.did) {
                close(record, &p.did, p.effective_at, Some(&p.requested_by));
            }
            if p.compromised {
                mark(record, &p.did, p.compromised_since);
            }
            outcome.applied += 1;
        } else {
            outcome.lapsed += 1;
        }
        let (result, reason) = if applies {
            ("removalApplied", None)
        } else if !requester_listed {
            ("removalLapsed", Some(LapseReason::RequesterNotListed))
        } else {
            ("removalLapsed", Some(LapseReason::LastKey))
        };
        rows.push((p, result, reason));
    }
    if outcome.applied + outcome.lapsed > 0 {
        // A removal whose target left with an applied one, and that carries
        // no mark, ends with it: it lapses too.
        let before = record.pending.clone();
        settle_departed(record);
        for p in before
            .into_iter()
            .filter(|p| !record.pending.iter().any(|q| same_removal(p, q)))
        {
            outcome.lapsed += 1;
            rows.push((p, "removalLapsed", Some(LapseReason::TargetLeft)));
        }
    }
    (rows, outcome)
}

/// What happened to a pending removal: the `event` of
/// `hcp/management-client/removal-notice` (trust-tasks-tf #1512).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RemovalEventKind {
    /// A listed key asked to remove another key, or to mark a former one.
    Requested,
    /// `[hcp] management_client` names the Management Client; it waits.
    Held,
    /// The configuration no longer names one; a fresh delay runs.
    Resumed,
    /// A listed key's `cancelRemoval`, or a replacement, ended it.
    Cancelled,
    /// It took effect.
    Applied,
    /// It ended with nothing changed.
    Lapsed,
}

impl RemovalEventKind {
    /// The wire value of `event`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Held => "held",
            Self::Resumed => "resumed",
            Self::Cancelled => "cancelled",
            Self::Applied => "applied",
            Self::Lapsed => "lapsed",
        }
    }
}

/// Why a pending removal lapsed: the notice's `lapseReason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LapseReason {
    /// Its requester was no longer listed at `effectiveAt`, or removed itself.
    RequesterNotListed,
    /// Applying it would have left the list empty.
    LastKey,
    /// Its target left the list first, and it carried no compromise mark.
    TargetLeft,
}

impl LapseReason {
    /// The wire value of `lapseReason`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RequesterNotListed => "requesterNotListed",
            Self::LastKey => "lastKey",
            Self::TargetLeft => "targetLeft",
        }
    }
}

/// One thing that happened to a pending removal, recorded, and owed to the
/// person's keys and the target as an `hcp/management-client/removal-notice`
/// (the suite's `hcp/management-client/set`, Removal delay, items 1 to 5).
/// The notice is best effort: the change it reports is already recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RemovalEvent {
    /// What happened.
    pub kind: RemovalEventKind,
    /// The removal, as recorded when it happened.
    pub removal: PendingRemovalRecord,
    /// When the provider recorded it.
    pub occurred_at: SystemTime,
    /// For [`RemovalEventKind::Cancelled`]: the key that ended it.
    pub cancelled_by: Option<Vid>,
    /// For [`RemovalEventKind::Lapsed`]: why.
    pub lapse_reason: Option<LapseReason>,
    /// Who is told, each once: every key on the list in effect, the stored
    /// list's keys where the configuration names the Management Client, and
    /// the target ("Delivery", rule 1).
    pub recipients: Vec<Vid>,
}

impl RemovalEvent {
    /// The notice's payload, under `notice_id` (one per event, the same to
    /// every recipient and on every attempt).
    #[must_use]
    pub fn payload(&self, notice_id: &str) -> Value {
        let removal = pending_json(std::slice::from_ref(&self.removal))
            .as_array()
            .and_then(|a| a.first().cloned())
            .unwrap_or(Value::Null);
        let mut v = json!({
            "noticeId": notice_id,
            "event": self.kind.as_str(),
            "occurredAt": at(self.occurred_at),
            "removal": removal,
        });
        if let (RemovalEventKind::Cancelled, Some(by)) = (self.kind, &self.cancelled_by) {
            v["cancelledBy"] = json!(by.as_str());
        }
        if let (RemovalEventKind::Lapsed, Some(reason)) = (self.kind, self.lapse_reason) {
            v["lapseReason"] = json!(reason.as_str());
        }
        v
    }
}

/// Whether two records are one removal: the same target, requester and
/// `requestedAt`.
fn same_removal(a: &PendingRemovalRecord, b: &PendingRemovalRecord) -> bool {
    a.did == b.did && a.requested_by == b.requested_by && a.requested_at == b.requested_at
}

/// `dids` in order, each once.
fn dedup(dids: impl IntoIterator<Item = Vid>) -> Vec<Vid> {
    let mut out: Vec<Vid> = Vec::new();
    for d in dids {
        if !out.contains(&d) {
            out.push(d);
        }
    }
    out
}

/// Who is told of an event about a removal of `target`, with `record` as
/// written: the keys in effect (the configured one; else the stored keys
/// still candidates; else the sole candidate), the stored keys still
/// candidates where the configuration names one, and the target.
fn recipients(
    record: &ManagementClientRecord,
    configured: Option<&str>,
    candidates: &[Vid],
    target: &Vid,
) -> Vec<Vid> {
    let stored = record
        .keys
        .iter()
        .map(|k| &k.did)
        .filter(|d| candidates.contains(d))
        .cloned();
    let in_effect: Vec<Vid> = match configured {
        Some(did) => vec![Vid::new(did)],
        None => {
            let listed: Vec<Vid> = stored.clone().collect();
            match (listed.is_empty(), candidates) {
                (true, [only]) => vec![only.clone()],
                _ => listed,
            }
        }
    };
    dedup(
        in_effect
            .into_iter()
            .chain(stored)
            .chain(std::iter::once(target.clone())),
    )
}

/// What a recorded `set` did to the pending removals, from `before` to
/// `after`: each new one `requested`; each gone `cancelled` by the issuer
/// (its `cancelRemoval`, or a replacement), else `lapsed`: its requester
/// left (removed itself), or its target left.
fn set_events(
    before: &[PendingRemovalRecord],
    after: &ManagementClientRecord,
    req: &SetRequest,
    issuer: &Vid,
    now: SystemTime,
    candidates: &[Vid],
) -> Vec<RemovalEvent> {
    let event = |kind, p: &PendingRemovalRecord, cancelled_by, lapse_reason| RemovalEvent {
        kind,
        removal: p.clone(),
        occurred_at: now,
        cancelled_by,
        lapse_reason,
        recipients: recipients(after, None, candidates, &p.did),
    };
    let mut events: Vec<RemovalEvent> = after
        .pending
        .iter()
        .filter(|p| !before.iter().any(|q| same_removal(p, q)))
        .map(|p| event(RemovalEventKind::Requested, p, None, None))
        .collect();
    for p in before
        .iter()
        .filter(|p| !after.pending.iter().any(|q| same_removal(p, q)))
    {
        let cancelled = match req.action {
            Action::CancelRemoval => p.did == req.did,
            Action::Set => true,
            _ => false,
        };
        events.push(if cancelled {
            event(RemovalEventKind::Cancelled, p, Some(issuer.clone()), None)
        } else if !after.lists(&p.requested_by) {
            event(
                RemovalEventKind::Lapsed,
                p,
                None,
                Some(LapseReason::RequesterNotListed),
            )
        } else {
            event(
                RemovalEventKind::Lapsed,
                p,
                None,
                Some(LapseReason::TargetLeft),
            )
        });
    }
    events
}

/// How long a removal notice is delivered to one recipient: no attempt 24
/// hours after the first (`hcp/management-client/removal-notice`,
/// "Delivery", rule 5).
pub const REMOVAL_NOTICE_DELIVER_FOR: std::time::Duration =
    std::time::Duration::from_secs(24 * 60 * 60);

/// How long a finished or abandoned delivery row is kept past its
/// `gives_up_at`, so a late acknowledgement still finds it.
const REMOVAL_NOTICE_KEPT_AFTER: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// Whether the removal notice on `thread_id` is still owed: pending, and
/// before its `gives_up_at`. No row (never recorded, or swept) is not owed.
pub async fn removal_notice_owed(
    stores: &HcpStores,
    thread_id: &str,
    now: SystemTime,
) -> Result<bool, HcpError> {
    Ok(stores
        .removal_notice(thread_id)
        .await?
        .is_some_and(|d| d.state == RemovalNoticeState::Pending && now < d.gives_up_at))
}

/// Every removal notice delivery still owed at `now` that no push carries
/// (`in_flight` is false for its `threadId`), so the spine queues it again:
/// pending, before its `gives_up_at`, and first attempted at least
/// [`crate::policy::NOTICE_REQUEUE_AFTER`] ago, so an attempt still being
/// queued is never doubled (as `notify::unsent` for `hcp/grants/revoked`).
pub async fn unsent_removal_notices(
    stores: &HcpStores,
    now: SystemTime,
    in_flight: impl Fn(&str) -> bool,
) -> Result<Vec<crate::model::RemovalNoticeDelivery>, HcpError> {
    let grace = crate::policy::NOTICE_REQUEUE_AFTER;
    Ok(stores
        .removal_notices()
        .await?
        .into_iter()
        .filter(|d| {
            d.state == RemovalNoticeState::Pending
                && now < d.gives_up_at
                && now >= crate::clock::add(d.first_attempt_at, grace)
                && !in_flight(&d.thread_id)
        })
        .collect())
}

/// Settle the removal notice on `thread_id` from `sender`'s answer: an
/// acknowledgement, or a non-retryable refusal. Of two answers the first one
/// recorded stands. Honoured only from the key
/// it went to; `true` when it answered a notice of this provider (the
/// caller consumes it), whoever sent it.
pub async fn removal_notice_answered(
    stores: &HcpStores,
    thread_id: &str,
    sender: &Vid,
    acknowledged: bool,
) -> Result<bool, HcpError> {
    let Some(read) = stores.removal_notice_for_update(thread_id).await? else {
        return Ok(false);
    };
    if &read.record.recipient != sender {
        tracing::warn!(
            thread = thread_id,
            "a removal notice answer from a key it was not sent to; ignored"
        );
        return Ok(true);
    }
    if read.record.state == RemovalNoticeState::Pending {
        let mut settled = read.record.clone();
        settled.state = if acknowledged {
            RemovalNoticeState::Acknowledged
        } else {
            RemovalNoticeState::Refused
        };
        // Nothing but an answer or the sweep writes a pending delivery again,
        // so where it changed since it was read, it is settled already.
        if !stores.replace_removal_notice(&read, &settled).await? {
            tracing::info!(
                thread = thread_id,
                "a removal notice answer after another one settled it; ignored"
            );
        }
    }
    Ok(true)
}

/// Forget every removal notice delivery an hour past its `gives_up_at`;
/// the number forgotten.
pub async fn sweep_removal_notices(stores: &HcpStores, now: SystemTime) -> Result<usize, HcpError> {
    let mut n = 0;
    for d in stores.removal_notices().await? {
        if crate::clock::add(d.gives_up_at, REMOVAL_NOTICE_KEPT_AFTER) <= now {
            stores.remove_removal_notice(&d.thread_id).await?;
            n += 1;
        }
    }
    Ok(n)
}

/// The audit row of a change, which must land before the list is recorded
/// (VTI-AUD-003). It names the keys involved, DIDs the VTA already knows as
/// its own admins, and nothing else.
async fn audit(
    ctx: &HcpCtx<'_>,
    issuer: &Vid,
    req: &SetRequest,
    change: &Change,
) -> Result<(), HcpError> {
    let detail = json!({
        "did": req.did.as_str(),
        "primary": change.record.primary.as_ref().map(Vid::as_str),
        "keys": change.record.keys.iter().map(|k| k.did.as_str()).collect::<Vec<_>>(),
        "previous": change.previous.as_ref().map(Vid::as_str),
        "removed": change.removed.iter().map(Vid::as_str).collect::<Vec<_>>(),
        "compromisedSince": req.compromised_since.map(at),
        "documentId": ctx.origin().document_id(),
    })
    .to_string();
    vta_audit::record_with_detail(
        ctx.audit(),
        SET_ACTION,
        issuer.as_str(),
        Some(req.did.as_str()),
        change.outcome,
        Some(ctx.origin().transport().as_str()),
        None,
        Some(&detail),
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "management-client audit row not written; refusing");
        HcpError::AuditUnavailable
    })
}

/// The key history, oldest first; empty where no list was ever set.
pub async fn key_history(stores: &HcpStores) -> Result<Vec<KeyPeriod>, HcpError> {
    Ok(stores
        .management_client_for_update()
        .await?
        .map(|r| r.record.history)
        .unwrap_or_default())
}

/// Whether `key` was marked compromised at `at`: a period of `key` covers
/// `at` and is marked from no later than it. A write with no period covering
/// it (under `config` or `soleAdmin`) was the key in effect's, and counts.
#[must_use]
pub fn compromised_at(history: &[KeyPeriod], key: &Vid, at: SystemTime) -> bool {
    history.iter().any(|p| {
        &p.did == key && p.covers(at) && p.compromised_since.is_some_and(|since| since <= at)
    })
}

/// Whether `entry`'s current version is a person's write that no longer
/// counts as the person's (the suite's "Provenance", question 82): written
/// by a key marked compromised from no later than the write, and not since
/// confirmed by the person from a key that was not compromised when it
/// confirmed. Such an entry is withheld from every Context Client, never
/// deleted.
#[must_use]
pub fn withheld_by_compromise(history: &[KeyPeriod], entry: &EntryRecord) -> bool {
    if history.iter().all(|p| p.compromised_since.is_none()) {
        return false;
    }
    let key = match &entry.author {
        EntryAuthorRecord::Person { admin } | EntryAuthorRecord::Imported { admin, .. } => admin,
        _ => return false,
    };
    let written = entry.version_recorded_at.unwrap_or(entry.created_at);
    if !compromised_at(history, key, written) {
        return false;
    }
    !entry.confirmations.iter().any(|c| {
        c.disposition == Disposition::Confirmed
            && c.confirmed_with
                .as_ref()
                .is_some_and(|k| settles(history, k, c.confirmed_at))
    })
}

/// Whether `key` could settle a withheld write at `at`: on the list then
/// (a period covers `at`, or it has none: in effect from config or as the
/// sole admin) and not compromised then.
fn settles(history: &[KeyPeriod], key: &Vid, at: SystemTime) -> bool {
    let mut periods = history.iter().filter(|p| &p.did == key).peekable();
    let listed = periods.peek().is_none() || periods.any(|p| p.covers(at));
    listed && !compromised_at(history, key, at)
}
