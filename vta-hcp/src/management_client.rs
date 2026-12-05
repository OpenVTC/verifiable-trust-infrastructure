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
//! it; anyone else is `alreadySet`. A change is recorded by compare-and-set,
//! after an audit row that must land (VTI-AUD-003).
//!
//! Removal is one step (`remove_key`) applied to the read record, so a
//! later delayed removal (a pending removal another key may cancel) is a
//! second record kind beside it, not a change to the rules here.
//!
//! # Provenance ("Provenance")
//!
//! The key history decides whether a write is the person's:
//! [`withheld_by_compromise`] holds back from Context Clients a person's
//! write made by a key marked compromised from before it, until the person
//! confirms it from a key that is not.

use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use crate::ctx::{HcpCtx, Vid};
use crate::error::HcpError;
use crate::model::{
    Disposition, EntryAuthorRecord, EntryRecord, KeyPeriod, ManagementClientKeyRecord,
    ManagementClientRecord,
};
use crate::store::{HcpStores, Read};

/// The audit action of every change to the list. Not an `hcp.*` action:
/// HCP 8.1 defines no such event, and the HCP read index projects only those.
pub const SET_ACTION: &str = "management_client.set";

/// The most keys the provider accepts on the list (`maxKeys`, at most 8).
pub const MAX_KEYS: usize = 8;

/// The most closed key-history records `get` reports (`formerKeys`).
pub const FORMER_KEYS_SHOWN: usize = 64;

/// How many times a compare-and-set is retried against a concurrent change.
const CAS_ATTEMPTS: usize = 8;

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
    pub added_at: Option<DateTime<Utc>>,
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
pub async fn drop_stale(stores: &HcpStores, resolution: &Resolution) {
    let Some(read) = &resolution.stale else {
        return;
    };
    let mut next = read.record.clone();
    let now = Utc::now();
    for did in &resolution.dropped {
        close(&mut next, did, now, None);
    }
    match stores.set_management_client(Some(read), &next).await {
        Ok(true) => tracing::info!(
            dropped = resolution.dropped.len(),
            "stored HCP Management Client keys that are no longer unrestricted admins were dropped"
        ),
        Ok(false) => {}
        Err(e) => tracing::warn!(error = %e, "stale HCP Management Client keys were not dropped"),
    }
}

/// Take `did` off `record`'s list, closing its open period at `at`, removed
/// by `by`; the first remaining key becomes primary where `did` was.
fn close(record: &mut ManagementClientRecord, did: &Vid, at: DateTime<Utc>, by: Option<&Vid>) {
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

/// Put `did` at the end of `record`'s list, opening its period.
fn append(record: &mut ManagementClientRecord, did: &Vid, at: DateTime<Utc>, by: &Vid) {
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
    pub compromised_since: Option<DateTime<Utc>>,
    /// The request's `issuedAt`, which `compromisedSince` may not follow.
    pub issued_at: Option<DateTime<Utc>>,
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
    pub fn compromised(mut self, since: Option<DateTime<Utc>>) -> Self {
        self.compromised = Some(true);
        self.compromised_since = since;
        self
    }

    /// With the request's `issuedAt`.
    #[must_use]
    pub fn issued_at(mut self, at: Option<DateTime<Utc>>) -> Self {
        self.issued_at = at;
        self
    }

    /// The members given with an action they do not belong to
    /// (`malformedRequest`).
    fn check(&self, now: DateTime<Utc>) -> Result<(), HcpError> {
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
}

impl SetOutcome {
    /// The `hcp/management-client/set/0.1` response.
    pub fn into_response(self) -> Result<crate::wire::management_client_set::Response, HcpError> {
        let mut response = json!({
            "managementClient": self.primary.as_str(),
            "keys": self.keys.iter().map(key_json).collect::<Vec<_>>(),
            "source": "store",
            "changed": self.changed,
        });
        if let Some(previous) = &self.previous {
            response["previous"] = json!(previous.as_str());
        }
        if !self.removed.is_empty() {
            response["removed"] = json!(self.removed.iter().map(Vid::as_str).collect::<Vec<_>>());
        }
        serde_json::from_value(response)
            .map_err(|e| HcpError::Internal(format!("management-client set response: {e}")))
    }
}

fn at(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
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
    for _ in 0..CAS_ATTEMPTS {
        let read = stores.management_client_for_update().await?;
        let change = plan(read.as_ref(), candidates, req, &issuer, now, request)?;
        let outcome = |c: &Change| SetOutcome {
            primary: c.record.primary.clone().unwrap_or_else(|| req.did.clone()),
            keys: c.record.keys.clone(),
            changed: c.changed,
            previous: c.previous.clone(),
            removed: c.removed.clone(),
        };
        if !change.changed {
            return Ok(outcome(&change));
        }
        audit(ctx, &issuer, req, &change).await?;
        if stores
            .set_management_client(read.as_ref(), &change.record)
            .await?
        {
            return Ok(outcome(&change));
        }
    }
    Err(HcpError::Internal(
        "the HCP Management Client list kept changing under a set".into(),
    ))
}

/// Rule 3, the action, against the record as read with its stale keys
/// dropped.
fn plan(
    read: Option<&Read<ManagementClientRecord>>,
    candidates: &[Vid],
    req: &SetRequest,
    issuer: &Vid,
    now: DateTime<Utc>,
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
    // A remove or primary with no list in effect from the store: only a
    // compromise mark on a key in the history can apply. The only candidate
    // in effect as `soleAdmin` is never removed (lastKey).
    if !listed {
        let sole = match candidates {
            [only] => Some(only),
            _ => None,
        };
        if sole.is_some_and(|s| s != issuer) {
            return Err(HcpError::ManagementClientAlreadySet {
                current: sole.cloned().unwrap_or_else(|| issuer.clone()),
            });
        }
        if req.action == Action::Remove
            && req.marks_compromised()
            && let Some(mut r) = record
            && mark(&mut r, &req.did, req.compromised_since)
        {
            return Ok(stamp(r, "compromised", None, Vec::new()));
        }
        if req.action == Action::Remove && sole == Some(&req.did) {
            return Err(HcpError::ManagementClientLastKey);
        }
        return Err(HcpError::ManagementClientNotListed);
    }
    let Some(mut record) = record else {
        return Err(HcpError::Internal(
            "a listed Management Client has a record".into(),
        ));
    };
    let primary = record.primary.clone().unwrap_or_else(|| req.did.clone());
    let in_list = record.lists(issuer);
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
            if !in_list {
                return Err(HcpError::ManagementClientAlreadySet { current: primary });
            }
            if record.lists(&req.did) {
                return Ok(unchanged(record));
            }
            if record.keys.len() >= MAX_KEYS {
                return Err(HcpError::ManagementClientTooManyKeys { max_keys: MAX_KEYS });
            }
            append(&mut record, &req.did, now, issuer);
            Ok(stamp(record, "added", None, Vec::new()))
        }
        Action::Remove => {
            if !in_list {
                return Err(HcpError::ManagementClientAlreadySet { current: primary });
            }
            let was_listed = record.lists(&req.did);
            remove_key(&mut record, req, issuer, now)?;
            Ok(if was_listed {
                stamp(record, "removed", None, vec![req.did.clone()])
            } else {
                // A key marked compromised after it left: the history only.
                stamp(record, "compromised", None, Vec::new())
            })
        }
        Action::Primary => {
            if !in_list {
                return Err(HcpError::ManagementClientAlreadySet { current: primary });
            }
            if !record.lists(&req.did) {
                return Err(HcpError::ManagementClientNotListed);
            }
            if primary == req.did {
                return Ok(unchanged(record));
            }
            record.primary = Some(req.did.clone());
            Ok(stamp(record, "primary", None, Vec::new()))
        }
    }
}

/// `remove` of `req.did` from a list `issuer` is on: immediate, as the
/// suite's 0.1 says. A key not on the list is `notListed`, unless the request
/// marks one in the history compromised; the only key is `lastKey`.
fn remove_key(
    record: &mut ManagementClientRecord,
    req: &SetRequest,
    issuer: &Vid,
    now: DateTime<Utc>,
) -> Result<(), HcpError> {
    if !record.lists(&req.did) {
        if req.marks_compromised() && mark(record, &req.did, req.compromised_since) {
            return Ok(());
        }
        return Err(HcpError::ManagementClientNotListed);
    }
    if record.keys.len() == 1 {
        return Err(HcpError::ManagementClientLastKey);
    }
    close(record, &req.did, now, Some(issuer));
    if req.marks_compromised() {
        mark(record, &req.did, req.compromised_since);
    }
    Ok(())
}

/// Mark `did`'s most recent period compromised from `since`; `false` where
/// it has none.
fn mark(record: &mut ManagementClientRecord, did: &Vid, since: Option<DateTime<Utc>>) -> bool {
    match record.history.iter_mut().rev().find(|p| &p.did == did) {
        Some(period) => {
            period.mark_compromised(since);
            true
        }
        None => false,
    }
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
pub fn compromised_at(history: &[KeyPeriod], key: &Vid, at: DateTime<Utc>) -> bool {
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
fn settles(history: &[KeyPeriod], key: &Vid, at: DateTime<Utc>) -> bool {
    let mut periods = history.iter().filter(|p| &p.did == key).peekable();
    let listed = periods.peek().is_none() || periods.any(|p| p.covers(at));
    listed && !compromised_at(history, key, at)
}
