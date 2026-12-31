//! The per-request check, and [`VerifiedGrant`], the typestate only it builds
//! (hcp.md §4.2, "One check, one door"; the root `CLAUDE.md`, "Typestate
//! discipline for verified wire forms").
//!
//! Every context operation under a token runs [`verify_grant`]. It decides, in
//! this order, and stops at the first failure:
//!
//! 1. **Proof.** The request carries a token, so it must carry a verified
//!    proof (the suite's question 53): no proven `issuer` →
//!    [`HcpError::ProofRequired`].
//! 2. **Token.** The SHA-256 of the presented token names a row in
//!    `hcp_tokens`; none → `hcp:invalidToken` (unknown).
//! 3. **Grant.** The row's grant is stored; none → `hcp:invalidToken`.
//! 4. **Tombstone.** The grant is not revoked → else `hcp:invalidToken`
//!    (HCP 6.2.2; question 2).
//! 5. **Expiry.** `now` is before the grant's `expiresAt` → else
//!    `hcp:invalidToken`.
//! 6. **Binding.** The grant's client VID equals the transport sender and the
//!    proven `issuer` → else `permissionDenied`, revealing nothing else
//!    (questions 22, 49), audited with `security_alert = true`.
//! 7. **Scope.** The [`Demand`]'s action, categories and purpose are all
//!    within the grant's `access` → else `permissionDenied` with the one fixed
//!    message (HCP 5.5).
//! 8. **Standing rules** (HCP 6.3). No category a standing rule denies the
//!    grant's Client Operator is touched: a named one is `permissionDenied`, and
//!    for a query naming none the denied ones drop out (all of them denied →
//!    `permissionDenied`). The [`Denial`] rides on the [`VerifiedGrant`], so an
//!    entry any category of which is denied is withheld whichever category the
//!    request names ([`VerifiedGrant::withholds`]).
//!
//! Steps 2–5 come before 6 on purpose, and match the suite: a dead token is
//! `hcp:invalidToken` whoever presents it, so only a live token can tell its
//! presenter that it is live, which is the suite's rule today (question 49).
//!
//! A [`VerifiedGrant`] has private fields and no public constructor, so a
//! handler that takes one cannot be reached without the check, and the check
//! cannot be skipped by building one by hand, in this crate or outside it.

use std::collections::BTreeSet;

use std::time::SystemTime;

use crate::ctx::{HcpCtx, ManagementAuthority, Vid};
use crate::error::{HcpError, InvalidTokenCause, OutsideGrantCause};
use crate::events::{HcpEvent, HcpEventKind};
use crate::model::{GrantId, GrantRecord, TokenRecord};
use crate::token::AccessToken;
use crate::wire::grants_request;

/// The categories a request reads or writes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CategoryDemand {
    /// These categories, each of which the grant must cover.
    Named(Vec<String>),
    /// Whatever the grant covers for the action and purpose (a query that
    /// names no `categories`).
    AnyGranted,
}

/// What a request asks of its grant: an action, categories and a purpose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Demand {
    action: grants_request::GrantAction,
    categories: CategoryDemand,
    purpose: Option<String>,
    /// `false` for a request whose authority is the grant itself, with no
    /// action, category or purpose to check ([`Demand::grant_only`]).
    scoped: bool,
}

impl Demand {
    /// A read (`hcp/entries/query`): `categories` as the query names them
    /// (`None` for every granted category), under `purpose` (its `code`).
    #[must_use]
    pub fn read(categories: Option<Vec<String>>, purpose: impl Into<String>) -> Self {
        Self {
            action: grants_request::GrantAction::Read,
            categories: categories.map_or(CategoryDemand::AnyGranted, CategoryDemand::Named),
            purpose: Some(purpose.into()),
            scoped: true,
        }
    }

    /// A write (`hcp/entries/create` under a token) into `category`. A write
    /// names no purpose of its own.
    #[must_use]
    pub fn write(category: impl Into<String>) -> Self {
        Self {
            action: grants_request::GrantAction::Write,
            categories: CategoryDemand::Named(vec![category.into()]),
            purpose: None,
            scoped: true,
        }
    }

    /// A write to an entry the request names by `ref`
    /// (`hcp/entries/{revise,withdraw}`), whose categories only the provider
    /// knows: the grant must give `write` on some category, and
    /// [`VerifiedGrant::categories`] is every category it gives `write` on,
    /// which the provider then holds the entry's categories to (HCP 5.2.4,
    /// 5.2.5).
    #[must_use]
    pub fn write_any() -> Self {
        Self {
            action: grants_request::GrantAction::Write,
            categories: CategoryDemand::AnyGranted,
            purpose: None,
            scoped: true,
        }
    }

    /// A write into `category` under `purpose` (`hcp/entries/create/0.2`,
    /// HCP 6.1.5.2 at 324c4ee): for the category, a detail granting `write`
    /// must approve the purpose; one that does not is outside the grant
    /// (`permissionDenied`, HCP 5.5).
    #[must_use]
    pub fn write_for(category: impl Into<String>, purpose: impl Into<String>) -> Self {
        Self {
            action: grants_request::GrantAction::Write,
            categories: CategoryDemand::Named(vec![category.into()]),
            purpose: Some(purpose.into()),
            scoped: true,
        }
    }

    /// [`Demand::write_any`] under `purpose`
    /// (`hcp/entries/{revise,withdraw}/0.3`): [`VerifiedGrant::categories`]
    /// is every category the grant gives `write` on under that purpose, which
    /// the provider holds the entry's categories to.
    #[must_use]
    pub fn write_any_for(purpose: impl Into<String>) -> Self {
        Self {
            action: grants_request::GrantAction::Write,
            categories: CategoryDemand::AnyGranted,
            purpose: Some(purpose.into()),
            scoped: true,
        }
    }

    /// A request whose authority is the grant itself
    /// (`hcp/grants/{read-own,relinquish}`, `hcp/shares/report`, HCP 5.2.6 –
    /// 5.2.8): the token, its binding, the tombstone and the expiry are
    /// checked, and no scope. [`VerifiedGrant::categories`] is empty: the
    /// provider decides from the grant's `access` itself.
    #[must_use]
    pub fn grant_only() -> Self {
        Self {
            action: grants_request::GrantAction::Read,
            categories: CategoryDemand::Named(Vec::new()),
            purpose: None,
            scoped: false,
        }
    }

    /// The action.
    #[must_use]
    pub fn action(&self) -> grants_request::GrantAction {
        self.action
    }

    /// The categories.
    #[must_use]
    pub fn categories(&self) -> &CategoryDemand {
        &self.categories
    }

    /// The purpose, if the request names one.
    #[must_use]
    pub fn purpose(&self) -> Option<&str> {
        self.purpose.as_deref()
    }
}

/// What the standing rules deny one Client Operator's clients (HCP 6.3):
/// every category, or the ones named. Built by [`crate::rules`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Denial {
    all: bool,
    categories: BTreeSet<String>,
}

impl Denial {
    /// Nothing denied.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// Deny every category (a rule naming none, HCP 6.3).
    pub fn deny_all(&mut self) {
        self.all = true;
    }

    /// Deny these categories.
    pub fn deny(&mut self, categories: impl IntoIterator<Item = String>) {
        self.categories.extend(categories);
    }

    /// Whether `category` is denied.
    #[must_use]
    pub fn denies(&self, category: &str) -> bool {
        self.all || self.categories.contains(category)
    }

    /// Whether nothing is denied.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.all && self.categories.is_empty()
    }

    /// Whether an entry in `categories` is withheld: a rule denies any one of
    /// them (HCP 6.3, 4.5, 7.1).
    #[must_use]
    pub fn withholds<'a>(&self, mut categories: impl Iterator<Item = &'a str>) -> bool {
        categories.any(|c| self.denies(c))
    }
}

/// A grant the per-request check found live, bound to the requester, and
/// covering the request's [`Demand`].
///
/// Only [`verify_grant`] builds one. It lives for one request: not `Clone`,
/// not `Serialize`, holds no token.
///
/// Nothing outside this module can build one, so a handler that takes one
/// cannot be reached around the check:
///
/// ```compile_fail
/// fn forge(record: vta_hcp::model::GrantRecord) -> vta_hcp::VerifiedGrant {
///     vta_hcp::VerifiedGrant {
///         client: record.client.clone(),
///         record,
///         categories: Vec::new(),
///         purpose: None,
///         denial: vta_hcp::check::Denial::none(),
///         checked_at: std::time::SystemTime::now(),
///         ends_at: std::time::SystemTime::now(),
///     }
/// }
/// ```
#[derive(Debug)]
pub struct VerifiedGrant {
    record: GrantRecord,
    client: Vid,
    categories: Vec<String>,
    purpose: Option<String>,
    denial: Denial,
    checked_at: SystemTime,
    /// When the token it was found by stops being honoured.
    ends_at: SystemTime,
}

impl VerifiedGrant {
    /// The grant's id.
    #[must_use]
    pub fn grant_id(&self) -> GrantId {
        self.record.grant_id()
    }

    /// The grant as stored.
    #[must_use]
    pub fn record(&self) -> &GrantRecord {
        &self.record
    }

    /// The client VID (equal to the sender and the proven `issuer`).
    #[must_use]
    pub fn client(&self) -> &Vid {
        &self.client
    }

    /// The categories the request may touch: the named ones, or, for
    /// [`CategoryDemand::AnyGranted`], every category the grant covers for the
    /// action and purpose.
    #[must_use]
    pub fn categories(&self) -> &[String] {
        &self.categories
    }

    /// The purpose the request was checked under.
    #[must_use]
    pub fn purpose(&self) -> Option<&str> {
        self.purpose.as_deref()
    }

    /// The grant's `expiresAt` (a disclosure's `useUntil` never passes it).
    #[must_use]
    pub fn expires_at(&self) -> Option<SystemTime> {
        self.record.expires_at()
    }

    /// Whether an entry in `categories` is withheld from this grant's client: a
    /// standing rule denies its Client Operator any one of them (HCP 6.3).
    #[must_use]
    pub fn withholds<'a>(&self, categories: impl Iterator<Item = &'a str>) -> bool {
        self.denial.withholds(categories)
    }

    /// The instant the check ran at (the request's `now`).
    #[must_use]
    pub fn checked_at(&self) -> SystemTime {
        self.checked_at
    }
}

/// The per-request check: the only way to a [`VerifiedGrant`].
///
/// Reads; writes nothing and records nothing. The caller records the refusal
/// through [`crate::events`] with the error it gets back.
pub async fn verify_grant(
    ctx: &HcpCtx<'_>,
    token: &AccessToken,
    demand: &Demand,
) -> Result<VerifiedGrant, HcpError> {
    let origin = ctx.origin();
    let now = ctx.now();
    let stores = ctx.stores();

    // 1. Proof (question 53).
    let Some(issuer) = origin.proven_issuer() else {
        return Err(HcpError::ProofRequired);
    };

    // 2–3. Token, then its grant.
    let Some(row) = stores.token(&token.hash()).await? else {
        return Err(HcpError::InvalidToken(InvalidTokenCause::Unknown));
    };
    let Some(record) = stores.grant(&row.grant_id).await? else {
        return Err(HcpError::InvalidToken(InvalidTokenCause::GrantMissing));
    };

    // 4. Binding: client == sender == proven issuer (questions 22, 49).
    //    Before the token's status and expiry, so a token presented from
    //    another VID answers `permissionDenied` whether it is live, revoked or
    //    expired: the presenter learns nothing about whether a token it should
    //    not hold is worth using (the suite's reference providers, trust-tasks-tf
    //    #1427).
    if origin.sender() != &record.client || issuer != &record.client {
        return Err(HcpError::WrongClient);
    }

    // 5. Tombstone (HCP 6.2.2), and a grant stored as anything but active.
    if revoked(stores, &record).await? {
        return Err(HcpError::InvalidToken(InvalidTokenCause::Revoked));
    }

    // 6. Expiry.
    let ends_at = token_ends_at(&record, &row);
    if now >= ends_at {
        return Err(HcpError::InvalidToken(InvalidTokenCause::Expired));
    }

    // 7. Scope (HCP 5.2.1, 6.1.5.2), unless the grant itself is the authority.
    let categories = if demand.scoped {
        scope(&record.grant.access, demand)?
    } else {
        Vec::new()
    };

    // 8. Standing rules (HCP 6.3), from the moment each was set. A request
    //    whose authority is the grant itself (read-own, relinquish, a share
    //    report) touches no category, so no rule refuses it.
    let denial =
        crate::rules::denial_for_operator(ctx, &record.grant.client.operator.id.to_string())
            .await?;
    let categories = if demand.scoped && !denial.is_empty() {
        allowed(categories, &demand.categories, &denial)?
    } else {
        categories
    };
    Ok(VerifiedGrant {
        client: record.client.clone(),
        record,
        categories,
        purpose: demand.purpose.clone(),
        denial,
        checked_at: now,
        ends_at,
    })
}

/// Ask again, after a wait on another party and before anything is recorded or
/// stored, what a request was admitted on: that its sender still stands
/// ([`crate::ctx::Standing`]), and, under `grant`, that the grant is held as it was, has
/// not ended, and that no standing rule denies any of `categories`, those of the
/// entry about to be written.
pub(crate) async fn recheck(
    ctx: &HcpCtx<'_>,
    grant: Option<&VerifiedGrant>,
    by: Option<&ManagementAuthority>,
    categories: &[String],
) -> Result<(), HcpError> {
    ctx.recheck_sender(by).await?;
    let Some(grant) = grant else {
        return Ok(());
    };
    let stores = ctx.stores();
    let Some(record) = stores.grant(&grant.grant_id()).await? else {
        return Err(HcpError::InvalidToken(InvalidTokenCause::GrantMissing));
    };
    if revoked(stores, &record).await? {
        return Err(HcpError::InvalidToken(InvalidTokenCause::Revoked));
    }
    if ctx.time() >= grant.ends_at {
        return Err(HcpError::InvalidToken(InvalidTokenCause::Expired));
    }
    let access = |r: &GrantRecord| {
        serde_json::to_value(&r.grant.access)
            .map_err(|e| HcpError::Internal(format!("a grant's access: {e}")))
    };
    if access(&record)? != access(&grant.record)? {
        return Err(HcpError::OutsideGrant(OutsideGrantCause::Category));
    }
    let denial =
        crate::rules::denial_for_operator(ctx, &record.grant.client.operator.id.to_string())
            .await?;
    if denial.withholds(categories.iter().map(String::as_str)) {
        return Err(HcpError::OutsideGrant(OutsideGrantCause::StandingRule));
    }
    Ok(())
}

/// The audit event for refusing an act of `kind` under `token` with `error`:
/// [`HcpEvent::denied`], and, for a wrong-VID refusal
/// ([`HcpError::WrongClient`]), the grant the presented token was minted under
/// (review I1), so the person's chain names the grant whose token leaked as
/// well as who presented it. The refusal on the wire is unchanged: it is built
/// from `error` alone ([`HcpError::refusal`]), which carries no grant.
///
/// The grant is read again from the token's row: a wrong-VID refusal comes
/// only after the check found the token live, so the row is there unless the
/// grant ended in between, and then the event is recorded without it.
pub async fn denied_event(
    ctx: &HcpCtx<'_>,
    kind: HcpEventKind,
    token: &AccessToken,
    error: &HcpError,
) -> HcpEvent {
    let event = HcpEvent::denied(kind, error);
    if !matches!(error, HcpError::WrongClient) {
        return event;
    }
    match ctx.stores().token(&token.hash()).await {
        Ok(Some(row)) => event.with_grant(&row.grant_id),
        Ok(None) => event,
        Err(e) => {
            tracing::warn!(error = %e, "the leaked token's grant not read for its alert row");
            event
        }
    }
}

/// Whether `record` is revoked: tombstoned, or stored as anything but active.
async fn revoked(stores: &crate::HcpStores, record: &GrantRecord) -> Result<bool, HcpError> {
    Ok(stores.tombstone(&record.grant_id()).await?.is_some()
        || record.grant.status != grants_request::GrantStatus::Active)
}

/// When a token minted under `record` stops being honoured: the grant's
/// `expiresAt` (decision 21). A persistent grant has no `expiresAt`; its token
/// ends [`PERSISTENT_TOKEN_LIFETIME`] after minting (HCP 13.4), and the client
/// renews it (`hcp/grants/renew`).
pub(crate) fn token_ends_at(record: &GrantRecord, row: &TokenRecord) -> SystemTime {
    record.expires_at().unwrap_or_else(|| {
        crate::clock::add(row.minted_at, crate::policy::PERSISTENT_TOKEN_LIFETIME)
    })
}

/// Forget every token hash the check answers `hcp:invalidToken` for whatever
/// happens next (review I2): its grant is tombstoned or not active, past
/// `expiresAt` (a persistent grant's token past its own 24 hours), or not
/// stored at all. None of these can come back, so the row only grows the
/// keyspace; a forgotten token reads as unknown, which answers
/// `hcp:invalidToken` alike. Returns how many rows this pass removed. Run by
/// `vta-service`'s `operations::hcp::sweep_loop`, the one owner of the
/// removal.
pub async fn sweep_ended_tokens(
    stores: &crate::HcpStores,
    now: SystemTime,
) -> Result<usize, HcpError> {
    let mut removed = 0;
    for (key, row) in stores.token_rows().await? {
        let ended = match stores.grant(&row.grant_id).await? {
            None => true,
            Some(record) => revoked(stores, &record).await? || now >= token_ends_at(&record, &row),
        };
        if ended {
            stores.remove_token_row(&key).await?;
            removed += 1;
        }
    }
    // Management Client tokens end on their own clock (hcp.md §4.4).
    removed += crate::management::sweep_ended(stores, now).await?;
    Ok(removed)
}

/// The scoped categories a standing rule leaves (HCP 6.3): a named category
/// that is denied refuses the request; for a request naming none, the denied
/// ones drop out, and none left refuses it.
fn allowed(
    scoped: Vec<String>,
    demand: &CategoryDemand,
    denial: &Denial,
) -> Result<Vec<String>, HcpError> {
    let refused = || HcpError::OutsideGrant(OutsideGrantCause::StandingRule);
    match demand {
        CategoryDemand::Named(_) => {
            if scoped.iter().any(|c| denial.denies(c)) {
                return Err(refused());
            }
            Ok(scoped)
        }
        CategoryDemand::AnyGranted => {
            let left: Vec<String> = scoped.into_iter().filter(|c| !denial.denies(c)).collect();
            if left.is_empty() {
                return Err(refused());
            }
            Ok(left)
        }
    }
}

/// The categories `demand` may touch under `access`, or why it falls outside.
fn scope(
    access: &[grants_request::AccessDetail],
    demand: &Demand,
) -> Result<Vec<String>, HcpError> {
    let action = demand.action.to_string();
    let with_action: Vec<&grants_request::AccessDetail> = access
        .iter()
        .filter(|d| d.actions.iter().any(|a| a.to_string() == action))
        .collect();
    if with_action.is_empty() {
        return Err(HcpError::OutsideGrant(OutsideGrantCause::Action));
    }
    let usable: Vec<&grants_request::AccessDetail> = match &demand.purpose {
        None => with_action,
        Some(p) => with_action
            .into_iter()
            .filter(|d| d.purposes.iter().any(|g| &*g.code == p))
            .collect(),
    };
    if usable.is_empty() {
        return Err(HcpError::OutsideGrant(OutsideGrantCause::Purpose));
    }
    let covered = |c: &str| {
        usable
            .iter()
            .any(|d| d.categories.iter().any(|g| g.as_str() == c))
    };
    match &demand.categories {
        CategoryDemand::Named(named) => {
            if named.is_empty() || !named.iter().all(|c| covered(c)) {
                return Err(HcpError::OutsideGrant(OutsideGrantCause::Category));
            }
            Ok(named.clone())
        }
        CategoryDemand::AnyGranted => {
            let mut all: Vec<String> = Vec::new();
            for d in &usable {
                for c in &d.categories {
                    if !all.iter().any(|x| x == c.as_str()) {
                        all.push(c.to_string());
                    }
                }
            }
            Ok(all)
        }
    }
}
