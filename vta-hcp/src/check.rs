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
//!
//! Steps 2–5 come before 6 on purpose, and match the suite: a dead token is
//! `hcp:invalidToken` whoever presents it, so only a live token can tell its
//! presenter that it is live, which is the suite's rule today (question 49).
//!
//! A [`VerifiedGrant`] has private fields and no public constructor, so a
//! handler that takes one cannot be reached without the check, and the check
//! cannot be skipped by building one by hand, in this crate or outside it.

use chrono::{DateTime, Utc};

use crate::ctx::{HcpCtx, Vid};
use crate::error::{HcpError, InvalidTokenCause, OutsideGrantCause};
use crate::model::{GrantId, GrantRecord};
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
///         checked_at: chrono::Utc::now(),
///     }
/// }
/// ```
#[derive(Debug)]
pub struct VerifiedGrant {
    record: GrantRecord,
    client: Vid,
    categories: Vec<String>,
    purpose: Option<String>,
    checked_at: DateTime<Utc>,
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
    pub fn expires_at(&self) -> Option<DateTime<Utc>> {
        self.record.expires_at()
    }

    /// The instant the check ran at (the request's `now`).
    #[must_use]
    pub fn checked_at(&self) -> DateTime<Utc> {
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

    // 4. Tombstone (HCP 6.2.2), and a grant stored as anything but active.
    if stores.tombstone(&row.grant_id).await?.is_some()
        || record.grant.status != grants_request::GrantStatus::Active
    {
        return Err(HcpError::InvalidToken(InvalidTokenCause::Revoked));
    }

    // 5. Expiry. A persistent grant (none in V0) has no `expiresAt`; its
    //    token still ends within 24 hours of minting (HCP 13.4).
    let deadline = record
        .expires_at()
        .unwrap_or_else(|| row.minted_at + chrono::Duration::hours(24));
    if now >= deadline {
        return Err(HcpError::InvalidToken(InvalidTokenCause::Expired));
    }

    // 6. Binding: client == sender == proven issuer (questions 22, 49).
    if origin.sender() != &record.client || issuer != &record.client {
        return Err(HcpError::WrongClient);
    }

    // 7. Scope (HCP 5.2.1, 6.1.5.2).
    let categories = scope(&record.grant.access, demand)?;
    Ok(VerifiedGrant {
        client: record.client.clone(),
        record,
        categories,
        purpose: demand.purpose.clone(),
        checked_at: now,
    })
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
            .filter(|d| d.purposes.iter().any(|g| &g.code.0 == p))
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
