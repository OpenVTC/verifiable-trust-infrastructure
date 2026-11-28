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
use crate::error::HcpError;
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
    let _ = (ctx, token, demand);
    todo!("A2 phase 2: the seven steps in this module's docs")
}
