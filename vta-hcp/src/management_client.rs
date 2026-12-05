//! Which Management Client a grant request is put to:
//! `hcp/management-client/{get,set}` (the suite's question 74; hcp.md §4.4).
//!
//! The spine owns who the candidates are (its ACL: the admins unrestricted in
//! scope, unexpired) and the configured `[hcp] management_client`; this module
//! owns the choice among them and the stored value.
//!
//! # Choosing (the suite's `hcp/management-client/set`, "Choosing the Management Client")
//!
//! 1. `config`: the configured DID, whatever was set.
//! 2. `store`: the DID last set through `hcp/management-client/set`, while it
//!    is still a candidate.
//! 3. `soleAdmin`: otherwise the only candidate.
//! 4. `none`: no candidate, or several and none set. Never the oldest, the
//!    last seen or any other pick among several.
//!
//! A stored DID that is no longer a candidate is not used; [`resolve`] hands
//! it back as [`Resolution::stale`] so a mutating caller can drop it
//! ([`drop_stale`]), and so it cannot return if the DID is made an admin
//! again. A read (`hcp/management-client/get`) leaves it in place: the task
//! changes nothing.
//!
//! # Setting ("Setting and replacing")
//!
//! [`set`] applies the rules in the specification's order: configured →
//! `fixedByProvider`; not a candidate → `notEligible`; the same DID in effect
//! from the store → unchanged; a different one → `alreadySet` unless the
//! request asks to `replace` and its issuer is that Management Client; else
//! the DID is recorded (compare-and-set) with the signed request, after an
//! audit row that must land (VTI-AUD-003).

use chrono::Utc;
use serde_json::Value;

use crate::ctx::{HcpCtx, Vid};
use crate::error::HcpError;
use crate::model::ManagementClientRecord;
use crate::store::{HcpStores, Read};

/// The audit action of a set or replacement. Not an `hcp.*` action: HCP 8.1
/// defines no such event, and the HCP read index projects only those.
pub const SET_ACTION: &str = "management_client.set";

/// How many times a compare-and-set is retried against a concurrent set.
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

/// The Management Client in effect.
#[derive(Debug)]
#[non_exhaustive]
pub struct Resolution {
    /// Its DID; `None` for [`Source::None`].
    pub did: Option<Vid>,
    /// Where it comes from.
    pub source: Source,
    /// Why there is none, for [`Source::None`].
    pub unresolved: Option<Unresolved>,
    /// A stored DID that is no longer a candidate, as read.
    pub stale: Option<Read<ManagementClientRecord>>,
}

impl Resolution {
    /// The DID, or the refusal a grant request gets without one.
    pub fn require(&self) -> Result<&Vid, HcpError> {
        match (&self.did, self.unresolved) {
            (Some(did), _) => Ok(did),
            (None, Some(why)) => Err(why.refusal()),
            (None, None) => Err(Unresolved::NoCandidate.refusal()),
        }
    }
}

/// Choose the Management Client in effect from `configured` (`[hcp]
/// management_client`), the stored value and `candidates` (the admins
/// unrestricted in scope, unexpired).
pub async fn resolve(
    stores: &HcpStores,
    configured: Option<&str>,
    candidates: &[Vid],
) -> Result<Resolution, HcpError> {
    if let Some(did) = configured {
        return Ok(Resolution {
            did: Some(Vid::new(did)),
            source: Source::Config,
            unresolved: None,
            stale: None,
        });
    }
    let stored = stores.management_client_for_update().await?;
    let mut stale = None;
    if let Some(read) = stored {
        if candidates.contains(&read.record.did) {
            return Ok(Resolution {
                did: Some(read.record.did.clone()),
                source: Source::Store,
                unresolved: None,
                stale: None,
            });
        }
        stale = Some(read);
    }
    Ok(match candidates {
        [only] => Resolution {
            did: Some(only.clone()),
            source: Source::SoleAdmin,
            unresolved: None,
            stale,
        },
        [] => Resolution {
            did: None,
            source: Source::None,
            unresolved: Some(Unresolved::NoCandidate),
            stale,
        },
        _ => Resolution {
            did: None,
            source: Source::None,
            unresolved: Some(Unresolved::Ambiguous),
            stale,
        },
    })
}

/// Drop a stored Management Client that is no longer a candidate, if it is
/// still as read. Best effort: a failure leaves it ignored, as before.
pub async fn drop_stale(stores: &HcpStores, resolution: &Resolution) {
    let Some(read) = &resolution.stale else {
        return;
    };
    match stores.clear_management_client(read).await {
        Ok(true) => tracing::info!(
            did = %read.record.did,
            "the stored HCP Management Client is no longer an unrestricted admin; dropped"
        ),
        Ok(false) => {}
        Err(e) => tracing::warn!(error = %e, "a stale HCP Management Client was not dropped"),
    }
}

/// What a successful `hcp/management-client/set` did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SetOutcome {
    /// The Management Client in effect now, from the store.
    pub did: Vid,
    /// The one it replaced, for a replacement.
    pub previous: Option<Vid>,
    /// Whether anything was recorded (`false` for a same-value set).
    pub changed: bool,
}

impl SetOutcome {
    /// The `hcp/management-client/set/0.1` response.
    pub fn into_response(self) -> Result<crate::wire::management_client_set::Response, HcpError> {
        let mut response = serde_json::json!({
            "managementClient": self.did.as_str(),
            "source": "store",
        });
        if let Some(previous) = &self.previous {
            response["previous"] = serde_json::json!(previous.as_str());
        }
        serde_json::from_value(response)
            .map_err(|e| HcpError::Internal(format!("management-client set response: {e}")))
    }
}

/// `hcp/management-client/set`: name `did` the Management Client, for the
/// issuer the spine authenticated as an admin unrestricted in scope
/// (`ctx.origin().proven_issuer()`), with `candidates` and `configured` as
/// [`resolve`] takes them. `request` is the signed document, kept with the
/// value.
pub async fn set(
    ctx: &HcpCtx<'_>,
    configured: Option<&str>,
    candidates: &[Vid],
    did: &Vid,
    replace: bool,
    request: &Value,
) -> Result<SetOutcome, HcpError> {
    // Rule 4: the configuration wins, and nothing is recorded.
    if let Some(current) = configured {
        return Err(HcpError::ManagementClientFixed {
            current: Vid::new(current),
        });
    }
    // Rule 5, before rules 1 to 3.
    if !candidates.contains(did) {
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
        // A stored value that is no longer a candidate is not in effect: the
        // set is a first set, over it.
        let current = read
            .as_ref()
            .filter(|r| candidates.contains(&r.record.did))
            .map(|r| r.record.did.clone());
        let previous = match &current {
            // Rule 2: unchanged; `replace` is ignored.
            Some(current) if current == did => {
                return Ok(SetOutcome {
                    did: did.clone(),
                    previous: None,
                    changed: false,
                });
            }
            // Rule 3: only the current Management Client replaces itself.
            Some(current) if replace && *current == issuer => Some(current.clone()),
            Some(current) => {
                return Err(HcpError::ManagementClientAlreadySet {
                    current: current.clone(),
                });
            }
            // Rule 1.
            None => None,
        };
        audit(ctx, &issuer, did, previous.as_ref()).await?;
        let record =
            ManagementClientRecord::new(did.clone(), issuer.clone(), Utc::now(), request.clone());
        if stores.set_management_client(read.as_ref(), &record).await? {
            return Ok(SetOutcome {
                did: did.clone(),
                previous,
                changed: true,
            });
        }
    }
    Err(HcpError::Internal(
        "the HCP Management Client kept changing under a set".into(),
    ))
}

/// The audit row of a set or replacement, which must land before the value
/// is recorded (VTI-AUD-003). It names the administrators involved, DIDs the
/// VTA already knows as its own admins, and nothing else.
async fn audit(
    ctx: &HcpCtx<'_>,
    issuer: &Vid,
    did: &Vid,
    previous: Option<&Vid>,
) -> Result<(), HcpError> {
    let detail = serde_json::json!({
        "managementClient": did.as_str(),
        "previous": previous.map(Vid::as_str),
        "documentId": ctx.origin().document_id(),
    })
    .to_string();
    vta_audit::record_with_detail(
        ctx.audit(),
        SET_ACTION,
        issuer.as_str(),
        Some(did.as_str()),
        if previous.is_some() {
            "replaced"
        } else {
            "set"
        },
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
