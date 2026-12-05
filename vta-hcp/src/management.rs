//! Management Client tokens (hcp.md §4.4, "Management tokens"; task H0).
//!
//! HCP gives governance, and naming an entry by its `id`, to a Management
//! Client acting "under credentials the Authorizing Principal obtained by
//! authenticating for that purpose" (HCP 3.2.3); "the capacity is a property
//! of the credentials presented, not of the software". Over HCP's HTTP
//! Binding that credential is a Bearer token (HCP 9.3); the suite carries it
//! unchanged in `accessToken`, which is REQUIRED on `hcp/entries/{get,revise,
//! withdraw}` and OPTIONAL on governance requests and `hcp/entries/create`
//! (question 56).
//!
//! Requirements:
//!
//! - **Opaque and hashed**, as a grant token is (hcp.md §11 decision 5): 256
//!   bits from [`AccessToken::mint`], only its SHA-256 stored, in
//!   `hcp_tokens` under `mgmt:` (excluded from backup, so never restored).
//! - **Minted only for the Management Client**: [`issue`] takes a
//!   [`ManagementAuthority`], which the spine builds only for the enrolled
//!   admin DID, proven.
//! - **Bound to its holder** (the suite's questions 22, 53): honoured only
//!   where the transport sender and the proven `issuer` are the DID it was
//!   minted for; another VID gets `permissionDenied`, as a wrong-VID grant
//!   token does, whatever the token's state (question 49).
//! - **Short-lived**: [`crate::policy::MANAGEMENT_TOKEN_LIFETIME`]; an expired
//!   one answers `hcp:invalidToken`, and the sweep forgets it
//!   ([`sweep_ended`]).
//! - **Only while its holder manages**: a token minted for a DID that is no
//!   longer the enrolled Management Client is `permissionDenied`.
//! - **Never a Context Client's credential, and the reverse** (HCP 6.1.9): a
//!   grant token is never found here, so [`authority`] answers `None` for it
//!   and the caller goes on to the per-request check; a governance task
//!   refuses it.
//!
//! The suite defines no task that issues a Management Client token ("no HCP
//! operation issues a Management Client token", question 56), so [`issue`]
//! is not reachable over the wire yet; see hcp.md §12.

use chrono::{DateTime, Utc};

use crate::ctx::{HcpCtx, ManagementAuthority};
use crate::error::{HcpError, InvalidTokenCause, NotPermittedCause};
use crate::model::ManagementTokenRecord;
use crate::token::AccessToken;

/// A freshly minted Management Client token, for the one response that hands
/// it out.
#[derive(Debug)]
pub struct IssuedManagementToken {
    /// The token. Its plaintext leaves only through [`AccessToken::expose`].
    pub token: AccessToken,
    /// When it stops being honoured.
    pub expires_at: DateTime<Utc>,
}

/// Mint a Management Client token for `by`, storing only its hash.
pub async fn issue(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
) -> Result<IssuedManagementToken, HcpError> {
    let now = ctx.now();
    let lifetime = chrono::Duration::from_std(crate::policy::MANAGEMENT_TOKEN_LIFETIME)
        .map_err(|e| HcpError::Internal(format!("management token lifetime: {e}")))?;
    let expires_at = now + lifetime;
    let token = AccessToken::mint();
    ctx.stores()
        .insert_management_token(
            &token.hash(),
            &ManagementTokenRecord {
                management_client: by.admin().clone(),
                minted_at: now,
                expires_at,
            },
        )
        .await?;
    tracing::info!(
        management_client = %by.admin(),
        %expires_at,
        "hcp management token issued"
    );
    Ok(IssuedManagementToken { token, expires_at })
}

/// The Management Client `token` makes the requester, if it is a Management
/// Client token at all.
///
/// - `Ok(None)`: not a Management Client token (a grant token, or unknown);
///   the caller goes on as it would without this check.
/// - `Ok(Some(_))`: live, sent and proven by the DID it was minted for, which
///   is a key on `enrolled` (the Management Client list the spine resolved).
///
/// Checked in the per-request check's order (`crate::check`): proof, token,
/// binding, expiry, then the holder's standing.
pub async fn authority(
    ctx: &HcpCtx<'_>,
    token: &AccessToken,
    enrolled: Option<&crate::management_client::Enrolled>,
) -> Result<Option<ManagementAuthority>, HcpError> {
    let Some(row) = ctx.stores().management_token(&token.hash()).await? else {
        return Ok(None);
    };
    let origin = ctx.origin();
    // Proof (question 53).
    let Some(issuer) = origin.proven_issuer() else {
        return Err(HcpError::ProofRequired);
    };
    // Binding before expiry, as for a grant token (question 49).
    if origin.sender() != &row.management_client || issuer != &row.management_client {
        return Err(HcpError::WrongClient);
    }
    if ctx.now() >= row.expires_at {
        return Err(HcpError::InvalidToken(InvalidTokenCause::Expired));
    }
    // Minted for a key no longer on the list (or nobody manages): refused as
    // any other non-Management Client is.
    let Some(enrolled) = enrolled.filter(|e| e.listed.contains(&row.management_client)) else {
        return Err(HcpError::NotPermitted(
            NotPermittedCause::NotManagementClient,
        ));
    };
    Ok(Some(ManagementAuthority::from_management_token(
        row.management_client,
        enrolled.person.clone(),
    )))
}

/// Forget every Management Client token past its `expiresAt`. Returns how
/// many rows this pass removed. Run beside [`crate::check::sweep_ended_tokens`].
pub async fn sweep_ended(stores: &crate::HcpStores, now: DateTime<Utc>) -> Result<usize, HcpError> {
    let mut removed = 0;
    for (key, row) in stores.management_token_rows().await? {
        if now >= row.expires_at {
            stores.remove_token_row(&key).await?;
            removed += 1;
        }
    }
    Ok(removed)
}
