//! What a caller must hold, besides the administrator role, to change a DID or
//! a key this VTA keeps.
//!
//! An entry's own capability list narrows its role (VTI-ACL-030), and its key
//! filter narrows that further (VTI-ACL-034). So these operations ask for more
//! than the role:
//!
//! | Change | Needs |
//! |---|---|
//! | a DID document takes in a key, a relationship or a controller the caller chose, a passkey included; a DID made with a document, a log or an imported key of the caller's; a DID template, whose document may list one | `key-export` and `key-mint` |
//! | any other change to a DID's document or keys, its deletion; a key imported or revoked; a context deleted or given another DID; a DID made with keys of this VTA alone. A context given an integration's DID, whose keys go to its holder, takes in a key | `key-mint` |
//!
//! A key the caller chose stands for the DID outside this VTA, as an exported
//! one does, and outlasts the caller's entry. An entry limited to named keys
//! has none of these: a change to a DID or a context is not one key's.
//!
//! This VTA's own DID is changed by an administrator of the whole VTA only, one
//! whose own entry is not narrowed at all where the change takes in a key, a
//! passkey, a relationship or a controller of the caller's choosing. The same
//! goes for the DID of the context this VTA records its identity under.
//!
//! Asked in the operation, so that every transport is asked, and of the entry as
//! it is stored now. The offline command line and the node's own steps have no
//! entry and are judged by their role alone
//! ([`AuthClaims::stands_without_entry`]).
//!
//! # A change that was approved
//!
//! A caller without the right may still carry out one change that approvers
//! were shown and agreed to (`trust_tasks::policy_gate`). Their approval confers
//! what the change needs, for that one dispatch, where each approver counted
//! [may confer it](may_confer): it holds the right itself, or was granted
//! approve authority there, which this VTA grants for a whole context and never
//! for a part of its capabilities. For this VTA's own DID the approver is an
//! administrator who could make the change, or has approve authority over all
//! contexts. The caller itself never counts, nor does an entry it made or could
//! write. An approver with approve authority alone counts only where its entry
//! and the caller's are independent (`operations::approver_independence`).
//!
//! `tests/it/admin_gate_census.rs` lists every operation that asks for the
//! administrator role, with what it asks besides.

use vti_common::acl::{AclEntry, ApproveScope, Capability, KeyScope, Role, get_acl_entry};
use vti_common::auth::session::now_epoch;

use super::approver_independence::Origin;
use crate::auth::{AuthClaims, standing};
use crate::error::AppError;
use crate::server::AppState;

/// What a change does with keys. Where that is not stated, the most.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    /// It takes in a key, or a use of one, that the caller chose.
    #[default]
    TakesIn,
    /// Anything else.
    Other,
}

impl Change {
    fn needs(self) -> &'static [(Capability, &'static str)] {
        const EXPORT: (Capability, &str) = (Capability::KeyExport, "key-export");
        const MINT: (Capability, &str) = (Capability::KeyMint, "key-mint");
        match self {
            Self::TakesIn => &[EXPORT, MINT],
            Self::Other => &[MINT],
        }
    }
}

/// What a planned change needs, for the approvers of it to be judged by.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Needs {
    pub(crate) change: Change,
    /// It changes this VTA's own DID.
    pub(crate) own: bool,
}

/// What `entry` lacks for `change`; `None` where it lacks nothing.
pub(crate) fn lacks(auth: &AuthClaims, entry: Option<&AclEntry>, change: Change) -> Option<String> {
    let missing: Vec<&str> = change
        .needs()
        .iter()
        .filter(|(cap, _)| !auth.holds(entry, *cap))
        .map(|(_, name)| *name)
        .collect();
    if !missing.is_empty() {
        return Some(format!("it does not carry {}", missing.join(" and ")));
    }
    if entry.is_some_and(|e| e.key_scope() != KeyScope::AllInScope) {
        return Some("it is limited to named keys".into());
    }
    None
}

/// Whether the approvers of this one dispatch conferred authority over `context`.
fn conferred(delegated: &[String], context: Option<&str>) -> bool {
    context.is_some_and(|c| {
        delegated
            .iter()
            .any(|d| vti_common::context_path::is_ancestor_or_self(d, c))
    })
}

/// What `entry` lacks to change this VTA's own DID; `None` where nothing.
fn lacks_for_own(auth: &AuthClaims, entry: Option<&AclEntry>, change: Change) -> Option<String> {
    if !auth.is_super_admin() {
        return Some("it is not an administrator of the whole VTA".into());
    }
    let whole = entry.is_some_and(super::subject_authority::is_not_narrowed);
    if change == Change::TakesIn && !whole {
        return Some("it is narrowed".into());
    }
    lacks(auth, entry, change)
}

/// This VTA's own DIDs, for what asks more of a caller there: the one it is
/// configured with, the one its key records are named for, and its own
/// context's. None for a caller judged by its role alone.
pub(crate) async fn own_dids(auth: &AuthClaims) -> Result<Vec<String>, AppError> {
    if auth.stands_without_entry() {
        return Ok(Vec::new());
    }
    own_here(&standing::here(auth)?).await
}

/// Whether `did` is one of [`own_dids`].
pub(crate) async fn is_own(auth: &AuthClaims, did: &str) -> Result<bool, AppError> {
    Ok(names(&own_dids(auth).await?, did))
}

fn names(own: &[String], did: &str) -> bool {
    own.iter()
        .any(|o| super::standing_documents::same_identity(o, did))
}

async fn own_here(here: &standing::Here) -> Result<Vec<String>, AppError> {
    let state = here.state();
    #[cfg(feature = "webvh")]
    let webvh_ks = Some(&state.webvh_ks);
    #[cfg(not(feature = "webvh"))]
    let webvh_ks = None;
    super::standing_documents::recorded_identity(here.vta_did(), &state.contexts_ks, webvh_ks).await
}

/// What `auth` lacks for what `needs` says, on its own entry alone.
async fn lacks_now(
    state: &AppState,
    auth: &AuthClaims,
    needs: Needs,
) -> Result<Option<String>, AppError> {
    let entry = get_acl_entry(&state.acl_ks, &auth.did).await.map_err(|e| {
        tracing::error!(error = %e, did = %auth.did, "a caller's entry could not be read; refused");
        AppError::Forbidden("this caller's access entry could not be read".into())
    })?;
    Ok(match needs.own {
        true => lacks_for_own(auth, entry.as_ref(), needs.change),
        false => lacks(auth, entry.as_ref(), needs.change),
    })
}

/// Refuse `what`, a change of the kind `change` to a key or to `did`, kept in
/// `context`, to a caller whose entry lacks what it needs. Asked besides the role and the
/// context, once the caller is known to reach what it names.
pub(crate) async fn require(
    auth: &AuthClaims,
    context: Option<&str>,
    did: Option<&str>,
    change: Change,
    what: &str,
) -> Result<(), AppError> {
    match refusal(auth, context, did, change, what).await? {
        Some(why) => Err(AppError::Forbidden(why)),
        None => Ok(()),
    }
}

/// [`require`], with the text of the refusal for an operation that answers in
/// an error of its own.
///
/// Outside a dispatch it is not known which store the caller's entry is in, and
/// the answer is an error.
pub(crate) async fn refusal(
    auth: &AuthClaims,
    context: Option<&str>,
    did: Option<&str>,
    change: Change,
    what: &str,
) -> Result<Option<String>, AppError> {
    if auth.stands_without_entry() {
        return Ok(None);
    }
    let here = standing::here(auth)?;
    if conferred(here.delegated(), context) {
        return Ok(None);
    }
    let own = match did {
        Some(did) => names(&own_here(&here).await?, did),
        None => false,
    };
    refusal_of(&here, auth, Needs { change, own }, what).await
}

async fn refusal_of(
    here: &standing::Here,
    auth: &AuthClaims,
    needs: Needs,
    what: &str,
) -> Result<Option<String>, AppError> {
    Ok(lacks_now(here.state(), auth, needs)
        .await?
        .map(|lacking| refused(auth, what, needs, &lacking)))
}

/// Refuse `what`, which gives `context` the DID `to` or a new one, to a caller
/// whose entry lacks what it needs: a context acts as its DID. This VTA's own
/// context acts as the VTA, also while it has no DID.
pub(crate) async fn require_context_did(
    auth: &AuthClaims,
    context: &vta_sdk::contexts::ContextRecord,
    to: Option<&str>,
    change: Change,
    what: &str,
) -> Result<(), AppError> {
    if auth.stands_without_entry() {
        return Ok(());
    }
    let here = standing::here(auth)?;
    if conferred(here.delegated(), Some(&context.id)) {
        return Ok(());
    }
    let recorded = own_here(&here).await?;
    let own = context.id == super::standing_documents::OWN_IDENTITY_CONTEXT
        || [context.did.as_deref(), to]
            .into_iter()
            .flatten()
            .any(|did| names(&recorded, did));
    match refusal_of(&here, auth, Needs { change, own }, what).await? {
        Some(why) => Err(AppError::Forbidden(why)),
        None => Ok(()),
    }
}

/// Whether `auth` holds what `needs` says on its own entry, for a plan: what an
/// approval conferred does not count.
#[cfg(feature = "webvh")]
pub(crate) async fn holds(auth: &AuthClaims, needs: Needs) -> Result<bool, AppError> {
    if auth.stands_without_entry() {
        return Ok(true);
    }
    let here = standing::here(auth)?;
    Ok(lacks_now(here.state(), auth, needs).await?.is_none())
}

fn refused(auth: &AuthClaims, what: &str, needs: Needs, lacking: &str) -> String {
    let Needs { change, own } = needs;
    if own {
        tracing::warn!(did = %auth.did, what, lacking, "refused: a change to this VTA's own DID");
        return format!(
            "{what} is not open to {}: {lacking}. This is the VTA's own DID: only an \
             administrator of the whole VTA whose entry carries key-mint changes it, and one \
             whose entry is not narrowed where the change takes in a key or a passkey. The \
             operator does either on the VTA's host",
            auth.did
        );
    }
    let needs: Vec<&str> = change.needs().iter().map(|(_, name)| *name).collect();
    tracing::warn!(did = %auth.did, what, lacking, "refused: a change to a DID or a key");
    format!(
        "{what} is not open to {}: {lacking}. It needs an administrator of the context whose \
         entry carries {} and is not limited to named keys. An administrator who may grant them \
         does it with `pnm acl update {} --capabilities <its list>,{}`",
        auth.did,
        needs.join(" and "),
        auth.did,
        needs.join(","),
    )
}

/// The administrators whose own entry leaves them unable to change a DID or a
/// key, by name. An entry of an agent, or one that expired, is one of them too:
/// it is for whoever reads the list to say which were meant so.
pub(crate) async fn limited_administrators(
    acl_ks: &vti_common::store::KeyspaceHandle,
) -> Result<Vec<String>, AppError> {
    Ok(vti_common::acl::list_acl_entries(acl_ks)
        .await?
        .into_iter()
        .filter(|entry| entry.role == Role::Admin)
        .filter(|entry| {
            let claims = AuthClaims {
                did: entry.did.clone(),
                role: Role::Admin,
                ..Default::default()
            };
            lacks(&claims, Some(entry), Change::Other).is_some()
        })
        .map(|entry| entry.did)
        .collect())
}

/// Say at start which administrators may change no DID or key, since that was
/// the role's alone before. A failure to read the entries is logged, and the
/// start goes on.
#[cfg(any(feature = "rest", feature = "didcomm"))]
pub(crate) async fn note_limited_administrators(acl_ks: &vti_common::store::KeyspaceHandle) {
    match limited_administrators(acl_ks).await {
        Ok(found) if found.is_empty() => {}
        Ok(found) => tracing::warn!(
            entries = found.len(),
            administrators = ?found.iter().take(20).collect::<Vec<_>>(),
            "these administrators' entries do not carry key-mint, or are limited to named keys, \
             so they change no DID, key or context's DID. If one should, an administrator adds \
             it: `pnm acl update <did> --capabilities <its list>,key-mint` (and key-export for a \
             key or a passkey of its own)"
        ),
        Err(e) => tracing::warn!(error = %e, "the administrators' entries could not be read"),
    }
}

/// Whether the approver whose stored entry is `entry` may confer what `needs`
/// says over `context` on `requester` (see the module documentation).
pub(crate) async fn may_confer(
    state: &AppState,
    requester: &AuthClaims,
    entry: &AclEntry,
    context: &str,
    needs: Needs,
) -> Result<bool, AppError> {
    let of_requester = |did: &str| super::standing_documents::same_identity(did, &requester.did);
    if of_requester(&entry.did)
        || of_requester(&entry.created_by)
        || super::acl::caller_could_write(&state.acl_ks, requester, entry).await?
        || !vti_common::acl::entry_stands(&state.acl_ks, entry, now_epoch()).await
    {
        return Ok(false);
    }
    let holds = |e: &AclEntry| {
        let claims = super::acl::claims_of(e);
        let lacking = match needs.own {
            true => lacks_for_own(&claims, Some(e), needs.change),
            false => lacks(&claims, Some(e), needs.change),
        };
        claims.role == Role::Admin && claims.has_context_access(context) && lacking.is_none()
    };
    let made = Origin::of(&state.acl_ks, entry, holds).await?;
    if made.has(&requester.did) {
        return Ok(false);
    }
    if holds(entry) {
        return Ok(true);
    }
    let granted = match needs.own {
        true => entry.approve_scope == ApproveScope::All,
        false => entry.approve_scope.covers(context),
    };
    if !granted {
        return Ok(false);
    }
    // It has approve authority alone, so it decides for somebody else only.
    let Some(asking) = get_acl_entry(&state.acl_ks, &requester.did).await? else {
        return Ok(false);
    };
    let approver = super::acl::claims_of(entry);
    if super::acl::caller_could_write(&state.acl_ks, &approver, &asking).await? {
        return Ok(false);
    }
    let asked_by = Origin::of(&state.acl_ks, &asking, holds).await?;
    Ok(made.is_independent_of(&asked_by, holds))
}
