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

/// Whether `entry`, an administrator's as it is stored, may vouch for another
/// one: it holds the rights that every change to a DID needs.
pub(crate) fn may_vouch(entry: &AclEntry) -> bool {
    let claims = super::acl::claims_of(entry);
    entry.role == Role::Admin && lacks(&claims, Some(entry), Change::TakesIn).is_none()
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
#[cfg_attr(not(feature = "webvh"), allow(dead_code))]
pub(crate) async fn is_own(auth: &AuthClaims, did: &str) -> Result<bool, AppError> {
    Ok(names(&own_dids(auth).await?, did))
}

fn names(own: &[String], did: &str) -> bool {
    own.iter()
        .any(|o| super::standing_documents::same_subject(o, did))
}

async fn own_here(here: &standing::Here) -> Result<Vec<String>, AppError> {
    recorded(here.state(), here.vta_did()).await
}

/// Whether `did` is one of this VTA's own, whoever asks.
pub(crate) async fn is_of_this_vta(state: &AppState, did: &str) -> Result<bool, AppError> {
    let vta_did = state.config.read().await.vta_did.clone();
    Ok(names(&recorded(state, vta_did.as_deref()).await?, did))
}

async fn recorded(state: &AppState, vta_did: Option<&str>) -> Result<Vec<String>, AppError> {
    #[cfg(feature = "webvh")]
    let webvh_ks = Some(&state.webvh_ks);
    #[cfg(not(feature = "webvh"))]
    let webvh_ks = None;
    super::standing_documents::recorded_identity(vta_did, &state.contexts_ks, webvh_ks).await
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
    if auth.stands_without_entry() || did.is_some_and(standing::under_way) {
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

/// The administrators that may do less than their role alone allowed before, in
/// the order of their entries, each with what it is refused now. One whose entry
/// has expired does nothing anyway and is left out.
#[cfg(any(feature = "rest", feature = "didcomm"))]
pub(crate) async fn limited_administrators(
    state: &AppState,
) -> Result<Vec<(String, String)>, AppError> {
    let vta_did = state.config.read().await.vta_did.clone();
    let own = recorded(state, vta_did.as_deref()).await?;
    let own_contexts = contexts_of(state, &own).await?;
    let now = now_epoch();
    let mut found = Vec::new();
    for entry in vti_common::acl::list_acl_entries(&state.acl_ks).await? {
        if entry.role == Role::Admin
            && vti_common::acl::entry_stands(&state.acl_ks, &entry, now).await
            && let Some(refused) = refused_now(&entry, !own.is_empty(), &own_contexts)
        {
            found.push((entry.did, refused));
        }
    }
    Ok(found)
}

/// The contexts `own`, this VTA's own DIDs, are kept in: the one it records its
/// identity under, those that act as one, and those its keys are in.
#[cfg(any(feature = "rest", feature = "didcomm"))]
async fn contexts_of(state: &AppState, own: &[String]) -> Result<Vec<String>, AppError> {
    let mut out: Vec<String> = crate::contexts::list_contexts(&state.contexts_ks)
        .await?
        .into_iter()
        .filter(|c| {
            c.id == super::standing_documents::OWN_IDENTITY_CONTEXT
                || c.did.as_deref().is_some_and(|did| names(own, did))
        })
        .map(|c| c.id)
        .collect();
    for (_, row) in state
        .keys_ks
        .prefix_iter_raw(crate::keys::store_key(""))
        .await?
    {
        let Ok(key) = serde_json::from_slice::<vta_sdk::keys::KeyRecord>(&row) else {
            continue;
        };
        if names(own, super::standing_documents::bare(&key.key_id)) {
            out.extend(key.context_id);
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// What the administrator `entry` is refused now, in a few words; `None` where
/// it keeps all its role allowed. `has_own` says that this VTA has a DID, and
/// `own_contexts` where that is kept.
#[cfg(any(feature = "rest", feature = "didcomm"))]
fn refused_now(entry: &AclEntry, has_own: bool, own_contexts: &[String]) -> Option<String> {
    let claims = super::acl::claims_of(entry);
    let any_change = lacks(&claims, Some(entry), Change::Other).is_some();
    let own_key = lacks(&claims, Some(entry), Change::TakesIn).is_some();
    let approves_all = match claims.is_super_admin() {
        true => entry.approve_scope == ApproveScope::All,
        false => entry
            .allowed_contexts
            .iter()
            .all(|c| entry.approve_scope.covers(c)),
    };
    let mut refused = Vec::new();
    if any_change {
        refused.push(
            "every change to a DID or its keys, a key import or revocation, a context's DID or \
             deletion",
        );
    } else if own_key {
        refused.push("a key or passkey of its own in a DID, a context's DID template");
    }
    if own_key && !approves_all {
        refused.push("giving approve authority it does not have");
    }
    let all_of_it = claims.is_super_admin();
    if has_own
        && (all_of_it || own_contexts.iter().any(|c| claims.has_context_access(c)))
        && !(all_of_it && super::subject_authority::is_not_narrowed(entry))
    {
        if !all_of_it && !any_change {
            refused.push("every change to this VTA's own DID");
        } else if all_of_it && !own_key {
            refused.push("a key or passkey of its own in this VTA's own DID");
        }
        if claims.holds(Some(entry), Capability::KeyExport) {
            refused.push("export of this VTA's own private keys");
        }
    }
    if all_of_it && !super::subject_authority::is_not_narrowed(entry) {
        refused.push("a new root seed");
    }
    (!refused.is_empty()).then(|| refused.join("; "))
}

/// Say at every start which administrators may do less than their role alone
/// allowed before, a line for each. A failure to read the entries is logged, and
/// the start goes on.
#[cfg(any(feature = "rest", feature = "didcomm"))]
pub(crate) async fn note_limited_administrators(state: &AppState) {
    let found = match limited_administrators(state).await {
        Ok(found) => found,
        Err(e) => {
            tracing::warn!(error = %e, "the administrators' entries could not be read");
            return;
        }
    };
    if found.is_empty() {
        return;
    }
    tracing::warn!(
        entries = found.len(),
        "administrators whose entry allows less than their role did before; one line for each \
         follows. If one should do more, an administrator who holds the right adds it: \
         `pnm acl update <did> --capabilities <its list>,key-mint` (and key-export for a key or a \
         passkey of its own). This VTA's own DID takes an administrator of the whole VTA"
    );
    for (administrator, refused) in found {
        tracing::warn!(?administrator, refused, "refused to this administrator now");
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
    let of_requester = |did: &str| super::standing_documents::same_subject(did, &requester.did);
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

#[cfg(all(test, any(feature = "rest", feature = "didcomm")))]
mod tests {
    use super::*;

    const CTX: &str = "team";
    const OWN: &str = "vta-home";

    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Each entry is listed with what it is refused, and one that keeps all its
    /// role allowed is not listed.
    #[tokio::test]
    async fn the_start_names_each_administrator_with_what_it_is_refused() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let own = state.config.read().await.vta_did.clone().unwrap();
        for (id, did) in [(CTX, None), (OWN, Some(own))] {
            let mut context = crate::contexts::create_context(&state.contexts_ks, id, id)
                .await
                .unwrap();
            context.did = did;
            crate::contexts::store_context(&state.contexts_ks, &context)
                .await
                .unwrap();
        }
        let admin = |context: Option<&str>, rights: &[Capability]| {
            AclEntry::new("", Role::Admin, "test")
                .with_contexts(context.map(str::to_string).into_iter().collect())
                .with_capabilities(rights.to_vec())
        };
        let approving = |mut entry: AclEntry, scope: ApproveScope| {
            entry.approve_scope = scope;
            entry
        };
        let of_team = || ApproveScope::Contexts(vec![CTX.into()]);
        const MINT: &[Capability] = &[Capability::KeyMint];
        const BOTH: &[Capability] = &[Capability::KeyMint, Capability::KeyExport];
        let mut expiring = admin(None, &[]);
        expiring.expires_at = Some(now_epoch() + 3600);
        let mut expired = admin(Some(CTX), MINT);
        expired.expires_at = Some(1);
        let mut one_key = approving(admin(Some(CTX), &[]), of_team());
        one_key.allowed_keys = Some(["k".to_string()].into());
        let every = "every change to a DID or its keys, a key import or revocation, a context's \
                     DID or deletion";
        let key = "a key or passkey of its own in a DID, a context's DID template";
        let approve = "giving approve authority it does not have";
        let own_every = "every change to this VTA's own DID";
        let own_key = "a key or passkey of its own in this VTA's own DID";
        let own_export = "export of this VTA's own private keys";
        let seed = "a new root seed";
        let mut wanted = std::collections::BTreeMap::new();
        for (n, (mut entry, refused)) in [
            (admin(None, &[]), vec![]),
            (admin(Some(CTX), &[]), vec![]),
            (admin(Some(CTX), BOTH), vec![]),
            (expired, vec![]),
            (
                AclEntry::new("", Role::Reader, "test").with_contexts(vec![CTX.into()]),
                vec![],
            ),
            (
                admin(Some(CTX), &[Capability::RoomPresent]),
                vec![every, approve],
            ),
            (one_key, vec![every]),
            (admin(Some(CTX), MINT), vec![key, approve]),
            (approving(admin(Some(CTX), MINT), of_team()), vec![key]),
            (admin(Some(OWN), &[]), vec![own_every, own_export]),
            (admin(Some(OWN), MINT), vec![key, approve, own_every]),
            (admin(None, MINT), vec![key, approve, seed]),
            (admin(None, BOTH), vec![own_key, own_export, seed]),
            (expiring, vec![own_key, own_export, seed]),
        ]
        .into_iter()
        .enumerate()
        {
            entry.did = format!("did:example:{n}");
            vti_common::acl::store_acl_entry(&state.acl_ks, &entry)
                .await
                .unwrap();
            if !refused.is_empty() {
                wanted.insert(entry.did, refused.join("; "));
            }
        }
        let found = limited_administrators(&state).await.unwrap();
        let found = found
            .into_iter()
            .filter(|(did, _)| did.starts_with("did:example:"))
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(found, wanted);

        // One line for each in the log, with both.
        let log = Captured::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        note_limited_administrators(&state).await;
        drop(guard);
        let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        for (did, refused) in &wanted {
            let lines: Vec<_> = log
                .lines()
                .filter(|l| l.contains(&format!("\"{did}\"")))
                .collect();
            assert_eq!(lines.len(), 1, "{did}: {log}");
            assert!(lines[0].contains(refused.as_str()), "{log}");
        }

        // Its keys say where the DID is kept too.
        let mut context = crate::contexts::get_context(&state.contexts_ks, OWN)
            .await
            .unwrap()
            .unwrap();
        let own = context.did.take().unwrap();
        crate::contexts::store_context(&state.contexts_ks, &context)
            .await
            .unwrap();
        assert!(
            !contexts_of(&state, std::slice::from_ref(&own))
                .await
                .unwrap()
                .contains(&OWN.into())
        );
        let row = serde_json::json!({
            "key_id": format!("{own}#key-9"), "derivation_path": "m/9", "key_type": "ed25519",
            "status": "active", "public_key": "z6Mk", "label": null, "context_id": OWN,
            "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
        });
        let record: vta_sdk::keys::KeyRecord = serde_json::from_value(row).unwrap();
        state
            .keys_ks
            .insert(crate::keys::store_key(&record.key_id), &record)
            .await
            .unwrap();
        assert!(
            contexts_of(&state, &[own])
                .await
                .unwrap()
                .contains(&OWN.into())
        );
    }
}
