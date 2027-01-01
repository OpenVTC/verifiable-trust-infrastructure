//! A caller's authority at the moment it is used.
//!
//! A caller is authenticated when its request starts: on the headers over
//! HTTPS, on arrival over DIDComm and TSP. Its body and the DID
//! document of its proof are read after that, and its entry can change
//! meanwhile. So the claims a handler gets are read again just before it runs
//! ([`reread`]), and an access control entry is written only by a caller whose
//! own entry still says what its claims do ([`require_unchanged`]). A step that
//! waits for another host and then acts (hands out a secret, signs, sends,
//! stores, publishes) asks once more ([`recheck`]). An answer to a task that
//! only reads is asked about in one place, the dispatcher, just before it leaves
//! ([`before_answer`]).
//!
//! Work the node does on its own has no caller to ask about. It says so in its
//! claims (`operations::internal_authority`). A task spawned from a handler does
//! not, and [`recheck`] refuses on it unless it was given the handler's
//! dispatch with [`carry`].
//! VTI-ACL-001, VTI-ACL-004.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use vti_common::acl::{AclEntry, get_acl_entry};
use vti_common::auth::session::{SessionState, get_session};

use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::server::AppState;
use crate::trust_tasks::same_act::{self, Seen};

/// Where a dispatch's claims came from, and so how they are read again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClaimsSource {
    /// A bearer token: the subject's entry, and the session the token names.
    Bearer,
    /// The proven sender of a DIDComm or TSP message that holds an entry.
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    Sender,
    /// No entry stands behind them: an anonymous or counterparty claim, which
    /// reaches nothing. Used as given.
    Unbacked,
}

/// `auth` as it stands now. `Unauthorized` when a bearer's entry or session is
/// gone, so that its client signs in again as it does for any request that
/// starts later; `Forbidden` for a DIDComm or TSP sender.
pub(crate) async fn reread(
    state: &AppState,
    source: ClaimsSource,
    auth: &AuthClaims,
) -> Result<AuthClaims, AppError> {
    match source {
        ClaimsSource::Unbacked => Ok(auth.clone()),
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        ClaimsSource::Sender => {
            crate::messaging::auth::auth_from_did(&auth.did, &state.acl_ks, &state.sessions_ks)
                .await
        }
        ClaimsSource::Bearer => {
            // Not the token's `jti` pin: a refresh while the request is under
            // way supersedes the token without withdrawing anything.
            let session = get_session(&state.sessions_ks, &auth.session_id)
                .await?
                .filter(|s| s.state == SessionState::Authenticated && s.did == auth.did);
            let Some(session) = session else {
                tracing::warn!(did = %auth.did, "request refused: its session ended while it was under way");
                return Err(AppError::Unauthorized("access withdrawn".into()));
            };
            // An assurance level the session has lost since counts as lost; one
            // it has gained is the next token's.
            let lowered = !session.acr.is_empty() && session.acr < auth.acr;
            let (acr, amr) = if lowered {
                (session.acr, session.amr)
            } else {
                (auth.acr.clone(), auth.amr.clone())
            };
            match super::backend::current_authority(&state.acl_ks, &auth.did).await {
                Ok((role, allowed_contexts)) => Ok(AuthClaims {
                    role,
                    allowed_contexts,
                    acr,
                    amr,
                    ..auth.clone()
                }),
                Err(AppError::Forbidden(reason) | AppError::Unauthorized(reason)) => {
                    tracing::warn!(did = %auth.did, %reason, "request refused: its caller has no access now");
                    Err(AppError::Unauthorized("access withdrawn".into()))
                }
                Err(e) => Err(e),
            }
        }
    }
}

/// What the claims given to a handler rest on.
#[derive(Clone)]
struct Dispatch {
    state: Arc<AppState>,
    source: ClaimsSource,
    /// The claims the handler was given.
    auth: AuthClaims,
    /// The contexts a consumed consent grant conferred on this dispatch alone.
    delegated: Vec<String>,
    /// The DID this VTA is configured with. Read as the dispatch starts: a
    /// handler may hold the configuration while its operation asks.
    vta_did: Option<String>,
    /// What the caller's entry gave it as the dispatch started ([`given_by`]);
    /// `None` where no entry stands behind the claims, or none could be read.
    given: Option<String>,
    /// Whether [`recheck`] has refused in this dispatch.
    refused: Arc<AtomicBool>,
    /// What the gate went by, for the write to ask about again.
    noted: Option<Seen>,
}

tokio::task_local! {
    /// Set for a step that runs [`to_its_end`].
    static UNDER_WAY: Vec<String>;
    static DISPATCH: Dispatch;
}

/// Run a handler, `f`, with what its claims rest on recorded for
/// [`require_unchanged`] and [`recheck`]. `auth` is the caller it runs for.
///
/// `f` goes on the heap before anything here is `async`: a handler's future is
/// large, and an `async fn` would hold it twice more on the stack (VTI-08).
pub(crate) fn with_dispatch<F: Future>(
    state: &AppState,
    source: ClaimsSource,
    auth: &AuthClaims,
    delegated: Vec<String>,
    f: F,
) -> impl Future<Output = F::Output> + use<F> {
    let f = Box::pin(f);
    let noted = same_act::noted();
    let state = shared(state);
    let auth = auth.clone();
    async move {
        let vta_did = state.config.read().await.vta_did.clone();
        let given = match source {
            ClaimsSource::Unbacked => None,
            _ => given_to(&state, &auth.did).await.unwrap_or_else(|error| {
                tracing::warn!(did = %auth.did, %error, "what a caller's entry gives it could not be read");
                None
            }),
        };
        let dispatch = Dispatch {
            state,
            source,
            auth,
            delegated,
            vta_did,
            given,
            refused: Arc::default(),
            noted,
        };
        DISPATCH.scope(dispatch, f).await
    }
}

/// [`given_by`] of the entry stored for `did`.
async fn given_to(state: &AppState, did: &str) -> Result<Option<String>, AppError> {
    let entry = get_acl_entry(&state.acl_ks, did).await?;
    entry.as_ref().map(given_by).transpose()
}

/// What `entry` gives its caller, for [`recheck`] to compare: its role, its
/// scopes, what narrows them, its expiry, and the step-up it asks for. The order
/// of its lists says nothing.
fn given_by(entry: &AclEntry) -> Result<String, AppError> {
    fn sorted<T: serde::Serialize>(items: &[T]) -> Result<Vec<String>, serde_json::Error> {
        let mut out: Vec<String> = items
            .iter()
            .map(serde_json::to_string)
            .collect::<Result<_, _>>()?;
        out.sort();
        Ok(out)
    }
    let mut approve = entry.approve_scope.clone();
    if let vti_common::acl::ApproveScope::Contexts(contexts) = &mut approve {
        contexts.sort();
    }
    let given = || {
        serde_json::to_string(&(
            &entry.role,
            sorted(&entry.allowed_contexts)?,
            sorted(&entry.capabilities)?,
            &entry.allowed_keys,
            &entry.purposes,
            approve,
            entry.expires_at,
            &entry.step_up_require,
        ))
    };
    given().map_err(|e| AppError::Internal(format!("an entry's authority is not readable: {e}")))
}

/// The copy of the state is made in this function's frame, not its caller's.
#[inline(never)]
fn shared(state: &AppState) -> Arc<AppState> {
    Arc::new(state.clone())
}

/// `f`, to be spawned by a handler that hands it its caller's claims, with this
/// dispatch: [`recheck`] on the new task asks about the same caller. Outside a
/// dispatch, `f` as it is.
pub(crate) fn carry<F>(f: F) -> impl Future<Output = F::Output> + Send
where
    F: Future + Send,
{
    let dispatch = DISPATCH.try_with(Clone::clone).ok();
    async move {
        match dispatch {
            Some(d) => DISPATCH.scope(d, f).await,
            None => f.await,
        }
    }
}

/// What the gate noted of the request this dispatch answers
/// ([`same_act::require_still`]).
pub(crate) fn noted() -> Option<Seen> {
    DISPATCH.try_with(|d| d.noted).ok().flatten()
}

/// The dispatch under way, for a check that reads more of the store than its
/// operation was given.
pub(crate) struct Here(Dispatch);

impl Here {
    pub(crate) fn state(&self) -> &AppState {
        &self.0.state
    }

    /// The contexts a consumed consent grant conferred on this dispatch.
    pub(crate) fn delegated(&self) -> &[String] {
        &self.0.delegated
    }

    /// The DID this VTA is configured with.
    pub(crate) fn vta_did(&self) -> Option<&str> {
        self.0.vta_did.as_deref()
    }
}

/// The dispatch `auth` is judged in. Outside one, a refusal: what its claims
/// rest on is not known.
pub(crate) fn here(auth: &AuthClaims) -> Result<Here, AppError> {
    DISPATCH.try_with(Clone::clone).map(Here).map_err(|_| {
        tracing::error!(did = %auth.did, "refused: a caller's standing was asked for outside a dispatch");
        AppError::Internal("a caller's standing was asked for outside a dispatch".into())
    })
}

/// Refuse when `auth`, the claims this dispatch's handler was given, no longer
/// stands, or its entry no longer gives what it did as the dispatch started: a
/// capability, a named key, the approve scope or the expiry counts as its role
/// and contexts do, more as well as less. Called after a wait on another host, before what was asked for is
/// done. The claims of the offline command line and of the node itself stand on
/// their own. For any other, outside a dispatch and on a task spawned from one
/// (but see [`carry`]), it is not known what they rest on, and the answer is a
/// refusal.
pub(crate) async fn recheck(auth: &AuthClaims) -> Result<(), AppError> {
    if auth.stands_without_entry() || UNDER_WAY.try_with(|_| ()).is_ok() {
        return Ok(());
    }
    let Here(d) = here(auth)?;
    let asked = stands(&d, auth).await;
    if asked.is_err() {
        d.refused.store(true, Ordering::Relaxed);
    }
    asked
}

/// The last question of a dispatch, once its handler has an answer. `reads` for a
/// task that only discloses: nothing it answers is handed to a caller that no
/// longer stands, whatever its handler waited for. For a task that acts, a
/// success stands, for what was done is done and its caller is told so; one that
/// `failed` in a dispatch where [`recheck`] refused is answered with that
/// refusal, under whatever name a step reported it.
pub(crate) async fn before_answer(
    auth: &AuthClaims,
    reads: bool,
    failed: bool,
) -> Result<(), AppError> {
    if reads {
        return recheck(auth).await;
    }
    let refused = DISPATCH
        .try_with(|d| d.refused.load(Ordering::Relaxed))
        .unwrap_or(false);
    if failed && refused {
        recheck(auth).await?;
        return Err(changed(auth));
    }
    Ok(())
}

async fn stands(d: &Dispatch, auth: &AuthClaims) -> Result<(), AppError> {
    // On the heap: the callers' futures are large already.
    let now = Box::pin(reread(&d.state, d.source, auth)).await?;
    if d.source == ClaimsSource::Unbacked {
        return Ok(());
    }
    let now = now.with_delegated_authority(&d.delegated);
    let given = given_to(&d.state, &auth.did).await?;
    if now.role == auth.role
        && now.allowed_contexts == auth.allowed_contexts
        && now.acr == auth.acr
        && given.is_some()
        && given == d.given
    {
        return Ok(());
    }
    Err(changed(auth))
}

/// [`recheck`] for an operation that is not given its caller's claims: the caller
/// is the one this dispatch runs for, and has to be `did` where the operation
/// knows whose request it is. Outside a dispatch nobody can be asked about, and
/// the answer is a refusal.
pub(crate) async fn recheck_dispatched(did: Option<&str>) -> Result<(), AppError> {
    let auth = DISPATCH.try_with(|d| d.auth.clone()).map_err(|_| {
        tracing::error!(
            did,
            "refused: a caller's standing was asked for outside a dispatch"
        );
        AppError::Internal("a caller's standing was asked for outside a dispatch".into())
    })?;
    if did.is_some_and(|did| did != auth.did) {
        return Err(changed(&auth));
    }
    recheck(&auth).await
}

/// The state of the dispatch under way, if there is one.
pub(crate) fn dispatched_state() -> Option<Arc<AppState>> {
    DISPATCH.try_with(|d| d.state.clone()).ok()
}

/// Run `f`, the part of a request that must not stop half-way, for a caller who
/// was asked about for all of it: for each of `dids`, and by [`recheck`] directly
/// before it. Inside it the checks a step of `f` makes again are answered by
/// that. For a DID that is not among `dids` they are made.
pub(crate) fn to_its_end<F: Future>(
    dids: Vec<String>,
    f: F,
) -> impl Future<Output = F::Output> + use<F> {
    UNDER_WAY.scope(dids, Box::pin(f))
}

/// Whether this runs [`to_its_end`] with `did` among the DIDs asked for.
pub(crate) fn under_way(did: &str) -> bool {
    UNDER_WAY
        .try_with(|dids| dids.iter().any(|d| d == did))
        .unwrap_or(false)
}

/// Refuse a caller whose role or contexts are no longer those of `entry`, its
/// own stored entry, or whose device has been disabled or wiped: a task that ran
/// for a while (provisioning publishes a DID first) must not write an access
/// control entry on what its caller held at the start. A consent grant's
/// widening is allowed for. The entry's other limits (capabilities, keys,
/// expiry, approve scope, purposes) are judged from the same read by the writer.
pub(crate) fn require_unchanged(auth: &AuthClaims, entry: &AclEntry) -> Result<(), AppError> {
    super::backend::device_access_gate(entry)?;
    let stands = AuthClaims {
        role: entry.role.clone(),
        allowed_contexts: entry.allowed_contexts.clone(),
        ..Default::default()
    };
    let stands = DISPATCH
        .try_with(|d| stands.with_delegated_authority(&d.delegated))
        .unwrap_or(stands);
    if stands.role == auth.role && stands.allowed_contexts == auth.allowed_contexts {
        return Ok(());
    }
    Err(changed(auth))
}

/// Refuse a caller whose own entry, just read as `entry`, is gone although its
/// claims confer something ([`AuthClaims::lost_its_entry`]). For a check that
/// reads the entry for a limit of its own: a missing entry has no limits, and
/// must not read as an unlimited one.
pub(crate) fn require_entry(auth: &AuthClaims, entry: Option<&AclEntry>) -> Result<(), AppError> {
    if auth.lost_its_entry(entry) {
        return Err(changed(auth));
    }
    Ok(())
}

fn changed(auth: &AuthClaims) -> AppError {
    AppError::Forbidden(format!(
        "the access of {} changed while this request was under way; send it again",
        auth.did
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use vti_common::acl::{Role, delete_acl_entry, store_acl_entry};
    use vti_common::auth::session::{Session, now_epoch, store_session};

    const DID: &str = "did:key:zCaller";

    fn entry() -> AclEntry {
        AclEntry::new(DID, Role::Admin, "test").with_contexts(vec!["a".into(), "b".into()])
    }

    fn claims() -> AuthClaims {
        AuthClaims {
            did: DID.into(),
            role: Role::Admin,
            allowed_contexts: vec!["a".into(), "b".into()],
            session_id: "session".into(),
            amr: vec!["did".into(), "passkey".into()],
            acr: "aal2".into(),
            ..Default::default()
        }
    }

    async fn session(state: &AppState, acr: &str) {
        let row: Session = serde_json::from_value(serde_json::json!({
            "session_id": "session", "did": DID, "challenge": "",
            "state": "Authenticated", "created_at": now_epoch(), "last_seen": now_epoch(),
            "refresh_token": null, "refresh_expires_at": null,
            "amr": ["did"], "acr": acr,
        }))
        .unwrap();
        store_session(&state.sessions_ks, &row).await.unwrap();
    }

    async fn state() -> (AppState, tempfile::TempDir) {
        let (state, dir) = crate::test_support::build_signing_test_app_state().await;
        store_acl_entry(&state.acl_ks, &entry()).await.unwrap();
        session(&state, "aal2").await;
        (state, dir)
    }

    fn disabled() -> AclEntry {
        entry().with_device(Some(
            serde_json::from_value(serde_json::json!({
                "deviceId": "dev-1", "displayName": "phone",
                "registeredAt": "2026-01-01T00:00:00Z", "disabledAt": "2026-01-02T00:00:00Z",
            }))
            .unwrap(),
        ))
    }

    /// An operation that is not told its caller asks about whoever sent the
    /// request under way, and is refused where there is none, or another.
    #[tokio::test]
    async fn an_operation_without_claims_asks_about_the_requests_sender() {
        let (state, _dir) = state().await;
        assert!(recheck_dispatched(None).await.is_err());
        let source = ClaimsSource::Bearer;
        with_dispatch(&state, source, &claims(), Vec::new(), async {
            recheck_dispatched(None).await.unwrap();
            recheck_dispatched(Some(DID)).await.unwrap();
            assert!(recheck_dispatched(Some("did:key:zOther")).await.is_err());
            delete_acl_entry(&state.acl_ks, DID).await.unwrap();
            assert!(recheck_dispatched(None).await.is_err());
        })
        .await;
    }

    /// The seam that is given the state alone sends for that sender only.
    #[tokio::test]
    async fn the_seam_of_a_state_sends_for_the_requests_sender() {
        use crate::operations::outbound::{Outbound, ReplyTrust};
        let (state, _dir) = state().await;
        let resolver = state.did_resolver.as_ref().unwrap();
        let peer = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let send = async || {
            Outbound::from_app_state(&state, resolver)
                .send(peer, serde_json::json!({}), ReplyTrust::SignedByRecipient)
                .await
                .unwrap_err()
                .to_string()
        };
        assert!(send().await.contains("outside a dispatch"));
        let source = ClaimsSource::Bearer;
        with_dispatch(&state, source, &claims(), Vec::new(), async {
            let unasked = send().await;
            delete_acl_entry(&state.acl_ks, DID).await.unwrap();
            let asked = send().await;
            assert!(asked.contains("access withdrawn"), "{asked}");
            assert_ne!(unasked, asked, "the caller stood, the peer has no endpoint");
        })
        .await;
    }

    #[tokio::test]
    async fn a_bearers_claims_are_its_entry_and_session_as_they_stand() {
        let (state, _dir) = state().await;
        let read = async || reread(&state, ClaimsSource::Bearer, &claims()).await;

        let same = read().await.unwrap();
        assert_eq!((same.role, same.acr.as_str()), (Role::Admin, "aal2"));

        let mut reduced = entry().with_contexts(vec!["a".into()]);
        reduced.role = Role::Reader;
        store_acl_entry(&state.acl_ks, &reduced).await.unwrap();
        let now = read().await.unwrap();
        assert_eq!(now.role, Role::Reader);
        assert_eq!(now.allowed_contexts, ["a"]);

        // A level the session no longer has is no longer claimed.
        session(&state, "aal1").await;
        let now = read().await.unwrap();
        assert_eq!(now.acr, "aal1");
        assert_eq!(now.amr, ["did"]);

        for gone in [disabled(), entry().with_expires_at(Some(1))] {
            store_acl_entry(&state.acl_ks, &gone).await.unwrap();
            assert!(matches!(read().await, Err(AppError::Unauthorized(_))));
        }
        delete_acl_entry(&state.acl_ks, DID).await.unwrap();
        assert!(matches!(read().await, Err(AppError::Unauthorized(_))));

        store_acl_entry(&state.acl_ks, &entry()).await.unwrap();
        read().await.unwrap();
        vti_common::auth::session::delete_session(&state.sessions_ks, "session")
            .await
            .unwrap();
        assert!(matches!(read().await, Err(AppError::Unauthorized(_))));
    }

    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    #[tokio::test]
    async fn a_messaging_senders_claims_are_its_entry_as_it_stands() {
        let (state, _dir) = state().await;
        let read = async || reread(&state, ClaimsSource::Sender, &claims()).await;
        assert_eq!(read().await.unwrap().role, Role::Admin);

        let mut reduced = entry();
        reduced.role = Role::Reader;
        store_acl_entry(&state.acl_ks, &reduced).await.unwrap();
        assert_eq!(read().await.unwrap().role, Role::Reader);

        store_acl_entry(&state.acl_ks, &disabled()).await.unwrap();
        assert!(matches!(read().await, Err(AppError::Forbidden(_))));
        delete_acl_entry(&state.acl_ks, DID).await.unwrap();
        assert!(matches!(read().await, Err(AppError::Forbidden(_))));
    }

    /// What `create_acl` and the other writers of entries ask of their caller.
    #[tokio::test]
    async fn an_entry_is_written_only_on_what_its_writer_holds_now() {
        let (state, _dir) = state().await;
        let ask = async |auth: &AuthClaims| {
            crate::operations::acl::require_caller_unchanged(&state.acl_ks, auth).await
        };
        ask(&claims()).await.unwrap();

        let mut reader = entry();
        reader.role = Role::Reader;
        for now in [reader, entry().with_contexts(vec!["a".into()]), disabled()] {
            store_acl_entry(&state.acl_ks, &now).await.unwrap();
            let refused = ask(&claims()).await;
            assert!(
                matches!(refused, Err(AppError::Forbidden(_))),
                "{refused:?}"
            );
        }

        // What a consent grant conferred on this dispatch is no change.
        store_acl_entry(&state.acl_ks, &entry()).await.unwrap();
        let widened = claims().with_delegated_authority(&["c".into()]);
        assert!(ask(&widened).await.is_err());
        with_dispatch(
            &state,
            ClaimsSource::Bearer,
            &widened,
            vec!["c".into()],
            ask(&widened),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_handler_that_waited_asks_whether_its_caller_still_stands() {
        let (state, _dir) = state().await;
        let auth = claims();
        let ask = |source| with_dispatch(&state, source, &auth, Vec::new(), recheck(&auth));
        ask(ClaimsSource::Bearer).await.unwrap();

        store_acl_entry(&state.acl_ks, &entry().with_contexts(vec!["a".into()]))
            .await
            .unwrap();
        assert!(matches!(
            ask(ClaimsSource::Bearer).await,
            Err(AppError::Forbidden(_))
        ));
        delete_acl_entry(&state.acl_ks, DID).await.unwrap();
        assert!(matches!(
            ask(ClaimsSource::Bearer).await,
            Err(AppError::Unauthorized(_))
        ));
        ask(ClaimsSource::Unbacked).await.unwrap();
    }

    #[tokio::test]
    async fn a_caller_is_not_vouched_for_outside_a_dispatch() {
        let (state, _dir) = state().await;
        let auth = claims();
        let refused = recheck(&auth).await;
        assert!(matches!(refused, Err(AppError::Internal(_))), "{refused:?}");

        // Nor on a task spawned from one, unless it was given the dispatch.
        let plain = with_dispatch(&state, ClaimsSource::Bearer, &auth, Vec::new(), async {
            recheck(&auth).await.unwrap();
            let auth = auth.clone();
            tokio::spawn(async move { recheck(&auth).await })
                .await
                .unwrap()
        })
        .await;
        assert!(matches!(plain, Err(AppError::Internal(_))), "{plain:?}");
        let ask_carried = async || {
            with_dispatch(&state, ClaimsSource::Bearer, &auth, Vec::new(), async {
                let auth = auth.clone();
                tokio::spawn(carry(async move { recheck(&auth).await }))
                    .await
                    .unwrap()
            })
            .await
        };
        ask_carried().await.unwrap();
        delete_acl_entry(&state.acl_ks, DID).await.unwrap();
        let carried = ask_carried().await;
        assert!(
            matches!(carried, Err(AppError::Unauthorized(_))),
            "{carried:?}"
        );
    }

    /// The node's own claims stand wherever they are used.
    #[tokio::test]
    async fn the_nodes_own_claims_need_no_dispatch() {
        let own = crate::operations::internal_authority::claims_everywhere("internal:test");
        recheck(&own).await.unwrap();
        // Its name alone is not the mark.
        let named = AuthClaims {
            did: "internal:test".into(),
            ..claims()
        };
        assert!(recheck(&named).await.is_err());
    }
}
