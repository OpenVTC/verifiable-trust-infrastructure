//! The VTA's own identity's live secrets: where they are held while it runs,
//! and the lock that keeps a messaging connect and a rotation of its own keys
//! from crossing (VTI-KEY-122, VTI-KEY-125). Method-neutral and never
//! feature-gated: `connect_once` takes the lock in every build that has a
//! messaging session, and each own-identity rotation (`did:webs`'s, and
//! `webvh/dids/rotate-keys` of the VTA's own `did:webvh`) takes it, through
//! [`replace_own_secrets`], when it changes them.

use affinidi_tdk::secrets_resolver::secrets::Secret;
use affinidi_tdk::secrets_resolver::{SecretsResolver as _, ThreadedSecretsResolver};

/// Serialises a messaging connect's copy of this VTA's own secrets with a
/// rotation's removal of them (#3253 review). `connect_once` holds it from
/// the copy until the new session is installed (`set_messaging`); a rotation
/// of the VTA's own keys holds it while it takes the replaced keys out of
/// every holder. So either the rotation finishes first and the copy finds
/// nothing, or the session is installed first and the rotation's
/// [`OwnSecretHolders::holders`] reaches it — the new session never
/// authenticates, encrypts or signs with a retired key.
pub static OWN_SECRETS_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The DIDs of this VTA whose held keys its host has refused: a rotation of
/// the DID is published, so the keys held are retired, and the rotation has
/// not been completed (#3284 fifth review, L18). Set where the refusal is
/// learned (`complete_own_rotation_checked`), cleared with the pending
/// rotation when the completion installs the successors. Keyed by DID, like
/// the pending set, so VTAs sharing a process do not see each other's.
///
/// While a DID is here its held keys sign nothing: every document this VTA
/// signs as that DID — a request it originates (pushes included), a reply on
/// any transport, a consent or step-up request — is refused at
/// `trust_tasks::sign_as_authentication` and `load_operational_secret`, and
/// the REST push drain sends nothing already signed. A retired key is refused
/// for every use, at every door.
static OWN_KEYS_REFUSED: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::LazyLock::new(Default::default);

/// Whether the host has refused the keys this VTA holds for `did`
/// ([`OWN_KEYS_REFUSED`]): they are retired and sign nothing.
pub fn own_keys_refused(did: &str) -> bool {
    OWN_KEYS_REFUSED
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .contains(did)
}

/// Record that the host refused the keys held for `did`, or (`false`) that a
/// completion replaced them.
pub fn set_own_keys_refused(did: &str, refused: bool) {
    let mut set = OWN_KEYS_REFUSED.lock().unwrap_or_else(|p| p.into_inner());
    if refused {
        set.insert(did.to_string());
    } else {
        set.remove(did);
    }
}

/// The refusal a signature by a retired own key meets
/// ([`own_keys_refused`]): what the operator reads names the cause.
pub fn own_key_refused_message(did: &str) -> String {
    format!(
        "this VTA's key for {did} is retired: its host refused it, because a rotation of the \
         DID is published and not yet completed here. Nothing is signed with it until the \
         rotation completes"
    )
}

/// What [`OwnSecretHolders::end_sessions`] returns: whether a session was
/// ended.
pub type EndSessions<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>>;

#[cfg(test)]
tokio::task_local! {
    /// Set while [`replace_own_secrets`] calls
    /// [`OwnSecretHolders::end_sessions`], under [`OWN_SECRETS_LOCK`]: a
    /// test's holder reads it to know the call came from there, exactly
    /// (#3284 review, L6), where a `try_lock` on the process-wide lock could
    /// be answered by another test holding it.
    pub(crate) static ENDING_UNDER_THE_LOCK: ();
}

/// Where a running VTA holds its own identity's secrets.
pub trait OwnSecretHolders: Send + Sync {
    /// Every resolver holding them now: the shared one (reply proofs, the
    /// bridge's document signer, the audit checkpoint) and the live
    /// messaging session's own copy, which `connect_once` loads from it
    /// (DIDComm, TSP). Read at the moment of use, so a session that
    /// reconnected since the request began is the one reached.
    fn holders(&self) -> Vec<ThreadedSecretsResolver>;

    /// End every live session authenticated with this VTA's own keys, so it
    /// reconnects with the secrets held now (key-roles step 10d), and take
    /// from every holder of such a session the authorization it was given
    /// (`DIDCommBridge::end_session`). Called by [`replace_own_secrets`] under
    /// [`OWN_SECRETS_LOCK`], once the replaced keys are gone from every
    /// holder. `true` when a session was ended.
    ///
    /// Required, with no default (#3284 review, L2): a holder that forgot it
    /// would keep, silently, a session a retired key authenticated. One that
    /// holds no session says so by returning `false`.
    fn end_sessions(&self) -> EndSessions<'_>;
}

impl OwnSecretHolders for crate::server::AppState {
    fn holders(&self) -> Vec<ThreadedSecretsResolver> {
        let mut out = Vec::new();
        if let Some(shared) = &self.secrets_resolver {
            out.push((**shared).clone());
        }
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        if let Some(atm) = self.didcomm_bridge.atm() {
            out.push(atm.get_tdk().secrets_resolver().clone());
        }
        out
    }

    fn end_sessions(&self) -> EndSessions<'_> {
        Box::pin(async move {
            #[cfg(any(feature = "didcomm", feature = "tsp"))]
            return self.didcomm_bridge.end_session().await;
            #[cfg(not(any(feature = "didcomm", feature = "tsp")))]
            false
        })
    }
}

/// The bridge: the resolver it signs outbound documents from (the shared
/// one) and the live session's own copy, and that session. What an update of
/// the VTA's own DID reaches the holders through when it completes a held
/// rotation (#3284 re-review, M1): the webvh operations take no `AppState`.
impl OwnSecretHolders for crate::didcomm_bridge::DIDCommBridge {
    fn holders(&self) -> Vec<ThreadedSecretsResolver> {
        let mut out: Vec<ThreadedSecretsResolver> = self.signer_resolver().into_iter().collect();
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        if let Some(atm) = self.atm() {
            out.push(atm.get_tdk().secrets_resolver().clone());
        }
        out
    }

    fn end_sessions(&self) -> EndSessions<'_> {
        Box::pin(async move {
            #[cfg(any(feature = "didcomm", feature = "tsp"))]
            return self.end_session().await;
            #[cfg(not(any(feature = "didcomm", feature = "tsp")))]
            false
        })
    }
}

/// A list of resolvers: holders of secrets, never of a session.
impl OwnSecretHolders for Vec<ThreadedSecretsResolver> {
    fn holders(&self) -> Vec<ThreadedSecretsResolver> {
        self.clone()
    }

    /// No session is held, so none is ended.
    fn end_sessions(&self) -> EndSessions<'_> {
        Box::pin(async { false })
    }
}

/// Take `retired` out of, and put `installed` into, every holder of this
/// VTA's own secrets, under [`OWN_SECRETS_LOCK`] (VTI-KEY-122, VTI-KEY-125).
///
/// Each id in `retired` is removed from every holder before anything is
/// inserted, so a key the caller could not produce a successor for is gone
/// rather than left live under its id; a successor reusing a retired key's id
/// (`did:webvh`'s in-place `#key-0` / `#key-1`) then replaces it. The holders
/// are read under the lock, so a messaging connect in progress is waited for
/// and its installed session reached, and read twice as a belt, as
/// `connect_once` drops after installing any own key the shared resolver
/// lost. Never call this while holding [`OWN_SECRETS_LOCK`]: it is not
/// reentrant.
///
/// Then, still under the lock, the live messaging session is ended
/// ([`OwnSecretHolders::end_sessions`]; key-roles step 10d): it was
/// authenticated to its mediator by a key now retired, and a retired key is
/// used for nothing — a session it opened included (VTI-KEY-125). The
/// supervisor stops its socket before connecting again, so there is never a
/// second socket for the DID, and the new session copies the secrets held
/// then, under this lock: the successors, or — where none was loaded — no
/// key, in which case it does not connect until the restart loads one.
///
/// `end_session` is whether a replaced key is one a messaging session
/// authenticates or decrypts with (the signing or key-agreement key); an
/// attestation key's rotation ends no session (#3284 review, N1). `true`
/// when a session was ended.
pub async fn replace_own_secrets(
    holders: &dyn OwnSecretHolders,
    retired: &[String],
    installed: &[Secret],
    end_session: bool,
) -> bool {
    let _serialised = OWN_SECRETS_LOCK.lock().await;
    for _ in 0..2 {
        for resolver in holders.holders() {
            for id in retired {
                resolver.remove_secret(id).await;
            }
            for secret in installed {
                resolver.insert(secret.clone()).await;
            }
        }
    }
    let ending = end_session && !retired.is_empty();
    #[cfg(test)]
    let ended = ending
        && ENDING_UNDER_THE_LOCK
            .scope((), holders.end_sessions())
            .await;
    #[cfg(not(test))]
    let ended = ending && holders.end_sessions().await;
    if ended {
        tracing::warn!(
            security_alert = true,
            retired = ?retired,
            "this VTA's own keys were replaced: its mediator session, authenticated by a replaced \
             key, was ended and reconnects with the keys held now"
        );
    }
    ended
}

/// How [`session_secrets`]'s refusal begins, so the supervisor can tell it
/// from a mediator outage ([`is_own_key_missing`]).
const OWN_KEY_MISSING: &str = "this VTA's own key ";

/// Whether a messaging connect's error is [`session_secrets`]'s refusal: an
/// own key named but not loaded.
pub fn is_own_key_missing(error: &str) -> bool {
    error.starts_with(OWN_KEY_MISSING)
}

/// The secrets a new messaging session of this VTA copies from the shared
/// resolver `sr`: its signing and key-agreement keys, by their method ids.
/// An id named whose secret the resolver no longer holds is a key retired
/// by a rotation of this VTA's own keys with no successor loaded yet; the
/// session is then not built, rather than authenticate with nothing or come
/// up unable to decrypt (key-roles step 10d) — the restart loads the new keys.
pub async fn session_secrets<R: affinidi_tdk::secrets_resolver::SecretsResolver + ?Sized>(
    sr: &R,
    signing_vm_id: Option<&str>,
    ka_vm_id: Option<&str>,
) -> Result<Vec<Secret>, String> {
    let mut secrets = Vec::new();
    for id in [signing_vm_id, ka_vm_id].into_iter().flatten() {
        match sr.get_secret(id).await {
            Some(s) => secrets.push(s),
            None => {
                return Err(format!(
                    "{OWN_KEY_MISSING}{id} is not loaded, so it does not connect to its \
                     mediator: a rotation of its own keys that loads no successor (did:webs's) \
                     takes effect at restart; otherwise the key failed to load at boot, which \
                     the boot log names"
                ));
            }
        }
    }
    Ok(secrets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn secret(id: &str, seed: u8) -> Secret {
        let mut s = Secret::generate_ed25519(Some(id), Some(&[seed; 32]));
        s.id = id.to_string();
        s
    }

    /// Records, when asked to end its sessions, how many times its holders
    /// had been read (each read is one pass removing the replaced keys) and
    /// whether the lock was held.
    struct Recorder {
        resolver: ThreadedSecretsResolver,
        reads: AtomicUsize,
        ended: AtomicBool,
        seen: Mutex<Option<(usize, bool)>>,
    }

    impl Recorder {
        fn new(resolver: ThreadedSecretsResolver) -> Self {
            Self {
                resolver,
                reads: AtomicUsize::new(0),
                ended: AtomicBool::new(false),
                seen: Mutex::new(None),
            }
        }
    }

    impl OwnSecretHolders for Recorder {
        fn holders(&self) -> Vec<ThreadedSecretsResolver> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            vec![self.resolver.clone()]
        }

        fn end_sessions(&self) -> EndSessions<'_> {
            Box::pin(async move {
                let locked = ENDING_UNDER_THE_LOCK.try_with(|_| ()).is_ok();
                *self.seen.lock().unwrap() = Some((self.reads.load(Ordering::SeqCst), locked));
                self.ended.store(true, Ordering::SeqCst);
                true
            })
        }
    }

    /// Key-roles step 10d (VTI-KEY-125): replacing this VTA's own keys ends
    /// its live session — after every pass that takes the replaced key out of
    /// every holder, and under the lock a connect holds from its copy of the
    /// secrets to its install, so the session ended is the one installed and
    /// the next one copies only what is held then.
    #[tokio::test]
    async fn replacing_own_keys_ends_the_session_after_they_are_gone() {
        let (resolver, _h) = ThreadedSecretsResolver::new(None).await;
        resolver.insert(secret("did:example:vta#key-0", 1)).await;
        let rec = Recorder::new(resolver);
        replace_own_secrets(
            &rec,
            &["did:example:vta#key-0".to_string()],
            &[secret("did:example:vta#key-0", 2)],
            true,
        )
        .await;
        assert!(rec.ended.load(Ordering::SeqCst), "the session is ended");
        let (reads, locked) = rec.seen.lock().unwrap().unwrap();
        assert!(locked, "under OWN_SECRETS_LOCK");
        assert_eq!(reads, 2, "after both passes over the holders");
        // The successor reuses the id (did:webvh's in-place `#key-0`): what
        // is held is the new key, never the replaced one.
        let held = rec
            .resolver
            .get_secret("did:example:vta#key-0")
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_value(&held).unwrap(),
            serde_json::to_value(secret("did:example:vta#key-0", 2)).unwrap()
        );

        // Nothing replaced: no session is ended.
        let rec2 = Recorder::new(rec.resolver.clone());
        replace_own_secrets(&rec2, &[], &[], true).await;
        assert!(!rec2.ended.load(Ordering::SeqCst));
    }

    /// #3284 review, L6: the production holder, `AppState`, ends the
    /// bridge's live session — its end signal cancelled — and says so once;
    /// with no session begun it ends nothing. And a replacement of an
    /// attestation key alone ends no session (N1).
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    #[tokio::test]
    async fn the_app_state_ends_the_bridges_session() {
        let (_router, ctx) = crate::test_support::build_test_app().await;
        let state = &ctx.state;
        assert!(!state.end_sessions().await, "no session begun");
        let end = state.didcomm_bridge.begin_session();
        assert!(!end.is_cancelled());
        assert!(
            !replace_own_secrets(state, &["did:example:vta#att".to_string()], &[], false).await,
            "an attestation key's rotation ends no session"
        );
        assert!(!end.is_cancelled());
        assert!(
            replace_own_secrets(state, &["did:example:vta#key-0".to_string()], &[], true).await,
            "ended"
        );
        assert!(end.is_cancelled(), "the supervisor's loop is signalled");
        assert!(!state.end_sessions().await, "once");
    }

    /// Key-roles step 10d: a new session copies the own keys held now, and
    /// is not built when one named is gone — a rotation that loaded no
    /// successor (`did:webs`'s, until the restart).
    #[tokio::test]
    async fn a_session_is_not_built_without_an_own_key() {
        let (resolver, _h) = ThreadedSecretsResolver::new(None).await;
        resolver.insert(secret("did:example:vta#key-0", 1)).await;
        resolver.insert(secret("did:example:vta#key-1", 3)).await;
        let both = session_secrets(
            &resolver,
            Some("did:example:vta#key-0"),
            Some("did:example:vta#key-1"),
        )
        .await
        .unwrap();
        assert_eq!(both.len(), 2);
        resolver.remove_secret("did:example:vta#key-1").await;
        let refused = session_secrets(
            &resolver,
            Some("did:example:vta#key-0"),
            Some("did:example:vta#key-1"),
        )
        .await;
        assert!(
            refused.as_ref().is_err_and(|e| e.contains("#key-1")),
            "{refused:?}"
        );
        assert!(
            session_secrets(&resolver, None, None)
                .await
                .unwrap()
                .is_empty()
        );
    }
}
