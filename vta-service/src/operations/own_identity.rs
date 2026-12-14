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

/// Where a running VTA holds its own identity's secrets.
pub trait OwnSecretHolders: Send + Sync {
    /// Every resolver holding them now: the shared one (reply proofs, the
    /// bridge's document signer, the audit checkpoint) and the live
    /// messaging session's own copy, which `connect_once` loads from it
    /// (DIDComm, TSP). Read at the moment of use, so a session that
    /// reconnected since the request began is the one reached.
    fn holders(&self) -> Vec<ThreadedSecretsResolver>;

    /// End every live session authenticated with this VTA's own keys, so it
    /// reconnects with the secrets held now (key-roles step 10d). Called by
    /// [`replace_own_secrets`] under [`OWN_SECRETS_LOCK`], once the replaced
    /// keys are gone from every holder. `true` when a session was ended.
    fn end_sessions(&self) -> bool {
        false
    }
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

    fn end_sessions(&self) -> bool {
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        return self.didcomm_bridge.end_session();
        #[cfg(not(any(feature = "didcomm", feature = "tsp")))]
        false
    }
}

impl OwnSecretHolders for Vec<ThreadedSecretsResolver> {
    fn holders(&self) -> Vec<ThreadedSecretsResolver> {
        self.clone()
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
pub async fn replace_own_secrets(
    holders: &dyn OwnSecretHolders,
    retired: &[String],
    installed: &[Secret],
) {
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
    if !retired.is_empty() && holders.end_sessions() {
        tracing::warn!(
            security_alert = true,
            retired = ?retired,
            "this VTA's own keys were replaced: its mediator session, authenticated by a replaced \
             key, was ended and reconnects with the keys held now"
        );
    }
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
                    "this VTA's own key {id} is not loaded: its own keys were rotated and the new \
                     ones load at restart; not connecting to the mediator without it"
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

        fn end_sessions(&self) -> bool {
            let locked = OWN_SECRETS_LOCK.try_lock().is_err();
            *self.seen.lock().unwrap() = Some((self.reads.load(Ordering::SeqCst), locked));
            self.ended.store(true, Ordering::SeqCst);
            true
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
        replace_own_secrets(&rec2, &[], &[]).await;
        assert!(!rec2.ended.load(Ordering::SeqCst));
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
