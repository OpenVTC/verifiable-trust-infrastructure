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

/// How long a refusal the host confirmed stands before the keys held are put
/// to it once more (#3284 sixth review, L19): one `did/info` signed with
/// them, the request the host already refuses, so a refusal that resolution
/// never confirms (a host-side verifier fault, say) does not hold the VTA
/// until a restart.
pub const OWN_REFUSAL_REASK_AFTER: std::time::Duration = std::time::Duration::from_secs(3600);

/// One DID's refusal ([`OWN_KEYS_REFUSED`]).
#[derive(Debug, Default)]
struct Refusal {
    /// When the host was last asked with the keys held while refused. `None`
    /// for a refusal presumed at boot and not put to the host yet (#3284
    /// sixth review, L20).
    asked_at: Option<std::time::Instant>,
    /// The public keys (`KeyRecord::public_key`) of the material refused —
    /// the key records active at the methods the pending rotation replaces —
    /// so the store's doors refuse that material and not its successors.
    material: std::collections::BTreeSet<String>,
    /// The DIDs every key record of which is refused, whatever its material:
    /// set when a boot could not read its staged rotations, so which material
    /// is held is not known. Narrowed to `material` by the first completion
    /// attempt that reads them ([`narrow_presumed_own_refusal`]), or cleared
    /// with the rest.
    whole: std::collections::BTreeSet<String>,
}

/// The DIDs of this VTA whose held keys are refused: its host refused them,
/// so a rotation of the DID is published and the keys held are retired; or a
/// boot found a rotation of the DID held and presumes so until the host
/// answers (#3284 sixth review, L20). Cleared with the pending rotation when
/// the completion installs the successors, or when the host answers the keys
/// held (they are current). Keyed by DID, like the pending set, so VTAs
/// sharing a process do not see each other's.
///
/// While a DID is here its held keys sign nothing (fifth review, L18; sixth,
/// S8): every read of an own secret from a resolver goes through
/// [`own_secret`] (pinned by `tests/it/own_secret_census.rs`), which refuses
/// them — reply proofs, originated requests and pushes, consent and step-up
/// requests, the first-enable handshake, audit checkpoints, a session's keys —
/// and every load from the key store goes through
/// `key_custody::require_key_in_force`, which refuses the material refused
/// (or, after a boot that could not read its staged rotations, every record
/// of the DID: [`presume_all_own_keys_refused`]) —
/// issued credentials, the authorization VC, the sealed-transfer producer
/// assertion. The REST and TSP push drains send nothing already signed. The
/// one exception is [`asking_the_host`]: one `did/info` to the DID's host.
static OWN_KEYS_REFUSED: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, Refusal>>,
> = std::sync::LazyLock::new(Default::default);

fn refusals() -> std::sync::MutexGuard<'static, std::collections::HashMap<String, Refusal>> {
    OWN_KEYS_REFUSED.lock().unwrap_or_else(|p| p.into_inner())
}

/// Whether the keys this VTA holds for `did` are refused
/// ([`OWN_KEYS_REFUSED`]): they sign nothing.
pub fn own_keys_refused(did: &str) -> bool {
    refusals().contains_key(did)
}

/// Whether `public_key` (a `KeyRecord::public_key`) is material refused for
/// any of this VTA's DIDs.
pub fn own_material_refused(public_key: &str) -> bool {
    refusals().values().any(|r| r.material.contains(public_key))
}

/// Whether the key record `key_id`, of material `public_key`, is refused:
/// its material is refused, or every record of the DID it is named under
/// (the part of `key_id` before `#`) is.
pub fn own_record_refused(key_id: &str, public_key: &str) -> bool {
    let did = key_id.split('#').next().unwrap_or_default();
    refusals()
        .values()
        .any(|r| r.material.contains(public_key) || r.whole.contains(did))
}

/// Whether the store's door has anything to refuse: it reads a record only
/// then.
pub fn any_own_store_refusal() -> bool {
    refusals()
        .values()
        .any(|r| !r.material.is_empty() || !r.whole.is_empty())
}

/// Record that the host refused the keys held for `did`, whose material is
/// `material`, or (`false`) that they are no longer refused. A test's
/// shorthand for [`confirm_own_keys_refused`] and [`clear_own_keys_refused`].
pub fn set_own_keys_refused(did: &str, refused: bool) {
    if refused {
        confirm_own_keys_refused(did, &[]);
    } else {
        clear_own_keys_refused(did);
    }
}

/// The host refused the keys held for `did` (their material `material`) at
/// this moment.
pub fn confirm_own_keys_refused(did: &str, material: &[String]) {
    let mut all = refusals();
    let r = all.entry(did.to_string()).or_default();
    r.asked_at = Some(std::time::Instant::now());
    r.material.extend(material.iter().cloned());
}

/// A boot found a rotation of `did` held: its keys are presumed refused
/// until the host answers (#3284 sixth review, L20). Leaves a refusal
/// already recorded as it is.
pub fn presume_own_keys_refused(did: &str, material: &[String]) {
    let mut all = refusals();
    let r = all.entry(did.to_string()).or_default();
    r.material.extend(material.iter().cloned());
}

/// A boot could not read its staged rotations, so a rotation of `did` may be
/// held and which keys it holds is not known: every key record named under
/// one of `record_dids` (`did` itself, and for a `did:scid` the `did:webvh`
/// log its records are named under) is refused at the store's door, as are
/// `did`'s keys at the resolver's, until the first completion attempt reads
/// the staged rotations. Finding none, it clears the refusal with the
/// pending rotation; finding some, it narrows it to the material they
/// replace ([`narrow_presumed_own_refusal`]).
pub fn presume_all_own_keys_refused(did: &str, record_dids: &[String]) {
    let mut all = refusals();
    let r = all.entry(did.to_string()).or_default();
    r.whole.extend(record_dids.iter().cloned());
}

/// The completion has read the staged rotations of `did`: a refusal of
/// every record ([`presume_all_own_keys_refused`]) becomes a refusal of
/// `material`, the keys held at the methods they replace — what a boot that
/// read them presumes. A refusal by material alone is left as it is.
pub fn narrow_presumed_own_refusal(did: &str, material: &[String]) {
    if let Some(r) = refusals().get_mut(did)
        && !r.whole.is_empty()
    {
        r.whole.clear();
        r.material.extend(material.iter().cloned());
    }
}

/// The keys held for `did` are no longer refused: a completion replaced
/// them, or the host answered them.
pub fn clear_own_keys_refused(did: &str) {
    refusals().remove(did);
}

/// Whether the keys refused for `did` are due to be put to the host once
/// ([`asking_the_host`]): never yet (presumed at boot), or not for
/// [`OWN_REFUSAL_REASK_AFTER`] (L19). `false` when not refused.
pub fn own_reask_due(did: &str) -> bool {
    refusals().get(did).is_some_and(|r| {
        r.asked_at
            .is_none_or(|t| t.elapsed() >= OWN_REFUSAL_REASK_AFTER)
    })
}

/// The host did not answer the ask: a confirmed refusal waits for the next
/// re-ask from now; a presumed one stays due, since nothing was learned.
pub fn own_reask_unanswered(did: &str) {
    if let Some(r) = refusals().get_mut(did)
        && r.asked_at.is_some()
    {
        r.asked_at = Some(std::time::Instant::now());
    }
}

tokio::task_local! {
    /// The DID whose refused keys may sign inside [`asking_the_host`].
    static ASKING_THE_HOST: String;
}

/// Run `ask` — one `did/info` to `did`'s host — with the keys held for `did`
/// allowed to sign though refused: the one signature a refusal permits, so
/// that a refusal can end (#3284 sixth review, L19, L20). Its callers are
/// the completion's, and only when [`own_reask_due`].
pub async fn asking_the_host<F: std::future::Future>(did: &str, ask: F) -> F::Output {
    ASKING_THE_HOST.scope(did.to_string(), ask).await
}

/// Whether a signature by this VTA's own key for `did` is refused now: its
/// keys are refused, outside [`asking_the_host`].
pub fn own_signature_refused(did: &str) -> bool {
    own_keys_refused(did) && !ASKING_THE_HOST.try_with(|d| d == did).unwrap_or(false)
}

/// The refusal a signature by a retired own key meets
/// ([`own_keys_refused`]): what the operator reads names the cause, and the
/// way out (L19).
pub fn own_key_refused_message(did: &str) -> String {
    format!(
        "this VTA's key for {did} is retired: a rotation of the DID is published, or held at \
         boot, and not yet completed here. Nothing is signed with it until the rotation \
         completes, or the host answers it again; a refusal the published document never \
         confirms is put to the host again hourly, and a restart asks at once"
    )
}

/// The DIDs of this VTA whose own keys were replaced while pushes it signed
/// with them may still be queued (#3284 sixth review, L21): set by
/// [`replace_own_secrets`], cleared by the REST push drain once it has
/// re-issued them (`trust_task_push::reissue_unsent`). The push drains send
/// nothing for a DID here.
static OWN_PUSH_REISSUE_DUE: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<String>>,
> = std::sync::LazyLock::new(Default::default);

/// Whether the pushes `did` signed are due to be re-issued
/// ([`OWN_PUSH_REISSUE_DUE`]).
pub fn own_push_reissue_due(did: &str) -> bool {
    OWN_PUSH_REISSUE_DUE
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .contains(did)
}

/// Mark the pushes `did` signed due to be re-issued, or done.
pub fn set_own_push_reissue_due(did: &str, due: bool) {
    let mut set = OWN_PUSH_REISSUE_DUE
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if due {
        set.insert(did.to_string());
    } else {
        set.remove(did);
    }
}

/// Every read of this VTA's own secret `vm_id` from a resolver: `Err` with
/// the refusal when the keys of its DID are refused ([`own_signature_refused`]),
/// `Ok(None)` when the resolver does not hold it. The one door, pinned by
/// `tests/it/own_secret_census.rs` (#3284 sixth review, S8).
pub async fn own_secret<R: affinidi_tdk::secrets_resolver::SecretsResolver + ?Sized>(
    resolver: &R,
    vm_id: &str,
) -> Result<Option<Secret>, String> {
    let did = vm_id.split('#').next().unwrap_or_default();
    if own_signature_refused(did) {
        return Err(own_key_refused_message(did));
    }
    Ok(resolver.get_secret(vm_id).await)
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
    // Pushes queued and not yet handed off carry proofs by the keys just
    // retired: the push drains hold them until they are re-issued, signed by
    // the successors (#3284 sixth review, L21).
    for id in retired {
        if let Some((did, _)) = id.split_once('#') {
            set_own_push_reissue_due(did, true);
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
        // A refused key opens no session (#3284 sixth review, S8); the
        // supervisor's gate holds the connect before this, so this is the
        // belt.
        match own_secret(sr, id).await? {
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

    /// #3284 sixth review, S8, L19, L20: while the keys of a DID are refused,
    /// `own_secret` hands none of them out, except inside `asking_the_host`
    /// (the one `did/info` a refusal allows); a refusal presumed at boot is
    /// due to be asked at once, a confirmed one only after
    /// `OWN_REFUSAL_REASK_AFTER`; and an unanswered ask leaves a presumed
    /// refusal due.
    #[tokio::test]
    async fn a_refused_own_key_is_handed_out_only_to_ask_the_host() {
        let did = format!("did:example:own-{}", uuid::Uuid::new_v4());
        let id = format!("{did}#key-0");
        let (resolver, _h) = ThreadedSecretsResolver::new(None).await;
        resolver.insert(secret(&id, 7)).await;
        assert!(
            own_secret(&resolver, &id).await.unwrap().is_some(),
            "not refused"
        );

        presume_own_keys_refused(&did, &["z6MkHeld".to_string()]);
        assert!(own_secret(&resolver, &id).await.is_err(), "refused");
        assert!(own_material_refused("z6MkHeld"));
        assert!(!own_material_refused("z6MkSuccessor"));
        assert!(own_reask_due(&did), "a presumed refusal is asked at once");
        let inside = asking_the_host(&did, async { own_secret(&resolver, &id).await }).await;
        assert!(inside.unwrap().is_some(), "the one ask may sign");
        let other = format!("{did}x");
        let elsewhere = asking_the_host(&other, async { own_secret(&resolver, &id).await }).await;
        assert!(
            elsewhere.is_err(),
            "an ask for another DID does not lift it"
        );
        own_reask_unanswered(&did);
        assert!(
            own_reask_due(&did),
            "unanswered, a presumed refusal stays due"
        );

        confirm_own_keys_refused(&did, &[]);
        assert!(!own_reask_due(&did), "a confirmed refusal waits");
        own_reask_unanswered(&did);
        assert!(!own_reask_due(&did));
        refusals().get_mut(&did).unwrap().asked_at =
            Some(std::time::Instant::now() - OWN_REFUSAL_REASK_AFTER);
        assert!(own_reask_due(&did), "and is asked again after the interval");

        clear_own_keys_refused(&did);
        assert!(
            own_secret(&resolver, &id).await.unwrap().is_some(),
            "cleared"
        );
        assert!(!own_material_refused("z6MkHeld"));
    }
}
