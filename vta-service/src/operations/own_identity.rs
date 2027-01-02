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
    /// Key records refused by name, whatever their material: set when a boot
    /// could not read its staged rotations, so which material is held is not
    /// known. Narrowed to `material` by the first completion attempt that
    /// reads them ([`narrow_presumed_own_refusal`]), or cleared with the rest.
    records: Option<RecordsRefused>,
}

/// The key records refused by name after a boot that could not read its
/// staged rotations ([`presume_all_own_keys_refused`]).
///
/// A record is named by its key id, `<DID>#<fragment>`: every key record
/// the VTA loads as its own identity is (`SelfKeys`' record ids, for every
/// method). A record of the same material under another id — imported, or
/// minted at an explicit path — is refused by the store's door while these
/// stand, by comparing material with the records named here
/// (`key_custody::own_refused_material`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RecordsRefused {
    /// Records named under one of these DIDs.
    pub dids: std::collections::BTreeSet<String>,
    /// Records named under a `did:webvh` or `did:scid` carrying one of these
    /// SCIDs: a `did:scid` VTA's records are named under its `did:webvh` log,
    /// which a boot that cannot read its store may not be able to name.
    pub scids: std::collections::BTreeSet<String>,
    /// Every record, of every DID: the VTA's own DID could not be read for
    /// what names its records (a `did:scid` with no SCID).
    pub every_record: bool,
}

impl RecordsRefused {
    /// The records that could be the VTA's own for `did`, named from the DID
    /// alone, with no store read (the read that failed is what put the boot
    /// here): those under `did`, and under any `did:webvh` or `did:scid`
    /// carrying its SCID — which is where a `did:scid` VTA's records are
    /// named, under its `did:webvh` log, whether or not that log can be read
    /// now. A `did:scid` carrying no SCID could name its records anywhere, so
    /// every record is refused, and a `security_alert` raised.
    pub fn of_own_did(did: &str) -> Self {
        let mut out = Self::default();
        out.dids.insert(did.to_string());
        match vta_sdk::did_scid::scid_of(did) {
            Some(scid) => {
                out.scids.insert(scid.to_string());
            }
            None if vta_sdk::did_scid::is_scid(did) => {
                tracing::error!(
                    security_alert = true,
                    did,
                    "this VTA's did:scid carries no SCID, so which key records are its own is \
                     not known: every key record is refused until the first completion attempt \
                     reads the staged rotations"
                );
                out.every_record = true;
            }
            None => {}
        }
        out
    }

    /// Whether a record named under `key_did` is refused.
    fn names(&self, key_did: &str) -> bool {
        self.every_record
            || self.dids.contains(key_did)
            || vta_sdk::did_scid::scid_of(key_did).is_some_and(|s| self.scids.contains(s))
    }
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

/// The key a refusal and a pending own rotation are held under for `did`:
/// one identity whatever form names it. A `did:scid` VTA is configured by
/// its `did:scid`, signs as it, and its records and log are its `did:webvh`
/// log DID's — the same log, by the SCID both carry (a SCID is the
/// self-certifying hash of the log's genesis entry). So a DID carrying a
/// SCID is held under it; any other (a `did:webs`, a `did:key`) under
/// itself. Without this a refusal recorded by the rotation code under the
/// log DID was never seen by a door asking under the `did:scid`, and the
/// reverse (#3292 re-review, N-S1).
pub fn own_identity_key(did: &str) -> String {
    let did = did.split('#').next().unwrap_or(did);
    match vta_sdk::did_scid::scid_of(did) {
        Some(scid) => format!("scid:{scid}"),
        None => did.to_string(),
    }
}

fn refusals() -> std::sync::MutexGuard<'static, std::collections::HashMap<String, Refusal>> {
    OWN_KEYS_REFUSED.lock().unwrap_or_else(|p| p.into_inner())
}

/// Whether the keys this VTA holds for `did` are refused
/// ([`OWN_KEYS_REFUSED`], or a raise of the identity in flight:
/// [`own_raise_in_flight`]): they sign nothing.
pub fn own_keys_refused(did: &str) -> bool {
    refusals().contains_key(&own_identity_key(did)) || own_raise_in_flight(did)
}

/// The identities of this VTA whose raise to key assurance level 2
/// (`vta/dids/upgrade`, VTI-KEY-147) is past its publish and not yet switched
/// in process: the host may serve the level-2 document, which no longer lists
/// the level-1 keys the VTA holds, and the level-2 keys are not installed yet
/// (`did_webvh::own_raise`). While an identity is here every key held for it
/// is refused at every door [`own_keys_refused`] guards — [`own_secret`], the
/// messaging SDK's resolver, the connect — so a retired level-1 key signs,
/// decrypts and authenticates nothing (VTI-KEY-125, the retired-key rule).
/// Entered at the publish, and left only through `own_raise::switch_in`,
/// once the raise is committed and the switch to the level-2 keys has run, or
/// — for a raise an operator withdrew (`vta key-roles plans discard`, on a
/// recorded read of the host serving the pre-raise log), which a boot holds in
/// flight — once a read of the host's public log shows it does not serve the
/// raise (`own_raise::settle_withdrawn`). Never cleared by an own rotation's
/// completion ([`clear_own_keys_refused`]), which is a different change.
/// Process state: a boot finding a raise held or withdrawn enters it again
/// (`own_raise::held_at_boot`).
static OWN_RAISES_IN_FLIGHT: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<String>>,
> = std::sync::LazyLock::new(Default::default);

fn raises_in_flight() -> std::sync::MutexGuard<'static, std::collections::HashSet<String>> {
    OWN_RAISES_IN_FLIGHT
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

/// Whether a raise of `did`, this VTA's own identity, is in flight
/// ([`OWN_RAISES_IN_FLIGHT`]).
pub fn own_raise_in_flight(did: &str) -> bool {
    raises_in_flight().contains(&own_identity_key(did))
}

/// Whether any raise of this VTA's own identity is in flight: `GET /readyz`
/// answers `503` while one is, and turns back once it is settled (R6.2).
pub fn any_own_raise_in_flight() -> bool {
    !raises_in_flight().is_empty()
}

/// A raise of `did` is past its publish: every key held for it is refused
/// until [`end_own_raise`].
pub fn begin_own_raise(did: &str) {
    raises_in_flight().insert(own_identity_key(did));
}

/// The raise of `did` is settled: switched to the level-2 keys, or a
/// withdrawn raise read as not served ([`OWN_RAISES_IN_FLIGHT`]).
pub fn end_own_raise(did: &str) {
    raises_in_flight().remove(&own_identity_key(did));
}

/// Whether `public_key` (a `KeyRecord::public_key`) is material refused for
/// any of this VTA's DIDs: refused while a rotation is pending, retired from
/// its live secrets for good, or withdrawn by a failed switch until a switch
/// installs it again ([`own_secret_retired`]) — so a load from the key store
/// refuses it as every other door does (#3342 re-review, L-J).
pub fn own_material_refused(public_key: &str) -> bool {
    // One lock at a time: the sets are taken in other orders elsewhere.
    let pending = refusals().values().any(|r| r.material.contains(public_key));
    let named = |m: &RetiredMaterial| m.multibase.as_deref() == Some(public_key);
    pending
        || retired_own().iter().any(named)
        || (ADMITTING_WITHDRAWN.try_with(|_| ()).is_err() && withdrawn_own().iter().any(named))
}

tokio::task_local! {
    /// Set only around the loads of a switch to the keys the document lists
    /// (`own_key_switch::load_own_live_keys`): the one reader that may load
    /// withdrawn material, because installing it is what re-admits it. Retired
    /// material stays refused inside it.
    static ADMITTING_WITHDRAWN: ();
}

/// Run `load` — a switch's load of the keys its document lists — where the
/// key store's door does not refuse material a failed switch withdrew
/// ([`WITHDRAWN_OWN_SECRETS`]). Material retired for good is still refused.
pub async fn admitting_withdrawn<F: std::future::Future>(load: F) -> F::Output {
    ADMITTING_WITHDRAWN.scope((), load).await
}

/// One own secret taken out of the live holders for good
/// ([`RETIRED_OWN_SECRETS`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RetiredMaterial {
    /// The identity the secret was held for ([`own_identity_key`]).
    identity: String,
    /// Its public key bytes: what names the material whatever id a copy of
    /// the secret carries, for every key type (ML-KEM-1024 included).
    public: Vec<u8>,
    /// Its public key multibase, where the key type has one: how a key record
    /// names the same material (`KeyRecord::public_key`).
    multibase: Option<String>,
}

impl RetiredMaterial {
    /// Whether `other` is the same key material, whatever identity or id it
    /// was held under.
    fn same_key(&self, other: &RetiredMaterial) -> bool {
        self.public == other.public
            || (self.multibase.is_some() && self.multibase == other.multibase)
    }
}

/// The material of every own secret this process took out of its live
/// holders: a rotation replaced it, or a switch to changed key ids retired
/// it ([`replace_own_secrets`], [`switch_own_keys`]). Never cleared while the
/// process lives: a retired key is never resurrected (VTI-KEY-122,
/// VTI-KEY-125). A copy of such a secret taken before it left the holders —
/// by a request in flight across a switch — is refused when it is used:
/// [`own_secret`] does not hand it out, the messaging SDK's resolver answers
/// nothing for it, and every signer of the VTA's own documents checks it at
/// the moment it signs ([`own_secret_retired`]). A restart reads the keys
/// from the document and the store, where the replaced records are no longer
/// active.
static RETIRED_OWN_SECRETS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<RetiredMaterial>>,
> = std::sync::LazyLock::new(Default::default);

fn retired_own() -> std::sync::MutexGuard<'static, std::collections::HashSet<RetiredMaterial>> {
    RETIRED_OWN_SECRETS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

fn retired_material_of(secret: &Secret) -> RetiredMaterial {
    let did = secret.id.split('#').next().unwrap_or_default();
    RetiredMaterial {
        identity: own_identity_key(did),
        public: secret.get_public_bytes().to_vec(),
        multibase: secret.get_public_keymultibase().ok(),
    }
}

/// Retire `secret`'s material for good ([`RETIRED_OWN_SECRETS`]).
pub(crate) fn retire_own_material(secret: &Secret) {
    let material = retired_material_of(secret);
    withdrawn_own().remove(&material);
    retired_own().insert(material);
}

/// The material of every own secret a failed switch to changed key ids took
/// out of the live holders without proving the document no longer lists it
/// (`own_key_switch`, #3342 review S1): the document could not be read, or
/// it lists the same material under another id (a raise carries the
/// ML-KEM-1024 key, and `#key-0` under `previousKeys: keep`, to new ids).
/// Refused at every door exactly as retired material is
/// ([`own_secret_retired`]), but not retired: a later switch whose strict read
/// lists the material installs it under its listed id
/// ([`switch_own_keys`]), and one whose strict read proves it unlisted
/// retires it for good ([`retire_withdrawn_unlisted`]). Key-store loads are
/// held by the records' own status, never by this set, so the switch can
/// derive the listed record that carries the material.
static WITHDRAWN_OWN_SECRETS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<RetiredMaterial>>,
> = std::sync::LazyLock::new(Default::default);

fn withdrawn_own() -> std::sync::MutexGuard<'static, std::collections::HashSet<RetiredMaterial>> {
    WITHDRAWN_OWN_SECRETS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

/// Whether `secret` is the material of an own key this process retired for
/// good ([`RETIRED_OWN_SECRETS`]) or withdrew pending a switch
/// ([`WITHDRAWN_OWN_SECRETS`]): either way it signs, decrypts and
/// authenticates nothing, whatever id it is held or carried under.
pub fn own_secret_retired(secret: &Secret) -> bool {
    let material = retired_material_of(secret);
    own_secret_retired_for_good(secret) || withdrawn_own().contains(&material)
}

/// Whether `secret` is material retired for good ([`RETIRED_OWN_SECRETS`]):
/// never installed again, under any id. Material only withdrawn by a failed
/// switch is not: a switch whose document lists it installs it.
pub fn own_secret_retired_for_good(secret: &Secret) -> bool {
    let set = retired_own();
    !set.is_empty() && set.contains(&retired_material_of(secret))
}

/// Retire for good every own secret of `did`'s identity a failed switch
/// withdrew whose material a successful strict read of the document proves
/// unlisted: `listed` is every public key multibase the document lists now.
/// Withdrawn material it lists stays withdrawn until a switch installs it.
pub(crate) fn retire_withdrawn_unlisted(did: &str, listed: &std::collections::BTreeSet<String>) {
    let identity = own_identity_key(did);
    let mut withdrawn = withdrawn_own();
    let unlisted: Vec<RetiredMaterial> = withdrawn
        .iter()
        .filter(|m| {
            m.identity == identity && !m.multibase.as_ref().is_some_and(|mb| listed.contains(mb))
        })
        .cloned()
        .collect();
    let mut retired = retired_own();
    for material in unlisted {
        withdrawn.remove(&material);
        retired.insert(material);
    }
}

/// Whether any own material of `did`'s identity is withdrawn pending a switch.
#[cfg(test)]
pub(crate) fn own_material_withdrawn(did: &str) -> bool {
    let identity = own_identity_key(did);
    withdrawn_own().iter().any(|m| m.identity == identity)
}

/// [`own_secret_retired`] for an Ed25519 signing key already taken out of
/// its secret (the audit checkpoint signer), held under `vm_id`.
pub fn own_signing_key_retired(vm_id: &str, key: &ed25519_dalek::SigningKey) -> bool {
    let did = vm_id.split('#').next().unwrap_or_default();
    let identity = own_identity_key(did);
    let public = key.verifying_key().to_bytes();
    let matches = |m: &RetiredMaterial| m.identity == identity && m.public == public;
    // One set's lock at a time: `retire_withdrawn_unlisted` takes both.
    let retired = retired_own().iter().any(matches);
    retired || withdrawn_own().iter().any(matches)
}

/// The refusal a retired own key meets when a holder of a copy tries to use
/// it ([`own_secret_retired`]).
pub fn own_key_retired_message(id: &str) -> String {
    format!(
        "this VTA's key {id} was retired from its live secrets: its identity switched to the \
         keys its published document lists now, and a retired key is used for nothing"
    )
}

/// Whether the key record `key_id` is refused by name ([`RecordsRefused`]):
/// answered from the id alone, before any read.
pub fn own_record_named_refused(key_id: &str) -> bool {
    let did = key_id.split('#').next().unwrap_or_default();
    refusals()
        .values()
        .any(|r| r.records.as_ref().is_some_and(|n| n.names(did)))
}

/// Whether any key record is refused by name ([`RecordsRefused`]).
pub fn any_own_records_refused() -> bool {
    refusals().values().any(|r| r.records.is_some())
}

/// Whether the store's door has anything to refuse: material refused while a
/// rotation is pending, records refused by name, or own material retired or
/// withdrawn from the live holders.
pub fn any_own_store_refusal() -> bool {
    let pending = refusals()
        .values()
        .any(|r| !r.material.is_empty() || r.records.is_some());
    pending || !retired_own().is_empty() || !withdrawn_own().is_empty()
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
    let r = all.entry(own_identity_key(did)).or_default();
    r.asked_at = Some(std::time::Instant::now());
    r.material.extend(material.iter().cloned());
}

/// A boot found a rotation of `did` held: its keys are presumed refused
/// until the host answers (#3284 sixth review, L20). Leaves a refusal
/// already recorded as it is.
pub fn presume_own_keys_refused(did: &str, material: &[String]) {
    let mut all = refusals();
    let r = all.entry(own_identity_key(did)).or_default();
    r.material.extend(material.iter().cloned());
}

/// A boot could not read its staged rotations, so a rotation of `did` may be
/// held and which keys it holds is not known: every key record `records`
/// names is refused at the store's door, as are `did`'s keys at the
/// resolver's, until the first completion attempt reads the staged
/// rotations. Finding none, it clears the refusal with the pending rotation;
/// finding some, it narrows it to the material they replace
/// ([`narrow_presumed_own_refusal`]). The names add to any already refused.
pub fn presume_all_own_keys_refused(did: &str, records: RecordsRefused) {
    let mut all = refusals();
    let r = all.entry(own_identity_key(did)).or_default();
    let held = r.records.get_or_insert_with(Default::default);
    held.dids.extend(records.dids);
    held.scids.extend(records.scids);
    held.every_record |= records.every_record;
    NAMES_GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

/// Bumped whenever the records refused by name change, so a cache of their
/// material ([`named_material_cached`]) is never read across a change.
static NAMES_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The material of the records refused by name, as last scanned, the
/// [`NAMES_GENERATION`] it was scanned at, and the key store it was read
/// from and its write ticket then (`KeyspaceHandle::cache_scope`,
/// `cache_ticket`). A ticket counts one keyspace's writes, so the scope keeps
/// two stores in one process (tests) from reading each other's scan (#3292
/// review, L-b).
type NamedMaterial = (u64, (u64, u64), std::collections::BTreeSet<String>);
static NAMED_MATERIAL: std::sync::Mutex<Option<NamedMaterial>> = std::sync::Mutex::new(None);

/// The generation of the records refused by name now: read before a scan
/// of their material, and handed to [`cache_named_material`] with it.
pub fn names_generation() -> u64 {
    NAMES_GENERATION.load(std::sync::atomic::Ordering::SeqCst)
}

/// The material of the records refused by name, if scanned since they last
/// changed and since the key store was last written (`ticket`: the store's
/// `(cache_scope, cache_ticket)` now) (#3292 re-review, N-L1: one scan per
/// refusal state, not one per key load).
pub fn named_material_cached(ticket: (u64, u64)) -> Option<std::collections::BTreeSet<String>> {
    let cache = NAMED_MATERIAL.lock().unwrap_or_else(|p| p.into_inner());
    cache
        .as_ref()
        .filter(|(g, t, _)| *g == names_generation() && *t == ticket)
        .map(|(_, _, m)| m.clone())
}

/// Keep `material`, a complete scan made at `generation` of the key store
/// `ticket` names (`(cache_scope, cache_ticket)`). Never keep a scan that
/// failed: a failed scan refuses, and the next load scans again.
pub fn cache_named_material(
    generation: u64,
    ticket: (u64, u64),
    material: std::collections::BTreeSet<String>,
) {
    *NAMED_MATERIAL.lock().unwrap_or_else(|p| p.into_inner()) =
        Some((generation, ticket, material));
}

/// The completion has read the staged rotations of `did`, and every record
/// they replace: a refusal by name ([`presume_all_own_keys_refused`])
/// becomes a refusal of `material`, the keys held at the methods they
/// replace — what a boot that read them presumes. Only a complete read may
/// narrow it: a caller that failed to read one of them keeps the refusal by
/// name. A refusal by material alone is left as it is.
pub fn narrow_presumed_own_refusal(did: &str, material: &[String]) {
    if let Some(r) = refusals().get_mut(&own_identity_key(did))
        && r.records.take().is_some()
    {
        r.material.extend(material.iter().cloned());
        NAMES_GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The keys held for `did` are no longer refused: a completion replaced
/// them, or the host answered them.
pub fn clear_own_keys_refused(did: &str) {
    if refusals().remove(&own_identity_key(did)).is_some() {
        NAMES_GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Whether the keys refused for `did` are due to be put to the host once
/// ([`asking_the_host`]): never yet (presumed at boot), or not for
/// [`OWN_REFUSAL_REASK_AFTER`] (L19). `false` when not refused.
pub fn own_reask_due(did: &str) -> bool {
    refusals().get(&own_identity_key(did)).is_some_and(|r| {
        r.asked_at
            .is_none_or(|t| t.elapsed() >= OWN_REFUSAL_REASK_AFTER)
    })
}

/// The host did not answer the ask: a confirmed refusal waits for the next
/// re-ask from now; a presumed one stays due, since nothing was learned.
pub fn own_reask_unanswered(did: &str) {
    if let Some(r) = refusals().get_mut(&own_identity_key(did))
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
    ASKING_THE_HOST.scope(own_identity_key(did), ask).await
}

/// Whether a signature by this VTA's own key for `did` is refused now: its
/// keys are refused, outside [`asking_the_host`].
pub fn own_signature_refused(did: &str) -> bool {
    own_keys_refused(did)
        && !ASKING_THE_HOST
            .try_with(|d| *d == own_identity_key(did))
            .unwrap_or(false)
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
/// nothing for a DID here. Keyed by identity ([`own_identity_key`]), like
/// the refusals: a `did:scid` VTA's drains ask under its configured
/// `did:scid`, whatever form named the keys replaced (#3292 review, L-a).
static OWN_PUSH_REISSUE_DUE: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<String>>,
> = std::sync::LazyLock::new(Default::default);

/// Whether the pushes `did` signed are due to be re-issued
/// ([`OWN_PUSH_REISSUE_DUE`]).
pub fn own_push_reissue_due(did: &str) -> bool {
    OWN_PUSH_REISSUE_DUE
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .contains(&own_identity_key(did))
}

/// Mark the pushes `did` signed due to be re-issued, or done.
pub fn set_own_push_reissue_due(did: &str, due: bool) {
    let mut set = OWN_PUSH_REISSUE_DUE
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if due {
        set.insert(own_identity_key(did));
    } else {
        set.remove(&own_identity_key(did));
    }
}

/// The ids the VTA registers one of its own secrets under, `vta_did` its
/// configured DID: the method id in its document — under the bare DID, for a
/// did:scid (VTI-KEY-161) — and, where the configured DID carries a `src`,
/// the same id with it, which is how this VTA names the key when it signs as
/// that DID URL (VTI-KEY-163).
pub fn self_secret_ids(vta_did: &str, fragment: &str) -> Vec<String> {
    let bare = format!("{}#{fragment}", vta_sdk::did_scid::strip_src(vta_did));
    let presented = format!("{vta_did}#{fragment}");
    if presented == bare {
        vec![bare]
    } else {
        vec![bare, presented]
    }
}

/// The ids the running VTA holds the secret of its own key record
/// `record_id` under, `vta_did` its configured DID. Key records are named by
/// the method ids of the log that minted them: a `did:scid` VTA's by its
/// `did:webvh` log's (`did:webvh:<scid>:host#key-0`), while its live secrets
/// are registered under the `did:scid`'s ([`self_secret_ids`]). A rotation
/// that swapped the log's ids would leave the replaced keys live under the
/// ids every signer reads. A record of another identity keeps its own id.
pub fn live_secret_ids(vta_did: &str, record_id: &str) -> Vec<String> {
    match record_id.split_once('#') {
        Some((did, fragment)) if own_identity_key(did) == own_identity_key(vta_did) => {
            self_secret_ids(vta_did, fragment)
        }
        _ => vec![record_id.to_string()],
    }
}

/// `retired` (key record ids) and `installed` (secrets named by record id)
/// as the running VTA holds them ([`live_secret_ids`]): what
/// [`replace_own_secrets`] takes out of and puts into every holder.
pub fn as_live_secrets(
    vta_did: &str,
    retired: &[String],
    installed: Vec<Secret>,
) -> (Vec<String>, Vec<Secret>) {
    let retired = retired
        .iter()
        .flat_map(|id| live_secret_ids(vta_did, id))
        .collect();
    let installed = installed
        .into_iter()
        .flat_map(|secret| {
            live_secret_ids(vta_did, &secret.id)
                .into_iter()
                .map(move |id| {
                    let mut s = secret.clone();
                    s.id = id;
                    s
                })
        })
        .collect();
    (retired, installed)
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
    match resolver.get_secret(vm_id).await {
        // Read in the moment between a switch retiring it and taking it out
        // of the holders: refused, never handed out.
        Some(secret) if own_secret_retired(&secret) => Err(own_key_retired_message(vm_id)),
        held => Ok(held),
    }
}

/// Whether a secret id names a key of this VTA's own that is refused now
/// ([`own_keys_refused`]). Unlike [`own_signature_refused`], the one ask a
/// refusal allows ([`asking_the_host`]) does not lift it: that ask signs
/// through [`own_secret`] in its own task, never through the messaging SDK.
fn own_id_refused(secret_id: &str) -> bool {
    let did = secret_id.split('#').next().unwrap_or_default();
    !did.is_empty() && own_keys_refused(did)
}

/// The resolver to hand the messaging SDK (a TDK's `with_secrets_resolver`)
/// in place of `shared`, the process's store of this VTA's own secrets.
///
/// The SDK reads a secret from its resolver inside its own code — to unpack
/// an authcrypt JWE, to pack one as the VTA, to authenticate to a mediator —
/// so [`own_secret`] never sees those reads. This one is answered by a task
/// that refuses, at the SDK's one door, every read of an own key while it is
/// refused (#3298 review, M1; VTI-KEY-125, the retired-key rule): a
/// `get_secret` answers `None` and a `find_secrets` leaves the id out, so
/// nothing is decrypted, packed or authenticated with a retired key, whatever
/// the SDK path. Fails closed: when `shared` cannot answer, nothing is
/// answered either. Writes and removals pass through to `shared` in order,
/// so the store stays one store; the SDK's `Terminate` ends only this task.
///
/// Any end of the task while a handle to it lives, the SDK's `Terminate`
/// included, is raised as a security alert ([`gated_sdk_resolver_audited`]
/// also audits it).
pub async fn gated_sdk_resolver(shared: ThreadedSecretsResolver) -> ThreadedSecretsResolver {
    gated_sdk_resolver_audited(shared, None).await
}

/// The audit action recorded when the task behind [`gated_sdk_resolver`]
/// ends unexpectedly (#3298 review, low 2): every secret read the messaging
/// SDK makes through it now fails, closed, so unpacking, packing and mediator
/// authentication stop until the VTA restarts.
pub const SDK_RESOLVER_STOPPED_ACTION: &str = "own_identity.sdk_resolver_stopped";

/// [`gated_sdk_resolver`], with the audit sink an unexpected end of its task
/// is recorded to (#3298 review, low 2).
///
/// The task fails closed whatever ends it, but a dead door must not be a
/// silent one: a panic, a cancellation or the SDK's `Terminate` is logged
/// with `security_alert = true` and, when `audit` is given, recorded as
/// [`SDK_RESOLVER_STOPPED_ACTION`]. A `Terminate` is unexpected too: nothing
/// in vta-service shuts down `AppState.atm` while the process lives (#3306
/// review). The task's channel closing is not such an end: it closes only
/// once every handle to this resolver is dropped, when nothing is left to
/// read through it.
pub async fn gated_sdk_resolver_audited(
    shared: ThreadedSecretsResolver,
    audit: Option<vta_audit::SharedAuditSink>,
) -> ThreadedSecretsResolver {
    let (tx, rx) = tokio::sync::mpsc::channel(32);
    let proxy = tokio::spawn(serve_gated_sdk_resolver(shared, rx));
    tokio::spawn(async move {
        report_gated_resolver_end(proxy.await, audit.as_ref()).await;
    });
    ThreadedSecretsResolver::new(Some(tx)).await.0
}

/// How the task behind [`gated_sdk_resolver`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GatedResolverEnd {
    /// The SDK sent `Terminate`.
    Terminated,
    /// Every handle to the resolver was dropped.
    Closed,
}

async fn serve_gated_sdk_resolver(
    shared: ThreadedSecretsResolver,
    mut rx: tokio::sync::mpsc::Receiver<affinidi_tdk::secrets_resolver::task::SecretTaskCommand>,
) -> GatedResolverEnd {
    use affinidi_tdk::secrets_resolver::task::SecretTaskCommand as Cmd;
    while let Some(cmd) = rx.recv().await {
        match cmd {
            Cmd::GetSecret { key_id, tx } => {
                let answer = if own_id_refused(&key_id) {
                    tracing::error!(
                        security_alert = true,
                        key_id = %key_id,
                        "the messaging SDK asked for a retired key of this VTA's own; refused"
                    );
                    None
                } else {
                    match shared.try_get_secret(&key_id).await.unwrap_or(None) {
                        // Retired by a switch, and not yet out of the store.
                        Some(s) if own_secret_retired(&s) => {
                            tracing::error!(
                                security_alert = true,
                                key_id = %key_id,
                                "the messaging SDK asked for a retired key of this VTA's own; \
                                 refused"
                            );
                            None
                        }
                        held => held,
                    }
                };
                let _ = tx.send(answer);
            }
            Cmd::FindSecrets { keys, tx } => {
                let mut open = Vec::with_capacity(keys.len());
                for k in keys {
                    if own_id_refused(&k) {
                        continue;
                    }
                    // A retired secret is not "held" when the SDK chooses the
                    // key to pack or unpack with; a failed read answers
                    // nothing (fails closed).
                    if let Ok(held) = shared.try_get_secret(&k).await
                        && !held.as_ref().is_some_and(own_secret_retired)
                    {
                        open.push(k);
                    }
                }
                let _ = tx.send(shared.try_find_secrets(&open).await.unwrap_or_default());
            }
            Cmd::AddSecret { secret } => {
                let _ = shared.try_insert_vec(&[secret]).await;
            }
            Cmd::AddSecrets { secrets } => {
                let _ = shared.try_insert_vec(&secrets).await;
            }
            Cmd::RemoveSecret { key_id } => {
                let _ = shared.try_remove_secret(&key_id).await;
            }
            Cmd::SecretsStored { tx } => {
                // Dropping `tx` on a failure fails the caller's wait.
                if let Ok(n) = shared.try_len().await {
                    let _ = tx.send(n);
                }
            }
            Cmd::Terminate => return GatedResolverEnd::Terminated,
        }
    }
    GatedResolverEnd::Closed
}

/// Raise an unexpected end of the gated resolver's task (the SDK's
/// `Terminate`, a panic or a cancellation): a security alert and, when a sink
/// is given, an audit entry. Only every handle being dropped is expected.
/// `true` when it alerted.
async fn report_gated_resolver_end(
    end: Result<GatedResolverEnd, tokio::task::JoinError>,
    audit: Option<&vta_audit::SharedAuditSink>,
) -> bool {
    let terminated = matches!(end, Ok(GatedResolverEnd::Terminated));
    let cause = match end {
        // Nothing in vta-service shuts down `AppState.atm`, the one ATM whose
        // TDK holds this resolver, while the process lives (#3306 review): a
        // `Terminate` is as unexpected as a panic, and leaves every later SDK
        // read failing closed just the same.
        Ok(GatedResolverEnd::Terminated) => "was terminated by the messaging SDK",
        Ok(GatedResolverEnd::Closed) => {
            tracing::debug!("every handle to the messaging SDK's secrets resolver was dropped");
            return false;
        }
        Err(e) if e.is_panic() => "panicked",
        Err(_) => "was cancelled",
    };
    // A `Terminate` is a deliberate stop by the SDK, so a warning; a panic or
    // a cancellation is a fault, so an error. Both are security alerts.
    if terminated {
        tracing::warn!(
            security_alert = true,
            cause,
            "the messaging SDK's secrets resolver task {cause}; every own-key read the SDK makes \
             (unpack, authcrypt pack, mediator authentication) now fails closed until the VTA \
             restarts"
        );
    } else {
        tracing::error!(
            security_alert = true,
            cause,
            "the messaging SDK's secrets resolver task {cause}; every own-key read the SDK makes \
             (unpack, authcrypt pack, mediator authentication) now fails closed until the VTA \
             restarts"
        );
    }
    if let Some(sink) = audit {
        vta_audit::record_with_detail_best_effort(
            sink,
            SDK_RESOLVER_STOPPED_ACTION,
            "system:own-identity",
            None,
            "failure",
            Some("messaging-sdk"),
            None,
            Some(&format!("the gated secrets resolver task {cause}")),
        )
        .await;
    }
    true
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

    /// The ids this VTA signs and decrypts as now ([`LiveOwnKeys`]), which a
    /// switch to changed ids replaces ([`switch_own_keys`]). Required, with
    /// no default, for the same reason as [`Self::end_sessions`]: a holder of
    /// the running VTA's secrets that forgot it would leave every signer on
    /// the retired ids. `None` for a holder that is no running VTA's (a
    /// list of resolvers in a test, the offline CLI's signer).
    fn live_keys(&self) -> Option<LiveOwnKeys>;
}

/// The method ids the running VTA signs, authenticates and decrypts as
/// itself under (VTI-KEY-150): its authentication key (`signing`: the
/// `operational` key of a key-role identity, `#key-0` of a level-1
/// did:webvh), its key-agreement key, and every id one of its own secrets is
/// held under in the live holders (`held`: both forms of each for a did:scid
/// with a `src`, the ML-KEM-1024 keys included). One value, swapped whole
/// ([`LiveOwnKeys`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct OwnKeyIds {
    /// The authentication key's method id: every Trust Task reply, request
    /// and push this VTA signs, its audit checkpoints, its DIDComm sender.
    pub signing: Option<String>,
    /// The key-agreement key's method id: DIDComm authcrypt and TSP.
    pub key_agreement: Option<String>,
    /// Every id an own secret is held under in the live holders.
    pub held: std::collections::BTreeSet<String>,
    /// The ML-DSA authentication key every Trust Task reply also carries a
    /// proof by (`vta/contexts/secrets/2.0` *Conformance* item 10), read from
    /// the own document when the ids are: one snapshot with `signing`.
    pub reply_pq: ReplyPqKey,
}

/// What the VTA's own document says about the post-quantum proof its replies
/// carry beside the operational key's (`vta/contexts/secrets/2.0`
/// *Conformance* item 10): a client of a DID listing an ML-DSA
/// `authentication` key refuses a reply without one (producer item 4). Read at
/// boot, at every switch of the own keys and after an in-place posture change
/// (`self_keys::reply_pq_key`), never per reply.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplyPqKey {
    /// The document lists no ML-DSA authentication key: one classical proof.
    #[default]
    None,
    /// Every reply also carries a proof by this ML-DSA-65 key (its method id),
    /// and so does a request to a recipient that needs it.
    MlDsa65(String),
    /// [`Self::MlDsa65`] of an identity whose posture is `pq`: every request
    /// carries the proof too, whoever it is for, because every verifier refuses
    /// one classical proof by such a signer.
    MlDsa65Always(String),
    /// The document lists an ML-DSA authentication key of another parameter
    /// set and none of ML-DSA-65, the one the VTA mints for its own identity
    /// and loads: a reply cannot carry the proof its clients require, so a
    /// success is withheld rather than signed short.
    NotSignable,
    /// A raised did:webvh own identity (its raise marker set, or unreadable)
    /// whose document could not be read: whether its replies need an ML-DSA
    /// proof is unknown, so a success is withheld rather than signed
    /// classical-only. A did:webs or level-1 own identity whose document
    /// cannot be read is `None`: neither can list an ML-DSA key, since only a
    /// posture change of a did:webvh key-role identity adds one.
    Unreadable,
}

impl ReplyPqKey {
    /// The method id of the ML-DSA-65 key replies carry a proof by.
    pub fn ml_dsa_65(&self) -> Option<&str> {
        match self {
            Self::MlDsa65(id) | Self::MlDsa65Always(id) => Some(id),
            Self::None | Self::NotSignable | Self::Unreadable => None,
        }
    }
}

impl OwnKeyIds {
    /// Ids naming `signing` and `key_agreement`, holding `held`.
    pub fn new(
        signing: Option<String>,
        key_agreement: Option<String>,
        held: impl IntoIterator<Item = String>,
    ) -> Self {
        let mut held: std::collections::BTreeSet<String> = held.into_iter().collect();
        held.extend(signing.iter().cloned());
        held.extend(key_agreement.iter().cloned());
        Self {
            signing,
            key_agreement,
            held,
            reply_pq: ReplyPqKey::None,
        }
    }

    /// These ids, with replies carrying the post-quantum proof `reply_pq`
    /// says.
    #[must_use]
    pub fn with_reply_pq(mut self, reply_pq: ReplyPqKey) -> Self {
        self.reply_pq = reply_pq;
        self
    }
}

/// The running VTA's own key ids, shared by every clone of its state and by
/// its bridge, and switched atomically when they change (a level-1 → level-2
/// raise, a role rotation: VTI-KEY-147, VTI-KEY-150) — one `Arc` swapped
/// under a lock held for the swap alone, never several fields written one by
/// one. A reader takes one [`Self::snapshot`] per operation and uses only it,
/// so an operation sees the ids before the switch or after it, never a mix
/// of the two.
#[derive(Clone, Default)]
pub struct LiveOwnKeys(std::sync::Arc<std::sync::RwLock<std::sync::Arc<OwnKeyIds>>>);

impl std::fmt::Debug for LiveOwnKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("LiveOwnKeys")
            .field(&self.snapshot())
            .finish()
    }
}

impl LiveOwnKeys {
    /// Live ids starting at `ids`.
    pub fn new(ids: OwnKeyIds) -> Self {
        Self(std::sync::Arc::new(std::sync::RwLock::new(
            std::sync::Arc::new(ids),
        )))
    }

    /// The ids now: one value, taken once per operation.
    pub fn snapshot(&self) -> std::sync::Arc<OwnKeyIds> {
        self.0.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// The authentication key's method id now.
    pub fn signing_vm_id(&self) -> Option<String> {
        self.snapshot().signing.clone()
    }

    /// The key-agreement key's method id now.
    pub fn ka_vm_id(&self) -> Option<String> {
        self.snapshot().key_agreement.clone()
    }

    /// Replace the ids, whole. Only [`switch_own_keys`] and the boot (and a
    /// test standing in for one) set them: a switch does it under
    /// [`OWN_SECRETS_LOCK`].
    pub(crate) fn store(&self, ids: OwnKeyIds) {
        *self.0.write().unwrap_or_else(|p| p.into_inner()) = std::sync::Arc::new(ids);
    }

    /// Replace what replies' post-quantum proof is read from, the other ids
    /// unchanged: after an in-place posture change of the own identity, which
    /// keeps the method ids and is the newest word on it.
    #[cfg_attr(not(feature = "webvh"), allow(dead_code))]
    pub(crate) fn set_reply_pq(&self, reply_pq: ReplyPqKey) {
        let mut guard = self.0.write().unwrap_or_else(|p| p.into_inner());
        if guard.reply_pq != reply_pq {
            let mut ids = (**guard).clone();
            ids.reply_pq = reply_pq;
            *guard = std::sync::Arc::new(ids);
        }
    }

    /// [`Self::set_reply_pq`], only if the ids are still `before`, the
    /// snapshot taken before the document `reply_pq` came from was read: a
    /// compare-and-set, so a read that a switch ([`Self::store`]), a posture
    /// change or another refresh overtook never overwrites what they stored.
    /// Whether it was set.
    pub(crate) fn set_reply_pq_if_current(
        &self,
        before: &std::sync::Arc<OwnKeyIds>,
        reply_pq: ReplyPqKey,
    ) -> bool {
        let mut guard = self.0.write().unwrap_or_else(|p| p.into_inner());
        if !std::sync::Arc::ptr_eq(&guard, before) {
            return false;
        }
        if guard.reply_pq != reply_pq {
            let mut ids = (**guard).clone();
            ids.reply_pq = reply_pq;
            *guard = std::sync::Arc::new(ids);
        }
        true
    }

    /// Record that `removed` left the holders and `added` joined them, the
    /// method ids unchanged ([`replace_own_secrets`]).
    fn note_held(&self, removed: &[String], added: &[Secret]) {
        let mut guard = self.0.write().unwrap_or_else(|p| p.into_inner());
        let mut ids = (**guard).clone();
        for id in removed {
            ids.held.remove(id);
        }
        ids.held.extend(added.iter().map(|s| s.id.clone()));
        *guard = std::sync::Arc::new(ids);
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

    fn live_keys(&self) -> Option<LiveOwnKeys> {
        Some(self.own_keys.clone())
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
        #[cfg_attr(not(any(feature = "didcomm", feature = "tsp")), allow(unused_mut))]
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

    /// The ids its document signer signs under: the running VTA's own, which
    /// the daemon installs with them (`DIDCommBridge::set_live_document_signer`).
    fn live_keys(&self) -> Option<LiveOwnKeys> {
        crate::didcomm_bridge::DIDCommBridge::live_keys(self)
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

    /// No running VTA's ids are held.
    fn live_keys(&self) -> Option<LiveOwnKeys> {
        None
    }
}

/// The secret `id` names in the first holder holding it: what a replacement
/// or a switch retires, read before it leaves them, and what a failed switch
/// compares with the key the document lists.
async fn held_secret(resolvers: &[ThreadedSecretsResolver], id: &str) -> Option<Secret> {
    for resolver in resolvers {
        if let Some(secret) = resolver.get_secret(id).await {
            return Some(secret);
        }
    }
    None
}

/// Retire the material of every secret `retired` names that is held now and
/// is not reinstalled as it is (`installed`, a successor under the same id
/// with the same material): [`RETIRED_OWN_SECRETS`].
async fn retire_held(
    resolvers: &[ThreadedSecretsResolver],
    retired: &[String],
    installed: &[Secret],
) {
    for id in retired {
        if let Some(old) = held_secret(resolvers, id).await
            && !installed
                .iter()
                .any(|s| s.get_public_bytes() == old.get_public_bytes())
        {
            retire_own_material(&old);
        }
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
    // The material replaced is retired for good, before it leaves the
    // holders: a copy a request in flight took is refused when it signs
    // (VTI-KEY-125), and nothing puts it back.
    retire_held(&holders.holders(), retired, installed).await;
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
    if let Some(live) = holders.live_keys() {
        live.note_held(retired, installed);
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

/// Hold each of `secrets` in every holder of this VTA's own secrets that
/// lacks it, under [`OWN_SECRETS_LOCK`]: a key a holder already has is left
/// as it is, and material retired or withdrawn ([`own_secret_retired`]) is
/// left out, read under the lock, so a retirement or withdrawal that ran
/// meanwhile is never undone. Nothing is retired and no session ends. How
/// many secrets were held anywhere. Never call while holding
/// [`OWN_SECRETS_LOCK`].
pub(crate) async fn hold_missing_own_secrets(
    holders: &dyn OwnSecretHolders,
    secrets: &[Secret],
) -> usize {
    let _serialised = OWN_SECRETS_LOCK.lock().await;
    let installable: Vec<Secret> = secrets
        .iter()
        .filter(|s| !own_secret_retired(s))
        .cloned()
        .collect();
    let mut held = std::collections::BTreeSet::new();
    for resolver in holders.holders() {
        for secret in &installable {
            if resolver.get_secret(&secret.id).await.is_none() {
                resolver.insert(secret.clone()).await;
                held.insert(secret.id.clone());
            }
        }
    }
    if let Some(live) = holders.live_keys() {
        live.note_held(&[], &installable);
    }
    held.len()
}

/// Take `ids` out of every holder of this VTA's own secrets, under
/// [`OWN_SECRETS_LOCK`], **without** retiring their material: it is withdrawn
/// ([`WITHDRAWN_OWN_SECRETS`]) — refused at every door, a copy a request in
/// flight took included — until a switch whose strict read lists it installs
/// it, or one whose strict read proves it unlisted retires it. For a failed
/// switch to changed key ids, which has not proved the document drops the
/// material (#3342 review, S1). Pushes signed with them are re-issued and the
/// live session is ended whenever anything was held. Never call while holding
/// [`OWN_SECRETS_LOCK`].
pub async fn withdraw_own_secrets(holders: &dyn OwnSecretHolders, ids: &[String]) {
    let _serialised = OWN_SECRETS_LOCK.lock().await;
    withdraw_unlisted_of(holders, ids, &crate::self_keys::ListedOwnKeys::default()).await;
}

/// [`withdraw_own_secrets`] for every secret held that `listed` does not list
/// under its id **with its public key** (VTI-KEY-125, #3524): an id the
/// document still lists keeps the key it lists there, and no other.
///
/// `listed` reads the document under [`OWN_SECRETS_LOCK`], where what is held
/// is compared with it: a rotation that publishes and installs a successor
/// under the same id meanwhile is either read with its successor held or
/// installs it after, so the successor is never taken for the unlisted key.
pub(crate) async fn withdraw_unlisted_own_secrets<F, Fut>(
    holders: &dyn OwnSecretHolders,
    live: &LiveOwnKeys,
    listed: F,
) where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = crate::self_keys::ListedOwnKeys>,
{
    let _serialised = OWN_SECRETS_LOCK.lock().await;
    let listed = listed().await;
    let held: Vec<String> = live.snapshot().held.iter().cloned().collect();
    withdraw_unlisted_of(holders, &held, &listed).await;
}

/// Whether some holder has, under one of `ids`, a key other than the one
/// `listed` lists there. An id it does not list is not looked at.
pub(crate) async fn holds_other_material(
    holders: &dyn OwnSecretHolders,
    ids: &[String],
    listed: &crate::self_keys::ListedOwnKeys,
) -> bool {
    let _serialised = OWN_SECRETS_LOCK.lock().await;
    for resolver in holders.holders() {
        for id in ids.iter().filter(|id| listed.names(id)) {
            if let Some(secret) = held_secret(std::slice::from_ref(&resolver), id).await
                && !listed.lists(id, &secret)
            {
                return true;
            }
        }
    }
    false
}

/// Withdraw each secret held under one of `ids` that `listed` does not list
/// there, re-issue the pushes it signed and end the live session. The caller
/// holds [`OWN_SECRETS_LOCK`].
async fn withdraw_unlisted_of(
    holders: &dyn OwnSecretHolders,
    ids: &[String],
    listed: &crate::self_keys::ListedOwnKeys,
) {
    let mut ids: std::collections::BTreeSet<&String> = ids.iter().collect();
    let mut unlisted = Vec::new();
    let mut in_force = Vec::new();
    let mut stale = std::collections::BTreeSet::new();
    for resolver in holders.holders() {
        for id in &ids {
            if let Some(secret) = held_secret(std::slice::from_ref(&resolver), id).await {
                if listed.lists(id, &secret) {
                    in_force.push(retired_material_of(&secret));
                } else {
                    stale.insert(*id);
                    unlisted.push(retired_material_of(&secret));
                }
            }
        }
    }
    ids.retain(|id| stale.contains(id) || !listed.names(id));
    for material in unlisted {
        // A withdrawal refuses material whatever id it is held under: one also
        // held where the document lists it stays in force, and only the
        // unlisted id goes.
        if !in_force.iter().any(|kept| kept.same_key(&material))
            && !retired_own().contains(&material)
        {
            withdrawn_own().insert(material);
        }
    }
    for _ in 0..2 {
        for resolver in holders.holders() {
            for id in &ids {
                let kept = held_secret(std::slice::from_ref(&resolver), id)
                    .await
                    .is_some_and(|secret| listed.lists(id, &secret));
                if !kept {
                    resolver.remove_secret(id).await;
                }
            }
        }
    }
    if let Some(live) = holders.live_keys() {
        let resolvers = holders.holders();
        let mut gone = Vec::new();
        for id in &ids {
            if held_secret(&resolvers, id).await.is_none() {
                gone.push((*id).clone());
            }
        }
        live.note_held(&gone, &[]);
    }
    for id in &ids {
        if let Some((did, _)) = id.split_once('#') {
            set_own_push_reissue_due(did, true);
        }
    }
    #[cfg(test)]
    let ended = ENDING_UNDER_THE_LOCK
        .scope((), holders.end_sessions())
        .await;
    #[cfg(not(test))]
    let ended = holders.end_sessions().await;
    if ended {
        tracing::warn!(
            security_alert = true,
            withdrawn = ?ids,
            "a switch of this VTA's own keys failed: the keys its document does not provably \
             list were taken out of its live secrets and its mediator session was ended"
        );
    }
}

/// End every live session authenticated with this VTA's own keys, under
/// [`OWN_SECRETS_LOCK`], with nothing replaced: for a caller that took the
/// replaced keys out with [`replace_own_secrets`] asking no end because a
/// switch to changed ids was to follow and end it once
/// ([`switch_own_keys`]), when none did (`own_key_switch`). `true` when a
/// session was ended. Never call while holding [`OWN_SECRETS_LOCK`].
pub async fn end_own_sessions(holders: &dyn OwnSecretHolders) -> bool {
    let _serialised = OWN_SECRETS_LOCK.lock().await;
    #[cfg(test)]
    let ended = ENDING_UNDER_THE_LOCK
        .scope((), holders.end_sessions())
        .await;
    #[cfg(not(test))]
    let ended = holders.end_sessions().await;
    if ended {
        tracing::warn!(
            security_alert = true,
            "this VTA's own keys were replaced: its mediator session, authenticated by a replaced \
             key, was ended and reconnects with the keys held now"
        );
    }
    ended
}

/// What a switch to changed own key ids installs ([`switch_own_keys`]): the
/// ids the VTA signs and decrypts as from now on, and every secret they name,
/// under its live id ([`self_secret_ids`]) — the authentication and
/// key-agreement keys and the ML-KEM-1024 keys, loaded through key custody
/// (`own_key_switch::load_own_live_keys`, whose ML-KEM keys come from the one
/// loader, `server::load_own_ml_kem_secrets`).
#[derive(Debug, Clone)]
pub struct OwnKeySwitch {
    /// The ids from now on; `held` is every secret's id.
    pub ids: OwnKeyIds,
    /// The secrets they name.
    pub secrets: Vec<Secret>,
}

/// What [`switch_own_keys`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SwitchedOwnKeys {
    /// The ids the VTA held before and no longer holds anything under.
    pub retired: Vec<String>,
    /// Whether the signing or key-agreement id changed.
    pub ids_changed: bool,
    /// Whether the live messaging session was ended (it reconnects, on the
    /// one socket per DID, with the new keys).
    pub session_ended: bool,
}

/// Why [`switch_own_keys`] did nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SwitchRefused {
    /// The holders are no running VTA's: there are no live ids to switch.
    NoLiveKeys,
    /// The new keys name no authentication or no key-agreement key: a switch
    /// to them would leave the VTA unable to sign or decrypt as itself, so
    /// the keys held stay (the caller alerts; a restart loads what the
    /// document lists).
    Incomplete(String),
    /// One of the new keys is material already retired
    /// ([`RETIRED_OWN_SECRETS`]): a retired key is never brought back, under
    /// any id (VTI-KEY-125). Names the id it was offered under.
    Retired(String),
}

impl std::fmt::Display for SwitchRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoLiveKeys => f.write_str("no running VTA's live key ids are held here"),
            Self::Incomplete(why) => write!(f, "the new keys are incomplete: {why}"),
            Self::Retired(id) => write!(f, "the key offered as {id} is retired"),
        }
    }
}

/// Switch the running VTA to `next`, its own identity's keys under changed
/// method ids (a level-1 → level-2 raise, where `#key-0` / `#key-1` become
/// role keys with key-derived fragments, VTI-KEY-147, VTI-KEY-150; a role
/// rotation of a did:webs, where every key's id is its own), in process and
/// with no restart. The caller has already confirmed the host serves the
/// document listing them (remote first, R2.1): until this runs the keys held
/// keep working, and from it on only `next` does.
///
/// Under [`OWN_SECRETS_LOCK`] (so a messaging connect is either installed
/// first and reached, or copies `next`), in this order:
///
/// 1. `next.secrets` go into every holder, beside the keys held: their ids
///    are new, so nothing held is overwritten, and a reader that took the
///    ids before the switch still signs with the old ones, which are still
///    in force at this point.
/// 2. **The switch**: the live ids ([`LiveOwnKeys`]) are replaced by
///    `next.ids` in one swap. Every reader takes one snapshot per operation,
///    so from here on every new operation — reply proofs, originated
///    requests and pushes, the bridge's document signer, audit checkpoints,
///    a session's keys — names the new ids, and none sees half of each.
/// 3. The material of every key held before and not carried over is retired
///    for good ([`RETIRED_OWN_SECRETS`]). A request in flight across the
///    switch that read an old secret before step 2 is refused at the moment
///    it signs (`trust_tasks::sign_as_authentication` and the checkpoint
///    signer check [`own_secret_retired`]): it fails cleanly, and never signs
///    with a retired key. One that read the old ids but not yet the secret is
///    refused by [`own_secret`].
/// 4. Every retired id leaves every holder (read twice, a belt, as
///    [`replace_own_secrets`] does), so the messaging SDK — whose resolver
///    also answers nothing for retired material — decrypts, packs and
///    authenticates with none of them.
/// 5. Pushes signed with the retired keys are re-issued, and the live
///    session, which a retired key authenticated, is ended: the supervisor
///    stops its socket before reconnecting with `next`, so the mediator sees
///    one socket per DID throughout, never two.
///
/// Never call while holding [`OWN_SECRETS_LOCK`]: it is not reentrant.
pub async fn switch_own_keys(
    holders: &dyn OwnSecretHolders,
    next: OwnKeySwitch,
) -> Result<SwitchedOwnKeys, SwitchRefused> {
    match switch_own_keys_at(holders, next, || async { Ok(None) }).await {
        Ok(outcome) => outcome,
        // `at` never answers moved.
        Err(DocumentMoved) => Err(SwitchRefused::Incomplete(
            "the document moved while its keys were loaded".into(),
        )),
    }
}

/// The own document changed between the load of a switch's keys and their
/// store ([`switch_own_keys_at`]): nothing was changed, and the caller loads
/// again from the document stored now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DocumentMoved;

/// [`switch_own_keys`], asking `at` under [`OWN_SECRETS_LOCK`], just before
/// anything held is changed, whether the document the keys were loaded from
/// is still the one stored (`own_key_switch` compares its version), and what
/// replies' post-quantum proof is read from in it (`OwnKeyIds::reply_pq`;
/// `None` keeps `next.ids.reply_pq`). `Err(DocumentMoved)` from `at` returns
/// at once with nothing changed: no key installed, taken out or retired on
/// the strength of keys loaded from an older document.
pub(crate) async fn switch_own_keys_at<F, Fut>(
    holders: &dyn OwnSecretHolders,
    mut next: OwnKeySwitch,
    at: F,
) -> Result<Result<SwitchedOwnKeys, SwitchRefused>, DocumentMoved>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Option<ReplyPqKey>, DocumentMoved>>,
{
    let Some(live) = holders.live_keys() else {
        return Ok(Err(SwitchRefused::NoLiveKeys));
    };
    let (Some(signing), Some(_)) = (&next.ids.signing, &next.ids.key_agreement) else {
        return Ok(Err(SwitchRefused::Incomplete(
            "no authentication or no key-agreement key".into(),
        )));
    };
    for id in &next.ids.held {
        if !next.secrets.iter().any(|s| &s.id == id) {
            return Ok(Err(SwitchRefused::Incomplete(format!(
                "no secret for {id}"
            ))));
        }
    }
    // Retired material is never reinstalled, not even by a switch whose
    // document still lists it. Material a failed switch only withdrew is: the
    // caller read a document listing it (#3342 review, S1).
    if let Some(retired) = next.secrets.iter().find(|s| own_secret_retired_for_good(s)) {
        return Ok(Err(SwitchRefused::Retired(retired.id.clone())));
    }
    let _serialised = OWN_SECRETS_LOCK.lock().await;
    let before = live.snapshot();
    let resolvers = holders.holders();
    // The document the keys were loaded from is still the stored one, or
    // nothing is changed; and what replies' proof is read from, from it.
    if let Some(reply_pq) = at().await? {
        next.ids.reply_pq = reply_pq;
    }
    // Ids held before and not held from now on; an id kept whose material
    // changed is replaced in place (step 1 overwrites it) and its old
    // material retired with the rest.
    let retired: Vec<String> = before
        .held
        .iter()
        .filter(|id| !next.ids.held.contains(*id))
        .cloned()
        .collect();
    let replaced_in_place: Vec<String> = before
        .held
        .iter()
        .filter(|id| next.ids.held.contains(*id))
        .cloned()
        .collect();
    let mut old = Vec::new();
    for id in retired.iter().chain(&replaced_in_place) {
        if let Some(secret) = held_secret(&resolvers, id).await
            && !next
                .secrets
                .iter()
                .any(|s| s.get_public_bytes() == secret.get_public_bytes())
        {
            old.push(secret);
        }
    }
    // 1.
    for _ in 0..2 {
        for resolver in holders.holders() {
            for secret in &next.secrets {
                resolver.insert(secret.clone()).await;
            }
        }
    }
    // 2.
    let ids_changed =
        before.signing != next.ids.signing || before.key_agreement != next.ids.key_agreement;
    live.store(next.ids.clone());
    // What a failed switch withdrew and this one installs is in force again,
    // under the id the document lists.
    // By material — its public key, however a copy names it — not by the
    // id it was held under: the switch installs it under the id the document
    // lists now, and the key store's door refuses withdrawn material by its
    // multibase alone (#3342 re-review, L-J).
    {
        let mut withdrawn = withdrawn_own();
        for secret in &next.secrets {
            let installed = retired_material_of(secret);
            withdrawn.retain(|m| !m.same_key(&installed));
        }
    }
    // 3.
    for secret in &old {
        retire_own_material(secret);
    }
    // 4.
    for _ in 0..2 {
        for resolver in holders.holders() {
            for id in &retired {
                resolver.remove_secret(id).await;
            }
        }
    }
    // 5.
    let did = signing.split('#').next().unwrap_or_default();
    let anything_retired = !retired.is_empty() || !old.is_empty();
    if anything_retired {
        set_own_push_reissue_due(did, true);
    }
    let ending = ids_changed || anything_retired;
    #[cfg(test)]
    let session_ended = ending
        && ENDING_UNDER_THE_LOCK
            .scope((), holders.end_sessions())
            .await;
    #[cfg(not(test))]
    let session_ended = ending && holders.end_sessions().await;
    tracing::warn!(
        security_alert = true,
        did,
        retired = ?retired,
        signing = ?next.ids.signing,
        key_agreement = ?next.ids.key_agreement,
        session_ended,
        "this VTA switched to its own identity's new keys in process: it signs and decrypts \
         only with the ids its published document lists now, and the replaced keys are \
         refused at every door"
    );
    Ok(Ok(SwitchedOwnKeys {
        retired,
        ids_changed,
        session_ended,
    }))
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

/// The secrets of `ids` the shared resolver `sr` holds, for keys a session
/// uses where held and does without otherwise — this VTA's ML-KEM-1024
/// key-agreement keys, which only open the hybrid post-quantum envelope. An id
/// not held is left out, never an error; a refused key still refuses the
/// session, as [`session_secrets`] does.
pub async fn held_session_secrets<R: affinidi_tdk::secrets_resolver::SecretsResolver + ?Sized>(
    sr: &R,
    ids: &[String],
) -> Result<Vec<Secret>, String> {
    let mut secrets = Vec::new();
    for id in ids {
        if let Some(s) = own_secret(sr, id).await? {
            secrets.push(s);
        }
    }
    Ok(secrets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// #3292 review, S2: the records named for a failed boot recovery come
    /// from the DID alone. A `did:scid`'s include its `did:webvh` log's by
    /// the SCID; a `did:scid` with no SCID names every record. Read off the
    /// value, never recorded: a refusal of every record would reach other
    /// tests sharing the process.
    #[test]
    fn records_refused_for_a_failed_recovery_are_named_from_the_did_alone() {
        let scid = RecordsRefused::of_own_did("did:scid:vh:1:QmScid");
        assert!(scid.names("did:scid:vh:1:QmScid"));
        assert!(scid.names("did:webvh:QmScid:vta.example"));
        assert!(scid.names("did:webvh:QmScid:moved.example:path"));
        assert!(!scid.names("did:webvh:QmOther:vta.example"));
        assert!(!scid.every_record);

        let webvh = RecordsRefused::of_own_did("did:webvh:QmScid:vta.example");
        assert!(webvh.names("did:webvh:QmScid:vta.example"));
        assert!(!webvh.names("did:webvh:QmOther:vta.example"));

        let webs = RecordsRefused::of_own_did("did:webs:vta.example:EAbc");
        assert!(webs.names("did:webs:vta.example:EAbc"));
        assert!(!webs.names("did:webvh:QmScid:vta.example"));

        let malformed = RecordsRefused::of_own_did("did:scid:zz:nothing");
        assert!(malformed.every_record, "fails closed");
        assert!(malformed.names("did:webvh:QmAnything:anywhere.example"));
    }

    /// A did:scid VTA's rotation names its keys by its did:webvh log's
    /// method ids; its live secrets are held under the did:scid's — the bare
    /// one, and the `src` form where the configured DID carries one — so the
    /// swap reaches the ids every signer reads. Another DID's ids, and a
    /// did:webvh VTA's own, are left as they are.
    #[test]
    fn a_did_scid_vtas_log_ids_map_to_its_live_secret_ids() {
        let log = "did:webvh:QmScid:vta.example";
        let bare = "did:scid:vh:1:QmScid";
        assert_eq!(
            live_secret_ids(bare, &format!("{log}#key-0")),
            vec![format!("{bare}#key-0")]
        );
        let presented = format!("{bare}?src=vta.example");
        assert_eq!(
            live_secret_ids(&presented, &format!("{log}#key-1")),
            vec![format!("{bare}#key-1"), format!("{presented}#key-1")]
        );
        assert_eq!(
            live_secret_ids(bare, "did:webvh:QmOther:vta.example#key-0"),
            vec!["did:webvh:QmOther:vta.example#key-0".to_string()]
        );
        assert_eq!(
            live_secret_ids(log, &format!("{log}#key-0")),
            vec![format!("{log}#key-0")]
        );

        let (retired, installed) = as_live_secrets(
            bare,
            &[format!("{log}#key-0")],
            vec![secret(&format!("{log}#key-0"), 7)],
        );
        assert_eq!(retired, vec![format!("{bare}#key-0")]);
        assert_eq!(installed.len(), 1);
        assert_eq!(installed[0].id, format!("{bare}#key-0"));
    }

    /// #3298 review, M1: the resolver handed to the messaging SDK answers
    /// nothing for an own key while it is refused — not its secret, not that
    /// it is held — so the SDK decrypts, packs and authenticates with no
    /// retired key; another DID's keys are untouched, writes and removals
    /// reach the shared store, and the key answers again once the refusal
    /// ends. The startup queue recovery, which authenticates to the mediator
    /// as the VTA, may not run meanwhile.
    #[tokio::test]
    async fn the_sdk_resolver_refuses_an_own_key_while_it_is_refused() {
        let own = "did:webvh:QmSdkGate:vta.example";
        let other = "did:key:z6MkSdkGateOther";
        let (shared, _t) = ThreadedSecretsResolver::new(None).await;
        shared.insert(secret(&format!("{own}#key-0"), 1)).await;
        shared.insert(secret(&format!("{other}#k"), 2)).await;
        let sdk = gated_sdk_resolver(shared.clone()).await;
        let ids = vec![format!("{own}#key-0"), format!("{other}#k")];
        assert!(sdk.get_secret(&ids[0]).await.is_some());

        // Refused under its did:scid: one identity with its log.
        let scid = "did:scid:vh:1:QmSdkGate";
        presume_own_keys_refused(scid, &[]);
        assert!(sdk.get_secret(&ids[0]).await.is_none(), "refused");
        assert!(sdk.get_secret(&ids[1]).await.is_some(), "another DID's");
        assert_eq!(sdk.find_secrets(&ids).await, vec![ids[1].clone()]);
        assert!(
            shared.get_secret(&ids[0]).await.is_some(),
            "still held: the gate refused it"
        );
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        assert!(!crate::server::startup_recovery_may_run(own));

        // Writes and removals pass through, in order.
        sdk.insert(secret(&format!("{other}#new"), 3)).await;
        assert!(shared.get_secret(&format!("{other}#new")).await.is_some());
        sdk.remove_secret(&format!("{other}#new")).await;
        assert!(shared.get_secret(&format!("{other}#new")).await.is_none());

        clear_own_keys_refused(scid);
        assert!(sdk.get_secret(&ids[0]).await.is_some(), "answers again");
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        assert!(crate::server::startup_recovery_may_run(own));
    }

    /// #3298 review, low 2: the gated resolver's task ending while a handle
    /// lives is raised and audited, so a dead SDK door is diagnosable; the
    /// SDK's `Terminate` is such an end too (#3306 review); every handle
    /// dropped is not.
    #[tokio::test]
    async fn an_unexpected_end_of_the_sdk_resolver_is_audited() {
        #[derive(Default)]
        struct Recording(Mutex<Vec<vta_sdk::protocols::audit_management::list::AuditLogEntry>>);
        #[async_trait::async_trait]
        impl vta_audit::AuditSink for Recording {
            async fn record(
                &self,
                entry: &vta_sdk::protocols::audit_management::list::AuditLogEntry,
            ) -> Result<(), vti_common::error::AppError> {
                self.0.lock().unwrap().push(entry.clone());
                Ok(())
            }
        }
        let recording = std::sync::Arc::new(Recording::default());
        let sink: vta_audit::SharedAuditSink = recording.clone();

        assert!(!report_gated_resolver_end(Ok(GatedResolverEnd::Closed), Some(&sink)).await);
        assert!(recording.0.lock().unwrap().is_empty(), "nothing to raise");

        assert!(report_gated_resolver_end(Ok(GatedResolverEnd::Terminated), Some(&sink)).await);
        let panicked = tokio::spawn(async { panic!("the proxy task died") })
            .await
            .map(|()| GatedResolverEnd::Closed);
        assert!(report_gated_resolver_end(panicked, Some(&sink)).await);
        let entries = recording.0.lock().unwrap().clone();
        assert_eq!(entries.len(), 2);
        for entry in &entries {
            assert_eq!(entry.action, SDK_RESOLVER_STOPPED_ACTION);
            assert_eq!(entry.outcome, "failure");
        }
        assert!(entries[0].detail.as_deref().unwrap().contains("terminated"));
        assert!(entries[1].detail.as_deref().unwrap().contains("panicked"));

        // Without a sink it still raises the alert.
        let cancelled = {
            let h = tokio::spawn(std::future::pending::<GatedResolverEnd>());
            h.abort();
            h.await
        };
        assert!(report_gated_resolver_end(cancelled, None).await);

        // The task itself reports how it returned.
        let (shared, _t) = ThreadedSecretsResolver::new(None).await;
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let task = tokio::spawn(serve_gated_sdk_resolver(shared.clone(), rx));
        tx.send(affinidi_tdk::secrets_resolver::task::SecretTaskCommand::Terminate)
            .await
            .unwrap();
        assert_eq!(task.await.unwrap(), GatedResolverEnd::Terminated);
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let task = tokio::spawn(serve_gated_sdk_resolver(shared, rx));
        drop(tx);
        assert_eq!(task.await.unwrap(), GatedResolverEnd::Closed);
    }

    /// #3292 review, L-a: the push re-issue is due for an identity, so a
    /// did:scid VTA's, set by the rotation of its did:webvh log, is read by
    /// the push gates under the did:scid it pushes as.
    #[test]
    fn the_push_reissue_is_due_for_an_identity() {
        let log = "did:webvh:QmReissue:vta.example";
        let bare = "did:scid:vh:1:QmReissue";
        set_own_push_reissue_due(log, true);
        assert!(own_push_reissue_due(bare));
        assert!(own_push_reissue_due(&format!("{bare}?src=vta.example")));
        assert!(!own_push_reissue_due("did:scid:vh:1:QmOtherReissue"));
        set_own_push_reissue_due(bare, false);
        assert!(!own_push_reissue_due(log));
    }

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

        fn live_keys(&self) -> Option<LiveOwnKeys> {
            None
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
        resolver.insert(secret("did:example:vta#key-0", 41)).await;
        let rec = Recorder::new(resolver);
        replace_own_secrets(
            &rec,
            &["did:example:vta#key-0".to_string()],
            &[secret("did:example:vta#key-0", 42)],
            true,
        )
        .await;
        assert!(rec.ended.load(Ordering::SeqCst), "the session is ended");
        let (reads, locked) = rec.seen.lock().unwrap().unwrap();
        assert!(locked, "under OWN_SECRETS_LOCK");
        // One read to retire the replaced material, then the two passes.
        assert_eq!(reads, 3, "after both passes over the holders");
        // The successor reuses the id (did:webvh's in-place `#key-0`): what
        // is held is the new key, never the replaced one.
        let held = rec
            .resolver
            .get_secret("did:example:vta#key-0")
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_value(&held).unwrap(),
            serde_json::to_value(secret("did:example:vta#key-0", 42)).unwrap()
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
        refusals()
            .get_mut(&own_identity_key(&did))
            .unwrap()
            .asked_at = Some(std::time::Instant::now() - OWN_REFUSAL_REASK_AFTER);
        assert!(own_reask_due(&did), "and is asked again after the interval");

        clear_own_keys_refused(&did);
        assert!(
            own_secret(&resolver, &id).await.unwrap().is_some(),
            "cleared"
        );
        assert!(!own_material_refused("z6MkHeld"));
    }

    /// #3524: a withdrawal refuses material under any id, so material also
    /// held where the document lists it is not withdrawn with the unlisted
    /// copy: only that copy goes. What is held is compared under the lock.
    #[tokio::test]
    async fn an_unlisted_copy_of_a_listed_key_goes_alone() {
        let did = format!("did:webvh:copy-{}.example", uuid::Uuid::new_v4().simple());
        let (listed_id, copy_id) = (format!("{did}#key-0"), format!("{did}#old"));
        let genuine = Secret::generate_ed25519(Some(&listed_id), None);
        let mut copy = genuine.clone();
        copy.id = copy_id.clone();
        let (resolver, _t) = ThreadedSecretsResolver::new(None).await;
        resolver.insert(genuine.clone()).await;
        resolver.insert(copy).await;
        let holders = vec![resolver.clone()];
        let live = LiveOwnKeys::new(OwnKeyIds::new(
            Some(listed_id.clone()),
            None,
            [copy_id.clone()],
        ));
        let document = serde_json::json!({ "verificationMethod": [{
            "id": listed_id,
            "publicKeyMultibase": genuine.get_public_keymultibase().unwrap(),
        }] });
        withdraw_unlisted_own_secrets(&holders, &live, || async {
            assert!(OWN_SECRETS_LOCK.try_lock().is_err(), "read under the lock");
            crate::self_keys::ListedOwnKeys::of(&did, &document)
        })
        .await;
        assert!(resolver.get_secret(&copy_id).await.is_none());
        assert!(resolver.get_secret(&listed_id).await.is_some());
        assert!(!own_secret_retired(&genuine), "the listed key signs on");
    }
}
