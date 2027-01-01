//! `Issuer` — the one door every credential this community signs goes through.
//!
//! What signs a credential depends on the **key assurance level** of the
//! identity it is issued as (VTI-KEY-194), read from that identity's own DID
//! document — never from configuration alone:
//!
//! - **Level 1.** The identity's one signing key signs everything, and a
//!   verifier judges by relationship (VTI-KEY-022). The community's own
//!   credentials are signed by its local key ([`LocalSigner`]) exactly as
//!   before this module existed: same key, same proof, same bytes.
//! - **Level 2 or 3.** The `attestation` keys are held only by the VTA
//!   (VTI-KEY-110, VTI-KEY-111): every attestation artefact — every
//!   credential, every status list (VTI-KEY-080) — is obtained by a
//!   `vta/dids/attest/0.1` request over the community's link to its VTA, with
//!   the community's DID-qualified `sign-attestation@<did>` grant (Appendix
//!   C.2), and the answer is checked ([`verify_attest_reply`]) before anything
//!   is published. An invitation credential is one of them (VTI-KEY-080
//!   item 5, as vti-spec #195 amended it): it is relied on after delivery, so
//!   it is attested like every other credential. Operational material — Trust
//!   Task documents, DIDComm, audit checkpoints (VTI-KEY-081) — is signed with
//!   the `operational` key the service process holds (VTI-KEY-114), with proof
//!   purpose `authentication` (VTI-KEY-106).
//!
//! **There is no fallback.** A level-2 identity whose VTA does not answer, or
//! answers with something that does not verify, gets no credential: the
//! request fails closed (decision D2). Nothing here ever signs a level-2
//! artefact with a local key, the operational key included, and nothing asks
//! the VTA to sign one with `keys/sign-document`, which the VTA's
//! GeneralSigning gate refuses for a level-2 `attestation` key (VTI-KEY-110).
//!
//! Two shapes of issuance come through here:
//!
//! - [`Issuer`]: credentials issued **as this community**, signed at level 1
//!   by its local key ([`Issuer::attest`]).
//! - [`sign_held`]: credentials issued as an identity **whose key the VTA
//!   holds** at every level — the community's own key as the VTA holds it
//!   (a group's authority, a badge), a group's, an event's — signed at level 1
//!   by `keys/sign-document` as before, and at level 2 by `vta/dids/attest`.
//!
//! `tests/it/issuer_census.rs` fails when a signing site in this crate
//! bypasses both.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use affinidi_vc::VerifiableCredential;
use serde_json::{Map, Value, json};
use vta_sdk::dids_attest::{AttestError, VerifiedAttestation, attest_payload, verify_attest_reply};
use vta_sdk::key_assurance::{KeyAssuranceLevel, read_declaration};
use vta_sdk::trust_task_proof::PurposeVmResolver;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

pub use vti_specs::vta::dids::attest::v0_1::ArtefactKind;

use super::signer::LocalSigner;
use crate::rooms::community::{HolderError, KeyHolder, SIGN_TIMEOUT};
use crate::server::AppState;

/// How long one DID resolution for a key assurance level may take.
const LEVEL_RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// Reading an identity's level
// ---------------------------------------------------------------------------

/// How long a level read from a DID document is used before the document is
/// read again. Bounded, so a raise is seen within this long even if nothing
/// calls [`IssuanceContext::refresh`]; never a reason to sign below the
/// recorded floor, which no expiry lowers.
pub const LEVEL_CACHE_TTL: Duration = Duration::from_secs(300);

/// Where the highest level ever read for a DID is kept, in the `community`
/// keyspace (backed up with it): `key_assurance_floor:<did>` → the level's
/// number. Written when a document is read ([`raise_floor`]), by setup from the
/// level its provisioning bundle declares ([`seed_floor`]), and by a backup
/// restore, which keeps the higher of the restored and the existing row
/// ([`merge_restored_floor`]): never lowered by any of them.
pub(crate) const FLOOR_PREFIX: &str = "key_assurance_floor:";

/// Serialises each floor's read-raise-write, so two concurrent reads can never
/// write a lower floor over a higher one. Held only across local store calls.
static FLOOR_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Where an identity's DID document is read from, in place of the state's DID
/// resolver — tests, which publish nothing.
#[async_trait::async_trait]
pub(crate) trait DocumentSource: Send + Sync {
    /// `did`'s current document, as a resolver would answer it.
    async fn resolve(&self, did: &str) -> Result<Value, String>;
}

/// What one read of an identity's DID document says about how it signs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Observation {
    /// The level the identity's document declares (VTI-KEY-197), never below
    /// the highest level recorded for it.
    pub level: KeyAssuranceLevel,
    /// The keys the document lists under `assertionMethod`, each as
    /// `"<verification method id> <publicKeyMultibase>"`, sorted. What a level-2
    /// artefact's proof must name: a stored status list signed under another
    /// set is signed again (`status_list::publish`).
    pub attestation_keys: Vec<String>,
}

/// What the issuance paths need beside the keys: each identity's key assurance
/// level, read from its DID document, and the resolver the VTA's attestations
/// are verified with.
///
/// **The level only ever goes up** (S1). The highest level ever read for a DID
/// is recorded in the `community` keyspace, and every answer is at least that:
/// a resolver that later serves a truncated log prefix, a stale local
/// `did.jsonl`, or a resolution an attacker makes fail cannot bring a level-2
/// identity back to local signing. A read is cached for at most
/// [`LEVEL_CACHE_TTL`]; [`Self::refresh`] re-reads at once.
///
/// Cheap to clone; every clone shares one cache. A document that could not be
/// read is asked for again at the next issuance, and that issuance fails
/// closed meanwhile.
#[derive(Clone, Default)]
pub struct IssuanceContext {
    inner: Arc<Inner>,
}

struct Inner {
    /// Every identity at this level, without reading a document — tests, which
    /// have none to read.
    fixed: Option<KeyAssuranceLevel>,
    /// Reads so far, by DID, with when each was made. Never held across an
    /// await.
    levels: Mutex<HashMap<String, (Observation, Instant)>>,
    /// How long a read is used ([`LEVEL_CACHE_TTL`] in production).
    ttl: Duration,
    /// The resolver attestations are verified with, when not one built from
    /// the state's DID cache — tests, whose identities publish nowhere.
    attest_resolver: Option<Arc<dyn PurposeVmResolver>>,
    /// Where documents are read from, when not the state's DID resolver —
    /// tests.
    documents: Option<Arc<dyn DocumentSource>>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            fixed: None,
            levels: Mutex::default(),
            ttl: LEVEL_CACHE_TTL,
            attest_resolver: None,
            documents: None,
        }
    }
}

impl std::fmt::Debug for IssuanceContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuanceContext")
            .field("fixed", &self.inner.fixed)
            .field("ttl", &self.inner.ttl)
            .finish_non_exhaustive()
    }
}

impl IssuanceContext {
    /// Read each identity's level from its DID document (production).
    pub fn detect() -> Self {
        Self::default()
    }

    /// Treat every identity as being at `level`, reading no document. For
    /// tests, and for an offline command that has no resolver.
    pub fn fixed(level: KeyAssuranceLevel) -> Self {
        Self {
            inner: Arc::new(Inner {
                fixed: Some(level),
                ..Inner::default()
            }),
        }
    }

    /// [`Self::fixed`] at level 2, verifying the VTA's answers with
    /// `resolver`. For tests.
    pub fn fixed_with_resolver(
        level: KeyAssuranceLevel,
        resolver: Arc<dyn PurposeVmResolver>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                fixed: Some(level),
                attest_resolver: Some(resolver),
                ..Inner::default()
            }),
        }
    }

    /// Read documents from `documents` instead of the state's DID resolver,
    /// keeping each read for `ttl`. For tests.
    #[cfg(test)]
    pub(crate) fn detect_from(documents: Arc<dyn DocumentSource>, ttl: Duration) -> Self {
        Self {
            inner: Arc::new(Inner {
                ttl,
                documents: Some(documents),
                ..Inner::default()
            }),
        }
    }

    /// Forget `did`'s cached read, so the next issuance reads its document
    /// again. The recorded floor stays: forgetting never lowers a level.
    ///
    /// **The raise calls this** (services slice 6): a raise publishes a
    /// level-2 document, then calls [`Self::refresh`] (or this) so that
    /// nothing issued after it is signed at the old level for up to
    /// [`LEVEL_CACHE_TTL`]. Until then the TTL bounds the window.
    pub fn forget(&self, did: &str) {
        self.inner.levels.lock().expect("levels lock").remove(did);
    }

    /// Forget `did`'s cached read and read its document again now, recording
    /// a higher level if it declares one. The hook a raise calls once its
    /// document is published (slice 6). An error when the document cannot be
    /// read: the next issuance then reads it again, and fails closed meanwhile.
    pub async fn refresh(&self, state: &AppState, did: &str) -> Result<KeyAssuranceLevel, String> {
        self.forget(did);
        self.level_of(state, did).await
    }

    /// `did`'s key assurance level, as its own DID document declares it
    /// (VTI-KEY-197), never below the highest level recorded for it. The
    /// declaration, not an established level: this is the identity deciding
    /// how to sign as itself, and a document that declares level 2 is one
    /// whose `attestation` keys the VTA holds, whatever a verifier will later
    /// establish of it (VTI-KEY-199). A `did:key` or `did:peer` is level 1: it
    /// binds one key and no roles.
    ///
    /// For this community's own DID the document is read from both the log it
    /// keeps locally and the state's DID resolver, and the higher of the two
    /// levels is taken; any other DID is read through the resolver — what every
    /// verifier reads. An error when nothing answers: the caller fails closed.
    pub async fn level_of(&self, state: &AppState, did: &str) -> Result<KeyAssuranceLevel, String> {
        Ok(self.observe(state, did).await?.level)
    }

    /// [`Self::level_of`], with the keys the document lists for
    /// `assertionMethod`.
    pub async fn observe(&self, state: &AppState, did: &str) -> Result<Observation, String> {
        self.observe_or_why(state, did)
            .await
            .map_err(LevelError::into_message)
    }

    /// [`Self::observe`], telling a document nothing could read from any
    /// other failure.
    async fn observe_or_why(&self, state: &AppState, did: &str) -> Result<Observation, LevelError> {
        if let Some(level) = self.inner.fixed {
            return Ok(Observation {
                level,
                attestation_keys: Vec::new(),
            });
        }
        if did.starts_with("did:key:") || did.starts_with("did:peer:") {
            return Ok(Observation {
                level: KeyAssuranceLevel::SingleKey,
                attestation_keys: Vec::new(),
            });
        }
        if let Some(cached) = self.cached(did) {
            return Ok(cached);
        }
        let read = self.read(state, did).await?;
        // A floor is recorded, and honoured, only where the document that
        // raises it is authenticated (L-F): the community's own DID, or a
        // method whose resolution verifies the identity's history. A did:web
        // host could otherwise declare level 2 once and pin the identity there
        // for good, refusing every later signature with no way back.
        let observation = if floor_recordable(state, did).await {
            raise_floor(&state.community_ks, did, read)
                .await
                .map_err(LevelError::Other)?
        } else {
            read
        };
        self.inner
            .levels
            .lock()
            .expect("levels lock")
            .insert(did.to_string(), (observation.clone(), Instant::now()));
        Ok(observation)
    }

    /// The cached read of `did`, while younger than the TTL.
    fn cached(&self, did: &str) -> Option<Observation> {
        let levels = self.inner.levels.lock().expect("levels lock");
        let (observation, at) = levels.get(did)?;
        (at.elapsed() < self.inner.ttl).then(|| observation.clone())
    }

    /// Read `did`'s document: for this community's own DID, from its local
    /// log **and** the resolver, the higher level winning (a tie goes to the
    /// resolved document, which verifiers read); otherwise from the resolver.
    async fn read(&self, state: &AppState, did: &str) -> Result<Observation, LevelError> {
        let resolved = self.resolve(state, did).await;
        let local = match own_log_document(state, did).await {
            Some(doc) => Some(observation_of(did, &doc).map_err(LevelError::Other)?),
            None => None,
        };
        let resolved = match resolved {
            Ok(doc) => Ok(observation_of(did, &doc).map_err(LevelError::Other)?),
            Err(e) => Err(e),
        };
        match (resolved, local) {
            (Ok(r), Some(l)) if l.level > r.level => Ok(l),
            (Ok(r), _) => Ok(r),
            (Err(_), Some(l)) => Ok(l),
            (Err(why), None) => Err(LevelError::Unreadable(format!(
                "the key assurance level of {did} could not be read from its DID document: {why}"
            ))),
        }
    }

    /// `did`'s document through the override or the state's DID resolver.
    async fn resolve(&self, state: &AppState, did: &str) -> Result<Value, String> {
        if let Some(source) = &self.inner.documents {
            return source.resolve(did).await;
        }
        let Some(resolver) = state.did_resolver.as_ref() else {
            return Err("no DID resolver is configured".into());
        };
        match tokio::time::timeout(LEVEL_RESOLVE_TIMEOUT, resolver.resolve(did)).await {
            Ok(Ok(resolved)) => serde_json::to_value(&resolved.doc)
                .map_err(|e| format!("the DID document of {did} does not serialise: {e}")),
            Ok(Err(e)) => Err(format!("{did} did not resolve: {e}")),
            Err(_) => Err(format!("resolving {did} timed out")),
        }
    }

    /// The resolver the VTA's attestations are verified with: the override,
    /// or one over the state's DID cache, which refreshes the identity's
    /// document before judging (`verify_attest_reply`).
    fn attest_resolver(&self, state: &AppState) -> Result<Arc<dyn PurposeVmResolver>, String> {
        if let Some(r) = &self.inner.attest_resolver {
            return Ok(r.clone());
        }
        let cache = state.did_resolver.clone().ok_or_else(|| {
            "this community has no DID resolver, so the VTA's attestations cannot be verified"
                .to_string()
        })?;
        Ok(Arc::new(
            vta_sdk::trust_task_proof::TrustTaskVmResolver::new(cache),
        ))
    }
}

/// Why a level could not be read.
enum LevelError {
    /// No document answered: neither the local log nor the resolver.
    Unreadable(String),
    /// A document answered and could not be used, or the floor could not be
    /// kept.
    Other(String),
}

impl LevelError {
    fn into_message(self) -> String {
        match self {
            Self::Unreadable(m) | Self::Other(m) => m,
        }
    }
}

/// The community's own level, for its own credentials and checkpoints: as
/// [`IssuanceContext::observe`] reads it, except that **a community whose
/// document nothing can read** is taken to be at level 1 when it cannot be
/// anything else — its bundle carries no key roles (no attestation key ids,
/// no separate operational key), and no level of 2 or more was ever recorded
/// for it. Such a community has only ever had its one key, and refusing it
/// would stop every credential it issues while a host or resolver is down.
///
/// Everything else still fails closed: a key-role bundle, a recorded level of
/// 2 or more, a document that answered but cannot be used, and every DID but
/// the community's own ([`sign_held`] — group, event and badge identities —
/// never comes here). A wrong guess signs with a level-2 community's
/// operational key, whose proofs verify against nothing it publishes for
/// `assertionMethod` (VTI-VTA-033 keeps the attestation key out of the
/// bundle), and the recorded floor closes even that once a level-2 document
/// has been read. Not cached: the next issuance reads the document again.
async fn community_observation(
    state: &AppState,
    signer: &LocalSigner,
) -> Result<Observation, String> {
    let did = signer.issuer_did();
    let why = match state.issuance.observe_or_why(state, did).await {
        Ok(observation) => return Ok(observation),
        Err(LevelError::Other(why)) => return Err(why),
        Err(LevelError::Unreadable(why)) => why,
    };
    if signer.has_key_roles() {
        return Err(format!(
            "{why}; its key bundle has key roles, so it is not assumed to be at level 1"
        ));
    }
    match recorded_floor(state, did).await {
        Ok(Some(floor)) if floor >= KeyAssuranceLevel::RoleSeparated => Err(format!(
            "{why}; it was last read at key assurance {floor}, so it is not assumed to be \
             at level 1"
        )),
        Ok(_) => {
            tracing::warn!(
                did,
                reason = %why,
                "key_assurance_assumed_level_1: the community's DID document could not be \
                 read; its bundle has no key roles and no higher level was ever recorded, so \
                 it signs with its one key"
            );
            Ok(Observation {
                level: KeyAssuranceLevel::SingleKey,
                attestation_keys: Vec::new(),
            })
        }
        Err(e) => Err(format!(
            "{why}; and its recorded level could not be read: {e}"
        )),
    }
}

/// The highest level recorded for `did`, if any.
pub async fn recorded_floor(
    state: &AppState,
    did: &str,
) -> Result<Option<KeyAssuranceLevel>, String> {
    floor_in(&state.community_ks, did).await
}

/// The floor recorded for `did` in `ks` (the `community` keyspace).
async fn floor_in(ks: &KeyspaceHandle, did: &str) -> Result<Option<KeyAssuranceLevel>, String> {
    let raw = ks
        .get_raw(format!("{FLOOR_PREFIX}{did}"))
        .await
        .map_err(|e| format!("the recorded key assurance level of {did} cannot be read: {e}"))?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    parse_floor(&raw)
        .map(Some)
        .map_err(|why| format!("the recorded key assurance level of {did} {why}"))
}

/// A floor row's value: the level's number.
fn parse_floor(raw: &[u8]) -> Result<KeyAssuranceLevel, String> {
    let number: u64 = serde_json::from_slice(raw).map_err(|e| format!("is unreadable: {e}"))?;
    KeyAssuranceLevel::from_number(number).ok_or_else(|| format!("is {number}"))
}

/// Whether a floor may be recorded for `did`, and a recorded one honoured
/// (L-F): the community's own DID, or a DID whose method verifies its
/// document's history on resolution — `did:webvh` and `did:scid` (a signed,
/// hash-chained log) and `did:webs` (a KERI key event log). Never `did:web`,
/// or any method whose document is whatever its host serves: the level is the
/// document's own declaration (VTI-KEY-197), and only an authenticated
/// document makes it the identity's. A floor read from an unauthenticated one
/// would let its host pin the identity at a level it then cannot sign at.
pub(crate) async fn floor_recordable(state: &AppState, did: &str) -> bool {
    history_verified(did) || state.config.read().await.vtc_did.as_deref() == Some(did)
}

/// `did`'s method verifies its document's history on resolution.
pub(crate) fn history_verified(did: &str) -> bool {
    ["did:webvh:", "did:webs:", "did:scid:"]
        .iter()
        .any(|method| did.starts_with(method))
}

/// Record `level` for `did` in `ks` if it is above the recorded floor; never
/// lowers it. Setup calls it with the level its provisioning bundle declares
/// (L-D), so a community provisioned at level 2 whose document nothing can
/// read later is never assumed to be at level 1. Answers the floor as it now
/// stands.
pub(crate) async fn seed_floor(
    ks: &KeyspaceHandle,
    did: &str,
    level: KeyAssuranceLevel,
) -> Result<KeyAssuranceLevel, String> {
    let read = Observation {
        level,
        attestation_keys: Vec::new(),
    };
    Ok(raise_floor(ks, did, read).await?.level)
}

/// The highest key assurance level a provisioning bundle positively declares
/// for the community (L-D): the role keys' `assurance_level`, the declaration
/// of the DID document it carries, and that of the last entry of the
/// `did.jsonl` it carries. `None` when none declares one that reads. Setup
/// seeds the floor with it ([`seed_floor`]), so the level-1 assumption for an
/// unreadable document ([`community_observation`]) never covers a community
/// provisioned at level 2.
#[cfg(feature = "setup")]
pub(crate) fn provisioned_level(
    role_keys_level: Option<u8>,
    document: &Value,
    did_log: Option<&str>,
) -> Option<KeyAssuranceLevel> {
    let declared = |doc: &Value| read_declaration(doc).ok().map(|d| d.level);
    [
        role_keys_level.and_then(|n| KeyAssuranceLevel::from_number(u64::from(n))),
        declared(document),
        did_log.and_then(last_log_state).as_ref().and_then(declared),
    ]
    .into_iter()
    .flatten()
    .max()
}

/// Apply a floor row a backup restore carries (L-E): the higher of the restored
/// and the existing level is kept, since a floor only goes up and a backup taken
/// before a raise would otherwise bring the old level back. A restored row that
/// does not read is skipped, keeping what is there; an existing row that does
/// not read is kept as it is, so issuance as that DID still fails closed rather
/// than taking the restored level on trust.
pub(crate) async fn merge_restored_floor(
    ks: &KeyspaceHandle,
    key: &[u8],
    restored: &[u8],
) -> Result<(), AppError> {
    let Some(did) = key
        .strip_prefix(FLOOR_PREFIX.as_bytes())
        .and_then(|d| std::str::from_utf8(d).ok())
    else {
        return Err(AppError::Validation(
            "backup: a key assurance floor row whose key is not a DID".into(),
        ));
    };
    let Ok(level) = parse_floor(restored) else {
        tracing::warn!(
            did,
            "backup import: the restored key assurance floor does not read; keeping the \
             existing one"
        );
        return Ok(());
    };
    match seed_floor(ks, did, level).await {
        Ok(kept) if kept > level => tracing::warn!(
            did,
            restored = level.number(),
            kept = kept.number(),
            "backup import: the restored key assurance floor is below the recorded one; \
             keeping the recorded level"
        ),
        Ok(_) => {}
        Err(e) => tracing::warn!(
            security_alert = true,
            did,
            error = %e,
            "backup import: the existing key assurance floor does not read; it is kept, and \
             issuance as this DID fails closed until it is repaired"
        ),
    }
    Ok(())
}

/// Record `read`'s level for `did` if it is above the recorded floor, and
/// answer at least the floor: the level never goes down (S1). An unreadable
/// floor is an error, never "no floor".
async fn raise_floor(
    ks: &KeyspaceHandle,
    did: &str,
    mut read: Observation,
) -> Result<Observation, String> {
    let _floor = FLOOR_LOCK.lock().await;
    let floor = floor_in(ks, did).await?;
    match floor {
        Some(floor) if floor >= read.level => {
            if floor > read.level {
                tracing::warn!(
                    security_alert = true,
                    event = "key_assurance_downgrade_refused",
                    did,
                    read = read.level.number(),
                    recorded = floor.number(),
                    "a DID document declares a lower key assurance level than was recorded for \
                     it (a truncated log, a stale local log, or a rollback): keeping the \
                     recorded level"
                );
            }
            read.level = floor;
        }
        _ => {
            ks.insert(format!("{FLOOR_PREFIX}{did}"), &read.level.number())
                .await
                .map_err(|e| format!("recording the key assurance level of {did}: {e}"))?;
        }
    }
    Ok(read)
}

/// The level and attestation keys `document` declares for `did`.
fn observation_of(did: &str, document: &Value) -> Result<Observation, String> {
    let level = read_declaration(document)
        .map_err(|e| format!("the DID document of {did} has an unreadable keyAssurance: {e}"))?
        .level;
    Ok(Observation {
        level,
        attestation_keys: attestation_keys(did, document),
    })
}

/// The keys `document` lists under `assertionMethod`, as
/// `"<id> <publicKeyMultibase>"`, sorted; a reference to a method the document
/// does not embed is kept with an empty key.
fn attestation_keys(did: &str, document: &Value) -> Vec<String> {
    let absolute = |id: &str| {
        if id.starts_with('#') {
            format!("{did}{id}")
        } else {
            id.to_string()
        }
    };
    let methods: Vec<&Value> = document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    let key_of = |id: &str| -> String {
        methods
            .iter()
            .find(|m| m.get("id").and_then(Value::as_str).map(absolute).as_deref() == Some(id))
            .and_then(|m| m.get("publicKeyMultibase").and_then(Value::as_str))
            .unwrap_or_default()
            .to_string()
    };
    let mut out: Vec<String> = document
        .get("assertionMethod")
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|e| match e {
                    Value::String(id) => {
                        let id = absolute(id);
                        let key = key_of(&id);
                        Some(format!("{id} {key}"))
                    }
                    Value::Object(m) => {
                        let id = absolute(m.get("id")?.as_str()?);
                        let key = m
                            .get("publicKeyMultibase")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        Some(format!("{id} {key}"))
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out.dedup();
    out
}

/// For this community's own DID, the document of the last entry of the log it
/// keeps locally; `None` for any other DID, or when there is no readable log.
async fn own_log_document(state: &AppState, did: &str) -> Option<Value> {
    let (own, data_dir) = {
        let config = state.config.read().await;
        (
            config.vtc_did.as_deref() == Some(did),
            config.store.data_dir.clone(),
        )
    };
    if !own {
        return None;
    }
    let label = crate::routes::did_log::did_log_label(did)?;
    let log = tokio::fs::read_to_string(data_dir.join("did").join(format!("{label}.jsonl")))
        .await
        .ok()?;
    last_log_state(&log)
}

/// The document of a `did:webvh` log's last entry.
fn last_log_state(log: &str) -> Option<Value> {
    let line = log.lines().rev().find(|l| !l.trim().is_empty())?;
    let entry: Value = serde_json::from_str(line).ok()?;
    entry.get("state").filter(|s| s.is_object()).cloned()
}

// ---------------------------------------------------------------------------
// Asking the VTA
// ---------------------------------------------------------------------------

/// Why the VTA did not attest an artefact.
#[derive(Debug)]
#[non_exhaustive]
pub enum AttestFailure {
    /// The VTA was not reached, or answered something unreadable.
    Unavailable(String),
    /// The VTA's transport gave no answer: not delivered, or no reply within
    /// the deadline. The VTA may have signed.
    NoAnswer(String),
    /// The VTA refused, with its own code and message.
    Refused { code: String, message: String },
    /// The VTA answered, and the answer is not the artefact asked for
    /// (`verify_attest_reply`). Never published.
    NotVerified(AttestError),
    /// The request could not be built, so nothing was sent to the VTA.
    NotAsked(String),
}

impl AttestFailure {
    /// Whether the VTA may have signed the artefact anyway (L-A): it was not
    /// reached for certain — a timeout or a transport lost after the request
    /// left may follow a signature — or it answered with something that is not
    /// the artefact asked for. Only a refusal, or a request never sent, is
    /// definitive.
    pub fn may_have_signed(&self) -> bool {
        match self {
            Self::Unavailable(_) | Self::NoAnswer(_) | Self::NotVerified(_) => true,
            Self::Refused { .. } | Self::NotAsked(_) => false,
        }
    }
}

impl std::fmt::Display for AttestFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(m) | Self::NoAnswer(m) => f.write_str(m),
            Self::NotAsked(m) => write!(f, "the attestation request could not be built: {m}"),
            Self::Refused { code, message } => {
                write!(f, "the community's VTA refused to attest: {code} {message}")
            }
            Self::NotVerified(e) => write!(
                f,
                "the community's VTA answered an attestation that does not verify: {e}"
            ),
        }
    }
}

impl From<AttestFailure> for HolderError {
    fn from(f: AttestFailure) -> Self {
        match f {
            AttestFailure::Refused { code, message } => HolderError::Refused { code, message },
            AttestFailure::NoAnswer(m) => HolderError::NoAnswer(m),
            other => HolderError::Unavailable(other.to_string()),
        }
    }
}

impl From<AttestFailure> for AppError {
    fn from(f: AttestFailure) -> Self {
        AppError::ServiceError {
            status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
            message: f.to_string(),
        }
    }
}

/// Have the VTA attest `document` as `did` (`vta/dids/attest/0.1`) and check
/// its answer. What comes back is published as returned: a verifier accepts the
/// proof set only whole (VTI-KEY-222).
///
/// One request; no retry. A caller whose work can wait (the status-list
/// publisher) owns its own schedule; an interactive one fails closed (D2).
pub async fn attest_via(
    holder: &KeyHolder,
    resolver: &dyn PurposeVmResolver,
    did: &str,
    kind: ArtefactKind,
    document: Map<String, Value>,
) -> Result<VerifiedAttestation, AttestFailure> {
    let payload =
        attest_payload(did, kind, document).map_err(|e| AttestFailure::NotAsked(e.to_string()))?;
    let request = serde_json::to_value(&payload)
        .map_err(|e| AttestFailure::NotAsked(format!("attest request: {e}")))?;
    let reply = holder
        .ask(vta_sdk::dids_attest::TYPE_URI, request, SIGN_TIMEOUT)
        .await
        .map_err(|e| match e {
            HolderError::Unavailable(m) => AttestFailure::Unavailable(m),
            HolderError::NoAnswer(m) => AttestFailure::NoAnswer(m),
            HolderError::Refused { code, message } => AttestFailure::Refused { code, message },
        })?;
    verify_attest_reply(&payload, &reply, resolver)
        .await
        .map_err(AttestFailure::NotVerified)
}

// ---------------------------------------------------------------------------
// The community as issuer
// ---------------------------------------------------------------------------

/// How the community's attestation artefacts are signed.
#[derive(Clone)]
enum Route {
    /// Level 1: the community's local key.
    Local,
    /// Level 2 or 3: the VTA, through `vta/dids/attest`.
    Vta {
        holder: KeyHolder,
        resolver: Arc<dyn PurposeVmResolver>,
    },
}

/// The community as the issuer of what it signs as itself. Built per issuance
/// by [`Issuer::of`]; cheap.
#[derive(Clone)]
pub struct Issuer {
    signer: Arc<LocalSigner>,
    level: KeyAssuranceLevel,
    route: Route,
    /// At level 2 or 3, the keys the community's document lists for
    /// `assertionMethod` when its level was read ([`Observation`]); empty at
    /// level 1, where the local keys are the attestation keys.
    attestation_keys: Vec<String>,
    /// How many artefacts this issuer (and its clones) asked the VTA to attest
    /// whose signature may exist: every attestation that verified, and every
    /// failure after which the VTA may have signed anyway
    /// ([`AttestFailure::may_have_signed`]). A caller that reserved a
    /// status-list slot for the artefact keeps the slot when this moved (L-A).
    vta_signed: Arc<AtomicU64>,
}

impl std::fmt::Debug for Issuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issuer")
            .field("did", &self.signer.issuer_did())
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

impl Issuer {
    /// The community's issuer: its local keys, and the route its level gives.
    ///
    /// Fails when the community has no key material, when its level cannot be
    /// read, or — at level 2 or 3 — when it has no link to its VTA or no way
    /// to verify the VTA's answers. Never degrades to local signing.
    pub async fn of(state: &AppState) -> Result<Self, AppError> {
        let signer = state
            .credential_signer
            .clone()
            .ok_or_else(|| AppError::Internal("credential signer not configured".into()))?;
        signer.check_not_ended()?;
        let did = signer.issuer_did().to_string();
        let observation = community_observation(state, &signer)
            .await
            .map_err(unavailable)?;
        let level = observation.level;
        if level == KeyAssuranceLevel::SingleKey {
            return Ok(Self::local(signer));
        }
        let holder = state.community_rooms.key_holder().ok_or_else(|| {
            unavailable(format!(
                "{did} is at key assurance {level}: its credentials are signed by its VTA \
                 (VTI-KEY-111), and this community has no link to it — set `vta_did`, the \
                 community's signing key and `[messaging]`, and restart"
            ))
        })?;
        let resolver = state.issuance.attest_resolver(state).map_err(unavailable)?;
        let mut issuer = Self::through_vta(signer, level, holder, resolver);
        issuer.attestation_keys = observation.attestation_keys;
        Ok(issuer)
    }

    /// A level-1 issuer over `signer`. For tests, and for [`Self::of`].
    pub(crate) fn local(signer: Arc<LocalSigner>) -> Self {
        Self {
            signer,
            level: KeyAssuranceLevel::SingleKey,
            route: Route::Local,
            attestation_keys: Vec::new(),
            vta_signed: Arc::default(),
        }
    }

    /// An issuer at `level` (2 or 3) whose attestation artefacts `holder`'s
    /// VTA signs, checked with `resolver`. For tests, and for [`Self::of`].
    pub(crate) fn through_vta(
        signer: Arc<LocalSigner>,
        level: KeyAssuranceLevel,
        holder: KeyHolder,
        resolver: Arc<dyn PurposeVmResolver>,
    ) -> Self {
        Self {
            signer,
            level,
            route: Route::Vta { holder, resolver },
            attestation_keys: Vec::new(),
            vta_signed: Arc::default(),
        }
    }

    /// The community's DID: every credential's `issuer`.
    pub fn issuer_did(&self) -> &str {
        self.signer.issuer_did()
    }

    /// The `issuerScope` the community declares on its DTG credentials.
    pub fn issuer_scope(&self) -> dtg_credentials::IssuerScope {
        self.signer.issuer_scope()
    }

    /// The community's key assurance level.
    pub fn level(&self) -> KeyAssuranceLevel {
        self.level
    }

    /// Who signs this issuer's attestation artefacts, as a list of lines: its
    /// DID, its level, and its attestation keys — the local keys (method and
    /// public key) at level 1, the keys its document lists for
    /// `assertionMethod` at level 2 or 3. A stored artefact signed under a
    /// different binding was signed by a key that is no longer the issuer's
    /// (a rotation) or at another level (a raise), and is signed again
    /// (`status_list::publish`, S2).
    pub fn binding(&self) -> Vec<String> {
        let mut out = vec![
            format!("issuer {}", self.issuer_did()),
            format!("level {}", self.level.number()),
        ];
        let keys = match self.route {
            Route::Local => self.signer.key_fingerprints(),
            Route::Vta { .. } => self.attestation_keys.clone(),
        };
        out.extend(keys.into_iter().map(|k| format!("key {k}")));
        out
    }

    /// The local keys, for what is not an attestation artefact (Trust Task
    /// documents, DIDComm, sign-in proofs: all operational, VTI-KEY-081).
    pub fn signer(&self) -> &Arc<LocalSigner> {
        &self.signer
    }

    /// Sign `doc`, an attestation artefact (VTI-KEY-080) — a credential, or a
    /// status list when `kind` says so — in place. Any `proof` it carries is
    /// dropped first: a proof never covers itself, and the VTA attests only an
    /// unsigned artefact.
    ///
    /// Level 1: the local key, the proof [`LocalSigner::sign_doc`] has always
    /// made. Level 2 or 3: `vta/dids/attest`, verified, the document replaced
    /// by the one the VTA returned.
    pub async fn attest(&self, kind: ArtefactKind, doc: &mut Value) -> Result<(), AppError> {
        self.signer.check_not_ended()?;
        match &self.route {
            Route::Local => self.signer.sign_doc(doc).await,
            Route::Vta { holder, resolver } => {
                let mut document = doc.as_object().cloned().ok_or_else(|| {
                    AppError::Internal("credential document is not a JSON object".into())
                })?;
                document.remove("proof");
                let attested =
                    attest_via(holder, resolver.as_ref(), self.issuer_did(), kind, document).await;
                if attested
                    .as_ref()
                    .map_or_else(|f| f.may_have_signed(), |_| true)
                {
                    self.vta_signed.fetch_add(1, Ordering::SeqCst);
                }
                *doc = Value::Object(attested?.into_document());
                Ok(())
            }
        }
    }

    /// How many artefacts this issuer has had the VTA attest whose signature
    /// may exist — attested, or failed after the VTA may have signed (L-A).
    /// Always `0` at level 1, where nothing signed leaves the process. A caller
    /// that reserved a status-list slot reads it before and after signing: if
    /// it moved, a credential naming the slot may exist at the VTA, and the
    /// slot is kept rather than handed to another holder.
    pub fn vta_signatures(&self) -> u64 {
        self.vta_signed.load(Ordering::SeqCst)
    }

    /// [`Self::attest`] for a typed credential, returned as the JSON to
    /// publish. Level 1 signs the typed credential and serialises it, as the
    /// status list always has; level 2 returns the VTA's document as received,
    /// never re-serialised through the typed form.
    pub async fn attest_typed(
        &self,
        kind: ArtefactKind,
        mut vc: VerifiableCredential,
    ) -> Result<Value, AppError> {
        match &self.route {
            Route::Local => {
                self.signer.sign(&mut vc).await?;
                serde_json::to_value(&vc)
                    .map_err(|e| AppError::Internal(format!("credential serialise: {e}")))
            }
            Route::Vta { .. } => {
                let mut doc = serde_json::to_value(&vc)
                    .map_err(|e| AppError::Internal(format!("credential serialise: {e}")))?;
                self.attest(kind, &mut doc).await?;
                Ok(doc)
            }
        }
    }

    /// Sign an `auth/oob` step 1 or step 2 response of the attested exchange
    /// (`claim/0.2`, `prove/0.3`) for `assertionMethod` (sign-in contract
    /// C5), at level 1. At level 2 or 3 refused: VTI-KEY-087 forbids serving a
    /// version whose specification requires the response to verify under
    /// `assertionMethod`. Such a community answers the operational exchange
    /// (`claim/0.4`, `prove/0.6`), whose responses the operational key signs
    /// for `authentication` (`trust_tasks::oob_tasks`), and the sign-in
    /// handlers refuse the attested one before asking for this.
    pub async fn sign_attested_response(&self, doc: &mut Value) -> Result<(), AppError> {
        match self.route {
            Route::Local => self.signer.sign_attested_response(doc).await,
            Route::Vta { .. } => Err(AppError::ServiceError {
                status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
                message: format!(
                    "{} is at key assurance {}: an auth/oob response signed for \
                     assertionMethod cannot be served (VTI-KEY-087)",
                    self.issuer_did(),
                    self.level
                ),
            }),
        }
    }

    /// Sign a new attempt at a pushed Trust Task document whose earlier attempt
    /// carried a proof for the signer's default purpose. Level 1: as it was
    /// signed. Level 2 or 3: a Trust Task document is operational
    /// (VTI-KEY-081), so the operational key, for `authentication`.
    pub async fn resign_pushed(&self, doc: &mut Value) -> Result<(), AppError> {
        match self.route {
            Route::Local => self.signer.sign_doc(doc).await,
            Route::Vta { .. } => self.signer.sign_operational_doc(doc).await,
        }
    }

    /// The key audit checkpoints are signed with, and the verification method
    /// they name. Checkpoints are operational material (VTI-KEY-081): at level
    /// 2 or 3 the `operational` key; at level 1 the one key, as before.
    /// `None` when that key is not Ed25519.
    pub fn checkpoint_key(&self) -> Option<(ed25519_dalek::SigningKey, String)> {
        checkpoint_key_at(&self.signer, self.level)
    }
}

/// The key audit checkpoints are signed with at `level`, and its method
/// (VTI-KEY-081): the one key at level 1, as before; the `operational` key
/// at level 2 or 3.
pub fn checkpoint_key_at(
    signer: &LocalSigner,
    level: KeyAssuranceLevel,
) -> Option<(ed25519_dalek::SigningKey, String)> {
    if level == KeyAssuranceLevel::SingleKey {
        signer
            .ed25519_signing_key()
            .map(|k| (k, signer.assertion_method_id().to_string()))
    } else {
        signer
            .authentication_ed25519_key()
            .map(|k| (k, signer.authentication_method_id().to_string()))
    }
}

/// The community's checkpoint key, by its level as its DID document declares
/// it. Needs no VTA: checkpoints are signed by the service process at every
/// level. `Ok(None)` when there is no Ed25519 key to sign with; an error when
/// the level cannot be read yet.
pub async fn community_checkpoint_key(
    state: &AppState,
) -> Result<Option<(ed25519_dalek::SigningKey, String)>, String> {
    let Some(signer) = state.credential_signer.clone() else {
        return Ok(None);
    };
    signer.check_not_ended().map_err(|e| e.to_string())?;
    let level = community_observation(state, &signer).await?.level;
    Ok(checkpoint_key_at(&signer, level))
}

/// The community's own key assurance level, as [`Issuer::of`] reads it but
/// needing no VTA: for what the service process signs at every level with a
/// key it holds — the `auth/oob` step responses of the operational exchange
/// (VTI-KEY-087) — and for deciding whether it may serve the attested one.
/// An error when there is no signer, or the level cannot be read yet: callers
/// fail closed.
pub async fn community_level(state: &AppState) -> Result<KeyAssuranceLevel, String> {
    let Some(signer) = state.credential_signer.clone() else {
        return Err("this community has no signing key".into());
    };
    Ok(community_observation(state, &signer).await?.level)
}

fn unavailable(message: String) -> AppError {
    AppError::ServiceError {
        status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
        message,
    }
}

// ---------------------------------------------------------------------------
// Identities whose key the VTA holds
// ---------------------------------------------------------------------------

/// Have the VTA sign `document` as `did`, whose signing key it holds under
/// `key_id`, by `did`'s level: `keys/sign-document` at level 1, as before;
/// `vta/dids/attest` at level 2 or 3, verified (VTI-KEY-110 — the
/// GeneralSigning gate refuses `keys/sign-document` for a level-2 attestation
/// key). Returns the signed document. `document` is a credential
/// (VTI-KEY-080): a group's authority, a member's group credential, a badge,
/// an event ticket.
pub async fn sign_held(
    state: &AppState,
    holder: &KeyHolder,
    did: &str,
    key_id: &str,
    document: Value,
) -> Result<Value, HolderError> {
    let level = state
        .issuance
        .level_of(state, did)
        .await
        .map_err(HolderError::Unavailable)?;
    if level == KeyAssuranceLevel::SingleKey {
        let answer = holder
            .ask(
                vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_1,
                json!({ "keyId": key_id, "document": document }),
                SIGN_TIMEOUT,
            )
            .await?;
        let signed: vta_sdk::protocols::key_management::sign_document::SignDocumentResponse =
            serde_json::from_value(answer).map_err(|e| {
                HolderError::Unavailable(format!(
                    "keys/sign-document answered a shape not its own: {e}"
                ))
            })?;
        return Ok(Value::Object(signed.document));
    }
    let resolver = state
        .issuance
        .attest_resolver(state)
        .map_err(HolderError::Unavailable)?;
    let mut document = match document {
        Value::Object(m) => m,
        _ => {
            return Err(HolderError::Unavailable(
                "the credential to sign is not a JSON object".into(),
            ));
        }
    };
    document.remove("proof");
    let verified = attest_via(
        holder,
        resolver.as_ref(),
        did,
        ArtefactKind::Credential,
        document,
    )
    .await?;
    Ok(Value::Object(verified.into_document()))
}

#[cfg(test)]
#[path = "issuer_tests.rs"]
pub(crate) mod tests;
